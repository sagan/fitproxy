use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tracing::{debug, error, info, warn};

use crate::fakeip::FakeIpManager;
use crate::outbound::{
    DNS_LOOKUP_TIMEOUT, configure_tcp_stream, decode_socks5_udp_packet, encode_socks5_udp_packet,
    handle_direct, handle_http_proxy, handle_socks5_proxy, socks5_udp_associate,
};
use crate::rules::{RuleSet, Target};

const MAX_UDP_SESSIONS: usize = 4096;
const ACCEPT_RESOURCE_BACKOFF: Duration = Duration::from_millis(50);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(10);

fn is_transient_accept_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

fn is_resource_exhaustion_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EMFILE) | Some(libc::ENFILE) | Some(libc::ENOBUFS) | Some(libc::ENOMEM)
    )
}

fn is_expected_relay_close(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::NotConnected
    )
}

fn log_tcp_outbound_error(kind: &str, target_host: &str, dst_port: u16, err: &io::Error) {
    if is_expected_relay_close(err) {
        debug!(
            "{} closed for {}:{}: {}",
            kind, target_host, dst_port, err
        );
    } else {
        warn!(
            "{} failed for {}:{}: {}",
            kind, target_host, dst_port, err
        );
    }
}

pub struct TproxyServer {
    listen_addr: SocketAddr,
    fakeip_manager: FakeIpManager,
    rules: RuleSet,
    egress_mark: Option<u32>,
}

type UdpSessionMap =
    Arc<parking_lot::Mutex<HashMap<(SocketAddr, SocketAddr), tokio::sync::mpsc::Sender<Vec<u8>>>>>;

impl TproxyServer {
    pub fn new(
        listen_addr: SocketAddr,
        fakeip_manager: FakeIpManager,
        rules: RuleSet,
        egress_mark: Option<u32>,
    ) -> Self {
        TproxyServer {
            listen_addr,
            fakeip_manager,
            rules,
            egress_mark,
        }
    }

    pub async fn run(self: Arc<Self>) -> io::Result<()> {
        let std_listener = self.create_transparent_listener()?;
        let tcp_listener = TcpListener::from_std(std_listener)?;
        let std_udp_socket = self.create_transparent_udp_listener()?;
        let udp_socket = UdpSocket::from_std(std_udp_socket)?;

        let this_tcp = self.clone();
        let tcp_task = tokio::spawn(async move {
            this_tcp.run_tcp(tcp_listener).await;
        });

        let this_udp = self.clone();
        let udp_task = tokio::spawn(async move {
            this_udp.run_udp(udp_socket).await;
        });

        tokio::select! {
            res = tcp_task => {
                if let Err(e) = res {
                    error!("TPROXY TCP task terminated: {}", e);
                }
            }
            res = udp_task => {
                if let Err(e) = res {
                    error!("TPROXY UDP task terminated: {}", e);
                }
            }
        }
        Ok(())
    }

    async fn run_tcp(&self, listener: TcpListener) {
        info!("TPROXY TCP server listening on {}", self.listen_addr);

        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    configure_tcp_stream(&stream);
                    let fakeip_mgr = self.fakeip_manager.clone();
                    let rules = self.rules.clone();
                    let egress_mark = self.egress_mark;
                    tokio::spawn(async move {
                        handle_tcp_connection(stream, peer_addr, fakeip_mgr, rules, egress_mark)
                            .await;
                    });
                }
                Err(e) if is_transient_accept_error(&e) => {
                    debug!("Transient TPROXY TCP accept error: {}", e);
                }
                Err(e) if is_resource_exhaustion_error(&e) => {
                    error!(
                        "TPROXY TCP accept resource exhaustion (check ulimit -n): {}; backing off",
                        e
                    );
                    tokio::time::sleep(ACCEPT_RESOURCE_BACKOFF).await;
                }
                Err(e) => {
                    error!("TPROXY TCP accept error: {}", e);
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                }
            }
        }
    }

    async fn run_udp(&self, socket: UdpSocket) {
        info!("TPROXY UDP server listening on {}", self.listen_addr);

        let sessions: UdpSessionMap = Arc::new(parking_lot::Mutex::new(HashMap::new()));

        // Periodic pruning of closed / idle sessions
        let prune_sessions = sessions.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            loop {
                interval.tick().await;
                let mut map = prune_sessions.lock();
                map.retain(|_, tx| !tx.is_closed());
            }
        });

        let mut buf = vec![0u8; 65535];
        loop {
            if let Err(e) = socket.readable().await {
                warn!("TPROXY UDP readiness wait error: {}", e);
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }

            let (n, peer_addr, orig_dst) = match socket
                .try_io(tokio::io::Interest::READABLE, || {
                    recv_msg_with_orig_dst(socket.as_raw_fd(), &mut buf, self.listen_addr)
                }) {
                Ok(res) => res,
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if is_resource_exhaustion_error(&e) => {
                    error!("TPROXY UDP recv resource exhaustion: {}; backing off", e);
                    tokio::time::sleep(ACCEPT_RESOURCE_BACKOFF).await;
                    continue;
                }
                Err(e) => {
                    error!("TPROXY UDP recv error: {}", e);
                    tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                    continue;
                }
            };

            let payload = buf[..n].to_vec();
            self.handle_udp_packet(peer_addr, orig_dst, payload, &sessions);
        }
    }

    fn handle_udp_packet(
        &self,
        peer_addr: SocketAddr,
        orig_dst: SocketAddr,
        payload: Vec<u8>,
        sessions: &UdpSessionMap,
    ) {
        let peer_addr = SocketAddr::new(peer_addr.ip().to_canonical(), peer_addr.port());
        let orig_dst = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());

        // Fast path: send to active session
        let payload = {
            let mut map = sessions.lock();
            if let Some(tx) = map.get(&(peer_addr, orig_dst)) {
                match tx.try_send(payload) {
                    Ok(()) => return,
                    Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                        debug!(
                            "UDP session channel full for {} -> {}; dropping packet",
                            peer_addr, orig_dst
                        );
                        return;
                    }
                    Err(tokio::sync::mpsc::error::TrySendError::Closed(p)) => {
                        map.remove(&(peer_addr, orig_dst));
                        p
                    }
                }
            } else {
                payload
            }
        };

        let dst_ip = orig_dst.ip();
        let dst_port = orig_dst.port();
        let is_fake = self.fakeip_manager.is_fake_ip(&dst_ip);

        let (target, target_host) = if is_fake {
            let domain = match self.fakeip_manager.get_domain(&dst_ip) {
                Some(d) => d,
                None => {
                    debug!(
                        "Unrecognized fake IP {} in UDP from {}: dropping",
                        dst_ip, peer_addr
                    );
                    return;
                }
            };
            let target = self.rules.match_domain(&domain).clone();
            (target, domain)
        } else {
            let target = self.rules.match_ip(&dst_ip).clone();
            if matches!(target, Target::Reject | Target::Ignore) {
                debug!(
                    "Dst IP {} in UDP from {} not accepted by IP rules: dropping",
                    dst_ip, peer_addr
                );
                return;
            }
            (target, dst_ip.to_string())
        };

        match target {
            Target::Reject | Target::Ignore => {
                debug!(
                    "Rejecting UDP packet to {} ({}:{})",
                    target_host, dst_ip, dst_port
                );
            }
            Target::Http(_) => {
                debug!(
                    "HTTP proxy does not support UDP; dropping packet to {}:{}",
                    target_host, dst_port
                );
            }
            Target::Socks5 { udp: false, .. } => {
                debug!(
                    "SOCKS5 proxy has ?udp=0 (no UDP support); rejecting UDP packet to {}:{}",
                    target_host, dst_port
                );
            }
            Target::Direct => {
                {
                    let mut map = sessions.lock();
                    if map.len() >= MAX_UDP_SESSIONS {
                        map.retain(|_, tx| !tx.is_closed());
                        if map.len() >= MAX_UDP_SESSIONS {
                            warn!(
                                "UDP session limit ({}) reached; dropping new session {} -> {}",
                                MAX_UDP_SESSIONS, peer_addr, orig_dst
                            );
                            return;
                        }
                    }
                }

                let reply_socket =
                    match create_transparent_reply_socket(orig_dst, peer_addr, self.egress_mark) {
                        Ok(s) => Arc::new(s),
                        Err(e) => {
                            warn!(
                                "Failed to create transparent UDP reply socket for {} -> {}: {}",
                                orig_dst, peer_addr, e
                            );
                            return;
                        }
                    };

                let direct_target = if is_fake {
                    DirectUdpTarget::Domain(target_host, dst_port)
                } else {
                    DirectUdpTarget::Addr(orig_dst)
                };

                let (tx, rx) = tokio::sync::mpsc::channel(64);
                let _ = tx.try_send(payload);
                sessions.lock().insert((peer_addr, orig_dst), tx);

                let fakeip_mgr = self.fakeip_manager.clone();
                let egress_mark = self.egress_mark;
                let sessions_cleanup = sessions.clone();
                tokio::spawn(async move {
                    let _conn_guard = is_fake.then(|| fakeip_mgr.track_conn(&dst_ip));
                    run_direct_udp_session(rx, reply_socket, direct_target, egress_mark).await;
                    let mut map = sessions_cleanup.lock();
                    if map
                        .get(&(peer_addr, orig_dst))
                        .is_some_and(|sender| sender.is_closed())
                    {
                        map.remove(&(peer_addr, orig_dst));
                    }
                });
            }
            Target::Socks5 {
                addr: proxy_addr,
                udp: true,
            } => {
                {
                    let mut map = sessions.lock();
                    if map.len() >= MAX_UDP_SESSIONS {
                        map.retain(|_, tx| !tx.is_closed());
                        if map.len() >= MAX_UDP_SESSIONS {
                            warn!(
                                "UDP session limit ({}) reached; dropping new session {} -> {}",
                                MAX_UDP_SESSIONS, peer_addr, orig_dst
                            );
                            return;
                        }
                    }
                }

                let reply_socket =
                    match create_transparent_reply_socket(orig_dst, peer_addr, self.egress_mark) {
                        Ok(s) => Arc::new(s),
                        Err(e) => {
                            warn!(
                                "Failed to create transparent UDP reply socket for {} -> {}: {}",
                                orig_dst, peer_addr, e
                            );
                            return;
                        }
                    };

                let (tx, rx) = tokio::sync::mpsc::channel(64);
                let _ = tx.try_send(payload);
                sessions.lock().insert((peer_addr, orig_dst), tx);

                let fakeip_mgr = self.fakeip_manager.clone();
                let egress_mark = self.egress_mark;
                let sessions_cleanup = sessions.clone();
                tokio::spawn(async move {
                    let _conn_guard = is_fake.then(|| fakeip_mgr.track_conn(&dst_ip));
                    run_socks5_udp_session(
                        rx,
                        reply_socket,
                        proxy_addr,
                        target_host,
                        dst_port,
                        egress_mark,
                    )
                    .await;
                    let mut map = sessions_cleanup.lock();
                    if map
                        .get(&(peer_addr, orig_dst))
                        .is_some_and(|sender| sender.is_closed())
                    {
                        map.remove(&(peer_addr, orig_dst));
                    }
                });
            }
        }
    }

    fn create_transparent_listener(&self) -> io::Result<std::net::TcpListener> {
        let is_ipv6 = self.listen_addr.is_ipv6();
        let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };

        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        let _ = socket.set_reuse_port(true);
        socket.set_nonblocking(true)?;

        if is_ipv6 {
            let _ = socket.set_only_v6(false);
        }

        #[cfg(target_os = "linux")]
        {
            let fd = socket.as_raw_fd();
            let opt: libc::c_int = 1;
            unsafe {
                let ret_v4 = libc::setsockopt(
                    fd,
                    libc::SOL_IP,
                    libc::IP_TRANSPARENT,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&opt) as libc::socklen_t,
                );
                let ret_v6 = if is_ipv6 {
                    libc::setsockopt(
                        fd,
                        libc::SOL_IPV6,
                        libc::IPV6_TRANSPARENT,
                        &opt as *const _ as *const libc::c_void,
                        std::mem::size_of_val(&opt) as libc::socklen_t,
                    )
                } else {
                    0
                };

                if ret_v4 != 0 && ret_v6 != 0 {
                    let err = io::Error::last_os_error();
                    warn!(
                        "Failed to set IP_TRANSPARENT on TCP socket (CAP_NET_ADMIN required): {}. Continuing anyway...",
                        err
                    );
                } else {
                    debug!("Enabled IP_TRANSPARENT on TPROXY TCP listening socket");
                }
            }
        }

        socket.bind(&self.listen_addr.into())?;
        socket.listen(1024)?;
        Ok(socket.into())
    }

    fn create_transparent_udp_listener(&self) -> io::Result<std::net::UdpSocket> {
        let is_ipv6 = self.listen_addr.is_ipv6();
        let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };

        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        #[cfg(target_os = "linux")]
        let _ = socket.set_reuse_port(true);
        socket.set_nonblocking(true)?;

        if is_ipv6 {
            let _ = socket.set_only_v6(false);
        }

        #[cfg(target_os = "linux")]
        {
            let fd = socket.as_raw_fd();
            let opt: libc::c_int = 1;
            unsafe {
                let ret_v4 = libc::setsockopt(
                    fd,
                    libc::SOL_IP,
                    libc::IP_TRANSPARENT,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&opt) as libc::socklen_t,
                );
                let ret_v6 = if is_ipv6 {
                    libc::setsockopt(
                        fd,
                        libc::SOL_IPV6,
                        libc::IPV6_TRANSPARENT,
                        &opt as *const _ as *const libc::c_void,
                        std::mem::size_of_val(&opt) as libc::socklen_t,
                    )
                } else {
                    0
                };
                if ret_v4 != 0 && ret_v6 != 0 {
                    let err = io::Error::last_os_error();
                    warn!(
                        "Failed to set IP_TRANSPARENT on UDP socket (CAP_NET_ADMIN required): {}. Continuing anyway...",
                        err
                    );
                }

                let ret_orig_v4 = libc::setsockopt(
                    fd,
                    libc::SOL_IP,
                    libc::IP_RECVORIGDSTADDR,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&opt) as libc::socklen_t,
                );
                let ret_orig_v6 = if is_ipv6 {
                    libc::setsockopt(
                        fd,
                        libc::SOL_IPV6,
                        libc::IPV6_RECVORIGDSTADDR,
                        &opt as *const _ as *const libc::c_void,
                        std::mem::size_of_val(&opt) as libc::socklen_t,
                    )
                } else {
                    0
                };
                if ret_orig_v4 != 0 && ret_orig_v6 != 0 {
                    let err = io::Error::last_os_error();
                    warn!("Failed to set IP_RECVORIGDSTADDR on UDP socket: {}", err);
                }

                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_IP,
                    libc::IP_PKTINFO,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&opt) as libc::socklen_t,
                );
            }
        }

        socket.bind(&self.listen_addr.into())?;
        Ok(socket.into())
    }
}

async fn handle_tcp_connection(
    stream: TcpStream,
    peer_addr: SocketAddr,
    fakeip_manager: FakeIpManager,
    rules: RuleSet,
    egress_mark: Option<u32>,
) {
    let orig_dst = match stream.local_addr() {
        Ok(addr) => addr,
        Err(e) => {
            debug!("Failed to get local_addr from stream: {}", e);
            return;
        }
    };

    let dst_ip = orig_dst.ip().to_canonical();
    let dst_port = orig_dst.port();
    let is_fake = fakeip_manager.is_fake_ip(&dst_ip);

    let (target, target_host) = if is_fake {
        let domain = match fakeip_manager.get_domain(&dst_ip) {
            Some(d) => d,
            None => {
                debug!(
                    "Unrecognized fake IP {} (from {}): dropping connection",
                    dst_ip, peer_addr
                );
                return;
            }
        };
        let target = rules.match_domain(&domain).clone();
        (target, domain)
    } else {
        let target = rules.match_ip(&dst_ip).clone();
        if matches!(target, Target::Reject | Target::Ignore) {
            debug!(
                "Dst IP {} not accepted by any IP rule (or matched reject/ignore rule) from {}: dropping connection",
                dst_ip, peer_addr
            );
            return;
        }
        (target, dst_ip.to_string())
    };

    debug!(
        "TPROXY TCP connection from {} -> {} ({}:{}): target={}",
        peer_addr, dst_ip, target_host, dst_port, target
    );

    match target {
        Target::Reject | Target::Ignore => {
            debug!(
                "Rejecting connection to {} ({}:{})",
                target_host, dst_ip, dst_port
            );
        }
        Target::Direct => {
            let _conn_guard = is_fake.then(|| fakeip_manager.track_conn(&dst_ip));
            if let Err(e) = handle_direct(stream, &target_host, dst_port, egress_mark).await {
                log_tcp_outbound_error("Direct outbound", &target_host, dst_port, &e);
            }
        }
        Target::Http(proxy) => {
            let _conn_guard = is_fake.then(|| fakeip_manager.track_conn(&dst_ip));
            if let Err(e) =
                handle_http_proxy(stream, &proxy, &target_host, dst_port, egress_mark).await
            {
                log_tcp_outbound_error("HTTP proxy outbound", &target_host, dst_port, &e);
            }
        }
        Target::Socks5 { addr: proxy, .. } => {
            let _conn_guard = is_fake.then(|| fakeip_manager.track_conn(&dst_ip));
            if let Err(e) =
                handle_socks5_proxy(stream, &proxy, &target_host, dst_port, egress_mark).await
            {
                log_tcp_outbound_error("SOCKS5 proxy outbound", &target_host, dst_port, &e);
            }
        }
    }
}

enum DirectUdpTarget {
    Addr(SocketAddr),
    Domain(String, u16),
}

fn is_transient_udp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) || matches!(
        err.raw_os_error(),
        Some(libc::EMSGSIZE) | Some(libc::ENOBUFS) | Some(libc::ENOMEM)
    )
}

async fn run_direct_udp_session(
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    reply_socket: Arc<UdpSocket>,
    target: DirectUdpTarget,
    egress_mark: Option<u32>,
) {
    let candidate_addrs: Vec<SocketAddr> = match target {
        DirectUdpTarget::Addr(addr) => vec![addr],
        DirectUdpTarget::Domain(host, port) => {
            match tokio::time::timeout(
                DNS_LOOKUP_TIMEOUT,
                tokio::net::lookup_host((host.as_str(), port)),
            )
            .await
            {
                Ok(Ok(addrs)) => {
                    let list: Vec<SocketAddr> = addrs.collect();
                    if list.is_empty() {
                        warn!("No addresses found for direct UDP target {}", host);
                        return;
                    }
                    list
                }
                Ok(Err(e)) => {
                    warn!("DNS lookup failed for direct UDP target {}: {}", host, e);
                    return;
                }
                Err(_) => {
                    warn!("DNS lookup timed out for direct UDP target {}", host);
                    return;
                }
            }
        }
    };

    let mut outbound_socket = None;
    let mut last_err = None;
    for real_dst in candidate_addrs {
        match create_direct_outbound_socket(real_dst, egress_mark) {
            Ok(s) => {
                outbound_socket = Some(Arc::new(s));
                break;
            }
            Err(e) => {
                debug!(
                    "Failed to create direct outbound UDP socket to {}: {}",
                    real_dst, e
                );
                last_err = Some(e);
            }
        }
    }

    let outbound_socket = match outbound_socket {
        Some(s) => s,
        None => {
            if let Some(e) = last_err {
                warn!("Failed to create direct outbound UDP socket: {}", e);
            }
            return;
        }
    };

    relay_direct_udp(rx, reply_socket, outbound_socket, Duration::from_secs(60)).await;
}

async fn relay_direct_udp(
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    reply_socket: Arc<UdpSocket>,
    outbound_socket: Arc<UdpSocket>,
    idle_timeout: Duration,
) {
    let mut client_buf = vec![0u8; 65535];
    let mut recv_buf = vec![0u8; 65535];
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);
    let mut rx_open = true;

    loop {
        tokio::select! {
            biased;
            res = rx.recv(), if rx_open => {
                match res {
                    Some(data) => {
                        match outbound_socket.send(&data).await {
                            Ok(_) => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            }
                            Err(e) if is_transient_udp_error(&e) => {
                                debug!("Transient direct UDP outbound send error: {}", e);
                            }
                            Err(e) => {
                                debug!("Direct UDP outbound send error: {}", e);
                                break;
                            }
                        }
                    }
                    None => {
                        rx_open = false;
                    }
                }
            }
            // Subsequent packets for this 4-tuple are routed by Linux TPROXY
            // (NF_TPROXY_LOOKUP_ESTABLISHED) directly to the connected reply_socket.
            res = reply_socket.recv(&mut client_buf) => {
                match res {
                    Ok(n) => {
                        match outbound_socket.send(&client_buf[..n]).await {
                            Ok(_) => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            }
                            Err(e) if is_transient_udp_error(&e) => {
                                debug!("Transient direct UDP outbound send error: {}", e);
                            }
                            Err(e) => {
                                debug!("Direct UDP outbound send error: {}", e);
                                break;
                            }
                        }
                    }
                    Err(e) if is_transient_udp_error(&e) => {
                        debug!("Transient direct UDP reply_socket recv error: {}", e);
                    }
                    Err(e) => {
                        debug!("Direct UDP reply_socket recv error: {}", e);
                        break;
                    }
                }
            }
            res = outbound_socket.recv(&mut recv_buf) => {
                match res {
                    Ok(n) => {
                        match reply_socket.send(&recv_buf[..n]).await {
                            Ok(_) => {
                                sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                            }
                            Err(e) if is_transient_udp_error(&e) => {
                                debug!("Transient direct UDP reply_socket send error: {}", e);
                            }
                            Err(e) => {
                                debug!("Direct UDP reply_socket send error: {}", e);
                                break;
                            }
                        }
                    }
                    Err(e) if is_transient_udp_error(&e) => {
                        debug!("Transient direct UDP outbound recv error: {}", e);
                    }
                    Err(e) => {
                        debug!("Direct UDP outbound recv error: {}", e);
                        break;
                    }
                }
            }
            () = &mut sleep => {
                break;
            }
        }
    }
}

async fn run_socks5_udp_session(
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    reply_socket: Arc<UdpSocket>,
    proxy_addr: String,
    target_host: String,
    target_port: u16,
    egress_mark: Option<u32>,
) {
    let assoc = match socks5_udp_associate(&proxy_addr, egress_mark).await {
        Ok(a) => a,
        Err(e) => {
            warn!(
                "Failed to establish SOCKS5 UDP ASSOCIATE with {}: {}",
                proxy_addr, e
            );
            return;
        }
    };

    let outbound_socket = match create_direct_outbound_socket(assoc.relay_addr, egress_mark) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            warn!(
                "Failed to connect to SOCKS5 relay endpoint {}: {}",
                assoc.relay_addr, e
            );
            return;
        }
    };

    relay_socks5_udp(
        rx,
        reply_socket,
        outbound_socket,
        Some(assoc.tcp_stream),
        &target_host,
        target_port,
        Duration::from_secs(60),
    )
    .await;
}

async fn relay_socks5_udp(
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    reply_socket: Arc<UdpSocket>,
    outbound_socket: Arc<UdpSocket>,
    mut control_tcp: Option<TcpStream>,
    target_host: &str,
    target_port: u16,
    idle_timeout: Duration,
) {
    let mut client_buf = vec![0u8; 65535];
    let mut recv_buf = vec![0u8; 65535];
    let mut tcp_buf = [0u8; 16];
    let sleep = tokio::time::sleep(idle_timeout);
    tokio::pin!(sleep);
    let mut rx_open = true;

    loop {
        tokio::select! {
            biased;
            res = rx.recv(), if rx_open => {
                match res {
                    Some(payload) => {
                        if let Ok(packet) = encode_socks5_udp_packet(target_host, target_port, &payload) {
                            match outbound_socket.send(&packet).await {
                                Ok(_) => {
                                    sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                                }
                                Err(e) if is_transient_udp_error(&e) => {
                                    debug!("Transient SOCKS5 UDP outbound send error: {}", e);
                                }
                                Err(e) => {
                                    debug!("SOCKS5 UDP outbound send error: {}", e);
                                    break;
                                }
                            }
                        }
                    }
                    None => {
                        rx_open = false;
                    }
                }
            }
            // Subsequent packets for this 4-tuple are routed by Linux TPROXY
            // (NF_TPROXY_LOOKUP_ESTABLISHED) directly to the connected reply_socket.
            res = reply_socket.recv(&mut client_buf) => {
                match res {
                    Ok(n) => {
                        if let Ok(packet) = encode_socks5_udp_packet(target_host, target_port, &client_buf[..n]) {
                            match outbound_socket.send(&packet).await {
                                Ok(_) => {
                                    sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                                }
                                Err(e) if is_transient_udp_error(&e) => {
                                    debug!("Transient SOCKS5 UDP outbound send error: {}", e);
                                }
                                Err(e) => {
                                    debug!("SOCKS5 UDP outbound send error: {}", e);
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) if is_transient_udp_error(&e) => {
                        debug!("Transient SOCKS5 UDP reply_socket recv error: {}", e);
                    }
                    Err(e) => {
                        debug!("SOCKS5 UDP reply_socket recv error: {}", e);
                        break;
                    }
                }
            }
            res = outbound_socket.recv(&mut recv_buf) => {
                match res {
                    Ok(n) => {
                        if let Ok((data, _)) = decode_socks5_udp_packet(&recv_buf[..n]) {
                            match reply_socket.send(data).await {
                                Ok(_) => {
                                    sleep.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                                }
                                Err(e) if is_transient_udp_error(&e) => {
                                    debug!("Transient SOCKS5 UDP reply_socket send error: {}", e);
                                }
                                Err(e) => {
                                    debug!("SOCKS5 UDP reply_socket send error: {}", e);
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) if is_transient_udp_error(&e) => {
                        debug!("Transient SOCKS5 UDP outbound recv error: {}", e);
                    }
                    Err(e) => {
                        debug!("SOCKS5 UDP outbound recv error: {}", e);
                        break;
                    }
                }
            }
            // Per RFC 1928, a SOCKS5 UDP association terminates when its TCP control stream closes.
            res = async {
                match control_tcp.as_mut() {
                    Some(stream) => stream.read(&mut tcp_buf).await,
                    None => std::future::pending().await,
                }
            }, if control_tcp.is_some() => {
                match res {
                    Ok(0) => {
                        debug!("SOCKS5 UDP control TCP connection closed by proxy; ending session");
                        break;
                    }
                    Ok(_) => {
                        // Unexpected data on control stream; ignore and keep monitoring
                    }
                    Err(e) => {
                        debug!("SOCKS5 UDP control TCP connection error: {}; ending session", e);
                        break;
                    }
                }
            }
            () = &mut sleep => {
                break;
            }
        }
    }
}

fn create_transparent_reply_socket(
    orig_dst: SocketAddr,
    client_addr: SocketAddr,
    egress_mark: Option<u32>,
) -> io::Result<UdpSocket> {
    let orig_dst = SocketAddr::new(orig_dst.ip().to_canonical(), orig_dst.port());
    let client_addr = SocketAddr::new(client_addr.ip().to_canonical(), client_addr.port());

    let domain = if orig_dst.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_reuse_address(true)?;
    #[cfg(target_os = "linux")]
    let _ = socket.set_reuse_port(true);
    socket.set_nonblocking(true)?;

    if orig_dst.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }

    #[cfg(target_os = "linux")]
    {
        let fd = socket.as_raw_fd();
        let opt: libc::c_int = 1;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_IP,
                libc::IP_TRANSPARENT,
                &opt as *const _ as *const libc::c_void,
                std::mem::size_of_val(&opt) as libc::socklen_t,
            );
            if orig_dst.is_ipv6() {
                let _ = libc::setsockopt(
                    fd,
                    libc::SOL_IPV6,
                    libc::IPV6_TRANSPARENT,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&opt) as libc::socklen_t,
                );
            }
        }
        if let Some(mark) = egress_mark {
            let val: libc::c_int = mark as libc::c_int;
            unsafe {
                let ret = libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &val as *const _ as *const libc::c_void,
                    std::mem::size_of_val(&val) as libc::socklen_t,
                );
                if ret != 0 {
                    let err = io::Error::last_os_error();
                    warn!(
                        "Failed to set SO_MARK 0x{:x} on transparent UDP reply socket: {}",
                        mark, err
                    );
                }
            }
        }
    }

    socket.bind(&orig_dst.into())?;
    socket.connect(&client_addr.into())?;
    UdpSocket::from_std(socket.into())
}

fn create_direct_outbound_socket(
    target_addr: SocketAddr,
    egress_mark: Option<u32>,
) -> io::Result<UdpSocket> {
    let target_addr = SocketAddr::new(target_addr.ip().to_canonical(), target_addr.port());
    let domain = if target_addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };

    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    socket.set_nonblocking(true)?;

    #[cfg(target_os = "linux")]
    if let Some(mark) = egress_mark {
        let fd = socket.as_raw_fd();
        let val: libc::c_int = mark as libc::c_int;
        unsafe {
            let ret = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_MARK,
                &val as *const _ as *const libc::c_void,
                std::mem::size_of_val(&val) as libc::socklen_t,
            );
            if ret != 0 {
                let err = io::Error::last_os_error();
                warn!(
                    "Failed to set SO_MARK 0x{:x} on egress UDP socket: {}",
                    mark, err
                );
            }
        }
    }

    socket.connect(&target_addr.into())?;
    UdpSocket::from_std(socket.into())
}

#[cfg(target_os = "linux")]
pub fn recv_msg_with_orig_dst(
    fd: std::os::unix::io::RawFd,
    buf: &mut [u8],
    default_dst: SocketAddr,
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };

    let mut src_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut control_buf = [0u8; 512];

    let mut msghdr: libc::msghdr = unsafe { std::mem::zeroed() };
    msghdr.msg_name = &mut src_storage as *mut _ as *mut libc::c_void;
    msghdr.msg_namelen = std::mem::size_of_val(&src_storage) as libc::socklen_t;
    msghdr.msg_iov = &mut iov;
    msghdr.msg_iovlen = 1;
    msghdr.msg_control = control_buf.as_mut_ptr() as *mut libc::c_void;
    msghdr.msg_controllen = control_buf.len() as _;

    let ret = unsafe { libc::recvmsg(fd, &mut msghdr, libc::MSG_DONTWAIT) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = ret as usize;

    let peer_addr =
        sockaddr_to_socket_addr(&src_storage, msghdr.msg_namelen).unwrap_or(default_dst);

    let mut orig_dst = None;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msghdr);
        while !cmsg.is_null() {
            let level = (*cmsg).cmsg_level;
            let type_ = (*cmsg).cmsg_type;

            if level == libc::SOL_IP
                && (type_ == libc::IP_ORIGDSTADDR || type_ == libc::IP_RECVORIGDSTADDR)
            {
                let data_ptr = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in;
                let sin = *data_ptr;
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                orig_dst = Some(SocketAddr::from((ip, port)));
                break;
            } else if level == libc::SOL_IPV6
                && (type_ == libc::IPV6_ORIGDSTADDR || type_ == libc::IPV6_RECVORIGDSTADDR)
            {
                let data_ptr = libc::CMSG_DATA(cmsg) as *const libc::sockaddr_in6;
                let sin6 = *data_ptr;
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                orig_dst = Some(SocketAddr::from((ip, port)));
                break;
            }

            cmsg = libc::CMSG_NXTHDR(&msghdr, cmsg);
        }
    }

    Ok((n, peer_addr, orig_dst.unwrap_or(default_dst)))
}

#[cfg(not(target_os = "linux"))]
pub fn recv_msg_with_orig_dst(
    _fd: std::os::unix::io::RawFd,
    _buf: &mut [u8],
    default_dst: SocketAddr,
) -> io::Result<(usize, SocketAddr, SocketAddr)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TPROXY only supported on Linux",
    ))
}

fn sockaddr_to_socket_addr(
    storage: &libc::sockaddr_storage,
    _len: libc::socklen_t,
) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::from((ip, port)))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::from((ip, port)))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::DiskCache;
    use crate::rules::Rule;

    #[test]
    fn test_is_transient_udp_error() {
        assert!(is_transient_udp_error(&io::Error::from_raw_os_error(
            libc::EMSGSIZE
        )));
        assert!(is_transient_udp_error(&io::Error::from_raw_os_error(
            libc::ENOBUFS
        )));
        assert!(is_transient_udp_error(&io::Error::from_raw_os_error(
            libc::ENOMEM
        )));
        assert!(is_transient_udp_error(&io::Error::new(
            io::ErrorKind::WouldBlock,
            "would block"
        )));
        assert!(is_transient_udp_error(&io::Error::new(
            io::ErrorKind::Interrupted,
            "interrupted"
        )));
        assert!(!is_transient_udp_error(&io::Error::from_raw_os_error(
            libc::ECONNREFUSED
        )));
    }

    #[tokio::test]
    async fn test_relay_direct_udp_reads_from_both_rx_and_reply_socket() {
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbound_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let client_addr = client_sock.local_addr().unwrap();
        let reply_addr = reply_sock.local_addr().unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        client_sock.connect(reply_addr).await.unwrap();
        reply_sock.connect(client_addr).await.unwrap();
        outbound_sock.connect(server_addr).await.unwrap();

        // Mock remote UDP server that prefixes "echo:" to every received datagram
        let server_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..4 {
                let (n, src) = server_sock.recv_from(&mut buf).await.unwrap();
                let mut resp = b"echo:".to_vec();
                resp.extend_from_slice(&buf[..n]);
                server_sock.send_to(&resp, src).await.unwrap();
            }
        });

        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let reply_arc = Arc::new(reply_sock);
        let outbound_arc = Arc::new(outbound_sock);
        let relay_task = tokio::spawn(relay_direct_udp(
            rx,
            reply_arc,
            outbound_arc,
            Duration::from_secs(5),
        ));

        let mut recv_buf = [0u8; 2048];

        // 1. Initial packet delivered via TPROXY listener channel (rx)
        tx.send(b"quic-initial-1".to_vec()).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client_sock.recv(&mut recv_buf))
            .await
            .expect("timeout waiting for rx-forwarded reply")
            .unwrap();
        assert_eq!(&recv_buf[..n], b"echo:quic-initial-1");

        // 2. Subsequent packets delivered directly to connected reply_socket
        //    (matching Linux NF_TPROXY_LOOKUP_ESTABLISHED behavior)
        client_sock.send(b"quic-handshake-2").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client_sock.recv(&mut recv_buf))
            .await
            .expect("timeout waiting for reply_socket-forwarded reply")
            .unwrap();
        assert_eq!(&recv_buf[..n], b"echo:quic-handshake-2");

        // 3. Zero-length UDP datagram should not tear down the session
        client_sock.send(&[]).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client_sock.recv(&mut recv_buf))
            .await
            .expect("timeout waiting for zero-length reply")
            .unwrap();
        assert_eq!(&recv_buf[..n], b"echo:");

        // 4. Subsequent datagram continues working on the same session
        client_sock.send(b"quic-data-3").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client_sock.recv(&mut recv_buf))
            .await
            .expect("timeout waiting for post-empty reply")
            .unwrap();
        assert_eq!(&recv_buf[..n], b"echo:quic-data-3");

        server_task.await.unwrap();
        relay_task.abort();
    }

    #[tokio::test]
    async fn test_relay_socks5_udp_reads_from_both_rx_and_reply_socket() {
        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let reply_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socks5_relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbound_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let client_addr = client_sock.local_addr().unwrap();
        let reply_addr = reply_sock.local_addr().unwrap();
        let relay_addr = socks5_relay.local_addr().unwrap();

        client_sock.connect(reply_addr).await.unwrap();
        reply_sock.connect(client_addr).await.unwrap();
        outbound_sock.connect(relay_addr).await.unwrap();

        // Mock SOCKS5 UDP relay that decodes incoming packets and echoes them back
        let relay_server_task = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            for _ in 0..2 {
                let (n, src) = socks5_relay.recv_from(&mut buf).await.unwrap();
                let (payload, _dst) = decode_socks5_udp_packet(&buf[..n]).unwrap();
                let mut resp = b"s5:".to_vec();
                resp.extend_from_slice(payload);
                let encoded = encode_socks5_udp_packet("34.117.59.81", 443, &resp).unwrap();
                socks5_relay.send_to(&encoded, src).await.unwrap();
            }
        });

        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let reply_arc = Arc::new(reply_sock);
        let outbound_arc = Arc::new(outbound_sock);
        let session_task = tokio::spawn(async move {
            relay_socks5_udp(
                rx,
                reply_arc,
                outbound_arc,
                None,
                "34.117.59.81",
                443,
                Duration::from_secs(5),
            )
            .await;
        });

        let mut recv_buf = [0u8; 2048];

        // 1. Initial packet via listener channel (rx)
        tx.send(b"pkt1".to_vec()).await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client_sock.recv(&mut recv_buf))
            .await
            .expect("timeout waiting for SOCKS5 rx reply")
            .unwrap();
        assert_eq!(&recv_buf[..n], b"s5:pkt1");

        // 2. Follow-up packet directly on connected reply_socket
        client_sock.send(b"pkt2").await.unwrap();
        let n = tokio::time::timeout(Duration::from_secs(2), client_sock.recv(&mut recv_buf))
            .await
            .expect("timeout waiting for SOCKS5 reply_socket reply")
            .unwrap();
        assert_eq!(&recv_buf[..n], b"s5:pkt2");

        relay_server_task.await.unwrap();
        session_task.abort();
    }

    #[tokio::test]
    async fn test_relay_socks5_udp_exits_when_control_tcp_closes() {
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ctrl_addr = ctrl_listener.local_addr().unwrap();

        let reply_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outbound_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let (ctrl_client, ctrl_server_res) =
            tokio::join!(TcpStream::connect(ctrl_addr), ctrl_listener.accept());
        let ctrl_client = ctrl_client.unwrap();
        let (ctrl_server, _) = ctrl_server_res.unwrap();

        let (_tx, rx) = tokio::sync::mpsc::channel(4);
        let session_task = tokio::spawn(async move {
            relay_socks5_udp(
                rx,
                Arc::new(reply_sock),
                Arc::new(outbound_sock),
                Some(ctrl_client),
                "1.1.1.1",
                443,
                Duration::from_secs(60),
            )
            .await;
        });

        // Closing the SOCKS5 control TCP connection should immediately end the UDP session
        drop(ctrl_server);
        tokio::time::timeout(Duration::from_secs(2), session_task)
            .await
            .expect("UDP session did not exit after SOCKS5 control TCP close")
            .unwrap();
    }

    #[tokio::test]
    async fn test_udp_fast_path_full_channel_does_not_recreate_session() {
        let temp_dir = std::env::temp_dir().join("fitproxy_test_udp_full_channel");
        let _ = std::fs::create_dir_all(&temp_dir);
        let cache = Arc::new(DiskCache::new(temp_dir.join("cache.jsonl")));
        let fakeip_mgr = FakeIpManager::new(
            "198.18.0.0/15".parse().unwrap(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            HashMap::new(),
            cache,
        );
        // Reject rule ensures that if handle_udp_packet wrongly falls through on Full,
        // it won't create a socket, whereas we check that the existing tx stays untouched.
        let rules = RuleSet::new(vec![Rule::parse("0.0.0.0/0=reject").unwrap()]);
        let server = TproxyServer::new("127.0.0.1:7080".parse().unwrap(), fakeip_mgr, rules, None);

        let peer: SocketAddr = "192.168.50.1:44156".parse().unwrap();
        let dst: SocketAddr = "34.117.59.81:443".parse().unwrap();
        let sessions: UdpSessionMap = Arc::new(parking_lot::Mutex::new(HashMap::new()));

        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(b"first".to_vec()).unwrap();
        sessions.lock().insert((peer, dst), tx);

        // Channel is now full; handle_udp_packet must drop the packet and keep the session entry
        server.handle_udp_packet(peer, dst, b"overflow".to_vec(), &sessions);
        assert!(sessions.lock().contains_key(&(peer, dst)));
        assert_eq!(rx.recv().await.unwrap(), b"first");
        assert!(rx.try_recv().is_err());

        // Drop receiver so channel is closed; handle_udp_packet must clean up the stale entry
        drop(rx);
        server.handle_udp_packet(peer, dst, b"after-close".to_vec(), &sessions);
        assert!(!sessions.lock().contains_key(&(peer, dst)));

        let _ = std::fs::remove_dir_all(temp_dir);
    }
}
