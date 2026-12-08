use simple_dns::{
    CLASS, Packet, PacketFlag, QTYPE, ResourceRecord, TYPE,
    rdata::{A, AAAA, RData},
};
use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{debug, error, info, warn};

use crate::fakeip::FakeIpManager;
use crate::rules::RuleSet;

const DNS_TCP_IO_TIMEOUT: Duration = Duration::from_secs(10);
const DNS_RESOURCE_BACKOFF: Duration = Duration::from_millis(50);
const DNS_ERROR_BACKOFF: Duration = Duration::from_millis(10);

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

pub struct DnsServer {
    listen_addr: SocketAddr,
    fakeip_manager: FakeIpManager,
    rules: RuleSet,
}

impl DnsServer {
    pub fn new(listen_addr: SocketAddr, fakeip_manager: FakeIpManager, rules: RuleSet) -> Self {
        DnsServer {
            listen_addr,
            fakeip_manager,
            rules,
        }
    }

    fn bind_udp(&self) -> io::Result<UdpSocket> {
        let is_ipv6 = self.listen_addr.is_ipv6();
        let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        if is_ipv6 {
            let _ = socket.set_only_v6(false);
        }
        socket.bind(&self.listen_addr.into())?;
        UdpSocket::from_std(socket.into())
    }

    fn bind_tcp(&self) -> io::Result<TcpListener> {
        let is_ipv6 = self.listen_addr.is_ipv6();
        let domain = if is_ipv6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_reuse_address(true)?;
        socket.set_nonblocking(true)?;
        if is_ipv6 {
            let _ = socket.set_only_v6(false);
        }
        socket.bind(&self.listen_addr.into())?;
        socket.listen(1024)?;
        TcpListener::from_std(socket.into())
    }

    pub async fn run(self: Arc<Self>) -> std::io::Result<()> {
        let udp_socket = self.bind_udp()?;
        let tcp_listener = self.bind_tcp()?;
        info!("DNS server listening on UDP and TCP {}", self.listen_addr);

        let this_udp = self.clone();
        let udp_task = tokio::spawn(async move {
            this_udp.run_udp(udp_socket).await;
        });

        let this_tcp = self.clone();
        let tcp_task = tokio::spawn(async move {
            this_tcp.run_tcp(tcp_listener).await;
        });

        tokio::select! {
            res = udp_task => {
                if let Err(e) = res {
                    error!("DNS UDP task terminated: {}", e);
                }
            }
            res = tcp_task => {
                if let Err(e) = res {
                    error!("DNS TCP task terminated: {}", e);
                }
            }
        }

        Ok(())
    }

    async fn run_udp(&self, socket: UdpSocket) {
        let mut buf = vec![0u8; 4096];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((len, peer)) => {
                    let data = &buf[..len];
                    if let Some(resp_bytes) = self.handle_query(data) {
                        if let Err(e) = socket.send_to(&resp_bytes, peer).await {
                            warn!("Failed to send DNS UDP response to {}: {}", peer, e);
                        }
                    }
                }
                Err(e) if is_resource_exhaustion_error(&e) => {
                    error!("DNS UDP recv resource exhaustion: {}; backing off", e);
                    tokio::time::sleep(DNS_RESOURCE_BACKOFF).await;
                }
                Err(e) => {
                    warn!("DNS UDP recv error: {}; continuing", e);
                    tokio::time::sleep(DNS_ERROR_BACKOFF).await;
                }
            }
        }
    }

    async fn run_tcp(&self, listener: TcpListener) {
        loop {
            match listener.accept().await {
                Ok((mut stream, _peer)) => {
                    let _ = stream.set_nodelay(true);
                    let this = self.clone_self();
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 2];
                        loop {
                            let read_len = tokio::time::timeout(
                                DNS_TCP_IO_TIMEOUT,
                                stream.read_exact(&mut len_buf),
                            )
                            .await;
                            if !matches!(read_len, Ok(Ok(_))) {
                                break;
                            }
                            let msg_len = u16::from_be_bytes(len_buf) as usize;
                            if msg_len == 0 {
                                break;
                            }
                            let mut msg_buf = vec![0u8; msg_len];
                            let read_msg = tokio::time::timeout(
                                DNS_TCP_IO_TIMEOUT,
                                stream.read_exact(&mut msg_buf),
                            )
                            .await;
                            if !matches!(read_msg, Ok(Ok(_))) {
                                break;
                            }

                            if let Some(resp_bytes) = this.handle_query(&msg_buf) {
                                if resp_bytes.len() > u16::MAX as usize {
                                    break;
                                }
                                let resp_len = resp_bytes.len() as u16;
                                let write_res =
                                    tokio::time::timeout(DNS_TCP_IO_TIMEOUT, async {
                                        stream.write_all(&resp_len.to_be_bytes()).await?;
                                        stream.write_all(&resp_bytes).await
                                    })
                                    .await;
                                if !matches!(write_res, Ok(Ok(()))) {
                                    break;
                                }
                            }
                        }
                    });
                }
                Err(e) if is_transient_accept_error(&e) => {
                    debug!("Transient DNS TCP accept error: {}", e);
                }
                Err(e) if is_resource_exhaustion_error(&e) => {
                    error!(
                        "DNS TCP accept resource exhaustion (check ulimit -n): {}; backing off",
                        e
                    );
                    tokio::time::sleep(DNS_RESOURCE_BACKOFF).await;
                }
                Err(e) => {
                    warn!("DNS TCP accept error: {}; continuing", e);
                    tokio::time::sleep(DNS_ERROR_BACKOFF).await;
                }
            }
        }
    }

    fn clone_self(&self) -> Arc<Self> {
        Arc::new(DnsServer {
            listen_addr: self.listen_addr,
            fakeip_manager: self.fakeip_manager.clone(),
            rules: self.rules.clone(),
        })
    }

    pub fn handle_query(&self, data: &[u8]) -> Option<Vec<u8>> {
        let req = match Packet::parse(data) {
            Ok(p) => p,
            Err(e) => {
                debug!("Failed to parse DNS query: {}", e);
                return None;
            }
        };

        let mut reply = Packet::new_reply(req.id());
        reply.questions = req.questions.clone();
        let mut flags = PacketFlag::RECURSION_AVAILABLE;
        if req.has_flags(PacketFlag::RECURSION_DESIRED) {
            flags |= PacketFlag::RECURSION_DESIRED;
        }
        reply.set_flags(flags);

        for question in &req.questions {
            let qname = question.qname.to_string();
            let domain = qname.trim().trim_end_matches('.').to_ascii_lowercase();

            // Check if domain is allowed by proxy rules
            if !self.rules.is_allowed(&domain) {
                debug!("DNS query for '{}' rejected by rules", domain);
                // Return NODATA (NOERROR with 0 answer) so client fails immediately
                continue;
            }

            match question.qtype {
                QTYPE::TYPE(TYPE::A) => {
                    if let Some(fake_ip) = self.fakeip_manager.lookup_or_allocate(&domain) {
                        match fake_ip {
                            IpAddr::V4(v4) => {
                                debug!("DNS resolved '{}' (A) -> {}", domain, v4);
                                let record = ResourceRecord::new(
                                    question.qname.clone(),
                                    CLASS::IN,
                                    3, // 3-second TTL for fake IP
                                    RData::A(A { address: v4.into() }),
                                );
                                reply.answers.push(record);
                            }
                            IpAddr::V6(_) => {
                                debug!("DNS A query for IPv6-pool domain '{}' -> NODATA", domain);
                            }
                        }
                    } else {
                        warn!("Failed to allocate fake IP for '{}'", domain);
                    }
                }
                QTYPE::TYPE(TYPE::AAAA) => {
                    if let Some(fake_ip) = self.fakeip_manager.lookup_or_allocate(&domain) {
                        match fake_ip {
                            IpAddr::V6(v6) => {
                                debug!("DNS resolved '{}' (AAAA) -> {}", domain, v6);
                                let record = ResourceRecord::new(
                                    question.qname.clone(),
                                    CLASS::IN,
                                    3, // 3-second TTL for fake IP
                                    RData::AAAA(AAAA { address: v6.into() }),
                                );
                                reply.answers.push(record);
                            }
                            IpAddr::V4(_) => {
                                debug!(
                                    "DNS AAAA query for IPv4-pool domain '{}' -> NODATA",
                                    domain
                                );
                            }
                        }
                    } else {
                        warn!("Failed to allocate fake IP for '{}'", domain);
                    }
                }
                _ => {
                    // Other types (HTTPS, TXT, etc.): return empty answer
                    debug!(
                        "DNS query type {:?} for '{}' -> NODATA",
                        question.qtype, domain
                    );
                }
            }
        }

        match reply.build_bytes_vec_compressed() {
            Ok(bytes) => Some(bytes),
            Err(e) => {
                warn!("Failed to build DNS response packet: {}", e);
                None
            }
        }
    }
}
