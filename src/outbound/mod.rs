use socket2::{SockRef, TcpKeepalive};
use std::io;
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tracing::{debug, warn};

pub mod direct;
pub mod http;
pub mod socks5;

pub use direct::handle_direct;
pub use http::handle_http_proxy;
pub use socks5::{
    Socks5UdpAssociation, decode_socks5_udp_packet, encode_socks5_udp_packet, handle_socks5_proxy,
    socks5_udp_associate,
};

pub const DNS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
pub const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
pub const PROXY_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub const TCP_HALF_CLOSE_TIMEOUT: Duration = Duration::from_secs(30);

const TCP_KEEPALIVE_TIME: Duration = Duration::from_secs(60);
const TCP_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
const TCP_KEEPALIVE_RETRIES: u32 = 4;
const RELAY_BUF_SIZE: usize = 16 * 1024;

pub fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

/// Enable TCP_NODELAY and OS-level TCP keepalive so dead peers (sleeping clients,
/// dropped NAT state, silent firewalls) are cleaned up instead of leaking FDs forever.
pub fn configure_tcp_stream(stream: &TcpStream) {
    if let Err(e) = stream.set_nodelay(true) {
        debug!("Failed to set TCP_NODELAY: {}", e);
    }

    let keepalive = TcpKeepalive::new()
        .with_time(TCP_KEEPALIVE_TIME)
        .with_interval(TCP_KEEPALIVE_INTERVAL)
        .with_retries(TCP_KEEPALIVE_RETRIES);

    let sock_ref = SockRef::from(stream);
    if let Err(e) = sock_ref.set_tcp_keepalive(&keepalive) {
        debug!("Failed to set TCP keepalive: {}", e);
    }
}

/// Interleave IPv6 and IPv4 addresses (RFC 8305 Happy Eyeballs style) so a blackholed
/// address family does not delay fallback to the working address family.
fn interleave_addrs(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() {
            v6.push(addr);
        } else {
            v4.push(addr);
        }
    }

    let mut result = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        match (i6.next(), i4.next()) {
            (Some(a), Some(b)) => {
                result.push(a);
                result.push(b);
            }
            (Some(a), None) => result.push(a),
            (None, Some(b)) => result.push(b),
            (None, None) => break,
        }
    }
    result
}

async fn connect_single_addr(
    addr: SocketAddr,
    egress_mark: Option<u32>,
) -> io::Result<TcpStream> {
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6()?
    } else {
        tokio::net::TcpSocket::new_v4()?
    };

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
                    "Failed to set SO_MARK 0x{:x} on egress TCP socket: {}",
                    mark, err
                );
            } else {
                debug!("Set SO_MARK 0x{:x} on egress socket", mark);
            }
        }
    }

    let stream = socket.connect(addr).await?;
    configure_tcp_stream(&stream);
    Ok(stream)
}

pub async fn connect_host(
    host: &str,
    port: u16,
    egress_mark: Option<u32>,
) -> io::Result<TcpStream> {
    let authority = format_authority(host, port);
    connect_tcp(&authority, egress_mark).await
}

pub async fn connect_tcp(target: &str, egress_mark: Option<u32>) -> io::Result<TcpStream> {
    connect_tcp_with_timeout(target, egress_mark, TCP_CONNECT_TIMEOUT).await
}

pub async fn connect_tcp_with_timeout(
    target: &str,
    egress_mark: Option<u32>,
    connect_timeout: Duration,
) -> io::Result<TcpStream> {
    // Fast path: raw IP:port avoids lookup_host / spawn_blocking completely
    if let Ok(addr) = target.parse::<SocketAddr>() {
        return tokio::time::timeout(connect_timeout, connect_single_addr(addr, egress_mark))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("TCP connect to {} timed out after {:?}", addr, connect_timeout),
                )
            })?;
    }

    let addrs: Vec<SocketAddr> =
        tokio::time::timeout(DNS_LOOKUP_TIMEOUT, tokio::net::lookup_host(target))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("DNS lookup for {} timed out", target),
                )
            })??
            .collect();

    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("Unable to resolve target: {}", target),
        ));
    }

    if addrs.len() == 1 {
        let addr = addrs[0];
        return tokio::time::timeout(connect_timeout, connect_single_addr(addr, egress_mark))
            .await
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("TCP connect to {} timed out after {:?}", addr, connect_timeout),
                )
            })?;
    }

    // Multiple addresses: Happy Eyeballs staggered racing bounded by connect_timeout
    let ordered = interleave_addrs(addrs);
    let deadline = tokio::time::Instant::now() + connect_timeout;
    let mut join_set: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut next_idx = 0usize;
    let mut last_err = None;

    join_set.spawn(connect_single_addr(ordered[next_idx], egress_mark));
    next_idx += 1;

    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "TCP connect to {} timed out after {:?}",
                        target, connect_timeout
                    ),
                )
            }));
        }

        if next_idx < ordered.len() {
            let stagger_until = (now + HAPPY_EYEBALLS_DELAY).min(deadline);
            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok(Ok(stream))) => return Ok(stream),
                        Some(Ok(Err(e))) => {
                            last_err = Some(e);
                            // Previous attempt failed immediately; start the next one right away
                            join_set.spawn(connect_single_addr(ordered[next_idx], egress_mark));
                            next_idx += 1;
                        }
                        Some(Err(e)) => {
                            last_err = Some(io::Error::other(format!("connect task failed: {}", e)));
                            join_set.spawn(connect_single_addr(ordered[next_idx], egress_mark));
                            next_idx += 1;
                        }
                        None => {
                            join_set.spawn(connect_single_addr(ordered[next_idx], egress_mark));
                            next_idx += 1;
                        }
                    }
                }
                () = tokio::time::sleep_until(stagger_until) => {
                    join_set.spawn(connect_single_addr(ordered[next_idx], egress_mark));
                    next_idx += 1;
                }
            }
        } else {
            tokio::select! {
                res = join_set.join_next() => {
                    match res {
                        Some(Ok(Ok(stream))) => return Ok(stream),
                        Some(Ok(Err(e))) => last_err = Some(e),
                        Some(Err(e)) => last_err = Some(io::Error::other(format!("connect task failed: {}", e))),
                        None => break,
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    return Err(last_err.unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("TCP connect to {} timed out after {:?}", target, connect_timeout),
                        )
                    }));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("Unable to connect to: {}", target),
        )
    }))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirState {
    Open,
    HalfClosed,
    Aborted,
}

async fn copy_direction<R, W>(
    mut reader: R,
    mut writer: W,
    my_state: tokio::sync::watch::Sender<DirState>,
    mut peer_state: tokio::sync::watch::Receiver<DirState>,
    half_close_timeout: Duration,
) -> io::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; RELAY_BUF_SIZE];
    let mut total = 0u64;

    loop {
        let state = *peer_state.borrow();
        let read_res = match state {
            DirState::Aborted => return Ok(total),
            DirState::Open => {
                tokio::select! {
                    res = reader.read(&mut buf) => res,
                    changed = peer_state.changed() => {
                        if changed.is_ok() || *peer_state.borrow() != DirState::Open {
                            continue;
                        }
                        return Ok(total);
                    }
                }
            }
            DirState::HalfClosed => {
                let mut peer_closed = false;
                let res = tokio::select! {
                    res = tokio::time::timeout(half_close_timeout, reader.read(&mut buf)) => {
                        match res {
                            Ok(r) => Some(r),
                            Err(_) => {
                                debug!(
                                    "Closing half-closed TCP relay after {:?} inactivity",
                                    half_close_timeout
                                );
                                let _ = writer.shutdown().await;
                                return Ok(total);
                            }
                        }
                    }
                    changed = peer_state.changed(), if !peer_closed => {
                        match changed {
                            Ok(()) if *peer_state.borrow() == DirState::Aborted => {
                                return Ok(total);
                            }
                            Ok(()) => None,
                            Err(_) => {
                                peer_closed = true;
                                if *peer_state.borrow() == DirState::Aborted {
                                    return Ok(total);
                                }
                                None
                            }
                        }
                    }
                };
                match res {
                    Some(r) => r,
                    None if peer_closed => {
                        // Peer task already exited cleanly after half-close; finish draining with timeout.
                        match tokio::time::timeout(half_close_timeout, reader.read(&mut buf)).await {
                            Ok(r) => r,
                            Err(_) => {
                                debug!(
                                    "Closing half-closed TCP relay after {:?} inactivity",
                                    half_close_timeout
                                );
                                let _ = writer.shutdown().await;
                                return Ok(total);
                            }
                        }
                    }
                    None => continue,
                }
            }
        };

        let n = match read_res {
            Ok(0) => {
                let _ = writer.shutdown().await;
                let _ = my_state.send(DirState::HalfClosed);
                return Ok(total);
            }
            Ok(n) => n,
            Err(e) => {
                let _ = my_state.send(DirState::Aborted);
                return Err(e);
            }
        };

        let write_res = if *peer_state.borrow() == DirState::HalfClosed {
            match tokio::time::timeout(half_close_timeout, writer.write_all(&buf[..n])).await {
                Ok(r) => r,
                Err(_) => {
                    let _ = my_state.send(DirState::Aborted);
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "TCP half-close write timed out",
                    ));
                }
            }
        } else {
            writer.write_all(&buf[..n]).await
        };

        if let Err(e) = write_res {
            let _ = my_state.send(DirState::Aborted);
            return Err(e);
        }
        total += n as u64;
    }
}

/// Bidirectional TCP relay with TCP_NODELAY, SO_KEEPALIVE, and a bounded half-close
/// drain timeout so stuck half-closed connections cannot leak file descriptors forever.
pub async fn relay_tcp(client: TcpStream, target: TcpStream) -> io::Result<()> {
    relay_tcp_with_half_close_timeout(client, target, TCP_HALF_CLOSE_TIMEOUT).await
}

pub async fn relay_tcp_with_half_close_timeout(
    mut client: TcpStream,
    mut target: TcpStream,
    half_close_timeout: Duration,
) -> io::Result<()> {
    configure_tcp_stream(&client);
    configure_tcp_stream(&target);

    let (client_rx, client_tx) = client.split();
    let (target_rx, target_tx) = target.split();

    let (c2t_tx, c2t_rx) = tokio::sync::watch::channel(DirState::Open);
    let (t2c_tx, t2c_rx) = tokio::sync::watch::channel(DirState::Open);

    let (c2t_res, t2c_res) = tokio::join!(
        copy_direction(client_rx, target_tx, c2t_tx, t2c_rx, half_close_timeout),
        copy_direction(target_rx, client_tx, t2c_tx, c2t_rx, half_close_timeout),
    );

    c2t_res?;
    t2c_res?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn test_interleave_addrs_happy_eyeballs() {
        let addrs: Vec<SocketAddr> = vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            "1.1.1.1:443".parse().unwrap(),
            "8.8.8.8:443".parse().unwrap(),
        ];
        let interleaved = interleave_addrs(addrs);
        assert_eq!(
            interleaved,
            vec![
                "[2001:db8::1]:443".parse::<SocketAddr>().unwrap(),
                "1.1.1.1:443".parse::<SocketAddr>().unwrap(),
                "[2001:db8::2]:443".parse::<SocketAddr>().unwrap(),
                "8.8.8.8:443".parse::<SocketAddr>().unwrap(),
            ]
        );
    }

    #[tokio::test]
    async fn test_relay_tcp_closes_stuck_half_closed_connection() {
        let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_listener.local_addr().unwrap();

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();

        // Remote server reads request, sends response, then NEVER closes its write side
        let server_task = tokio::spawn(async move {
            let (mut s, _) = server_listener.accept().await.unwrap();
            let mut req = [0u8; 4];
            s.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"ping");
            s.write_all(b"pong").await.unwrap();
            // Hold open indefinitely to simulate stuck half-closed peer
            tokio::time::sleep(Duration::from_secs(30)).await;
        });

        let client_task = tokio::spawn(async move {
            let mut c = TcpStream::connect(client_addr).await.unwrap();
            c.write_all(b"ping").await.unwrap();
            // Client half-closes immediately after sending request
            c.shutdown().await.unwrap();
            let mut resp = [0u8; 4];
            c.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong");
            // Wait for relay to eventually close
            let mut extra = [0u8; 1];
            let n = c.read(&mut extra).await.unwrap_or(0);
            assert_eq!(n, 0);
        });

        let (proxy_client, _) = client_listener.accept().await.unwrap();
        let proxy_target = TcpStream::connect(server_addr).await.unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(2),
            relay_tcp_with_half_close_timeout(
                proxy_client,
                proxy_target,
                Duration::from_millis(150),
            ),
        )
        .await
        .expect("relay_tcp should finish within half-close timeout");
        assert!(res.is_ok());

        client_task.await.unwrap();
        server_task.abort();
    }
}
