use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

use crate::outbound::{PROXY_HANDSHAKE_TIMEOUT, connect_tcp, format_authority, relay_tcp};

const MAX_HTTP_HEADER_SIZE: usize = 8192;

pub async fn handle_http_proxy(
    mut client_stream: TcpStream,
    proxy_addr: &str,
    target_host: &str,
    port: u16,
    egress_mark: Option<u32>,
) -> io::Result<()> {
    debug!(
        "Connecting to HTTP proxy {} for {}:{}",
        proxy_addr, target_host, port
    );
    let mut proxy_stream = connect_tcp(proxy_addr, egress_mark).await?;

    let authority = format_authority(target_host, port);
    let connect_req = format!(
        "CONNECT {} HTTP/1.1\r\nHost: {}\r\nProxy-Connection: Keep-Alive\r\n\r\n",
        authority, authority
    );

    let leftover = tokio::time::timeout(PROXY_HANDSHAKE_TIMEOUT, async {
        proxy_stream.write_all(connect_req.as_bytes()).await?;

        // Read HTTP response header up to \r\n\r\n in chunks, preserving any
        // early tunnel payload bytes that arrive in the same TCP segment.
        let mut buf = Vec::with_capacity(1024);
        let mut tmp = [0u8; 1024];
        let header_end = loop {
            let n = proxy_stream.read(&mut tmp).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "HTTP proxy closed connection during CONNECT handshake",
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > MAX_HTTP_HEADER_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "HTTP proxy response header too large",
                ));
            }
        };

        let resp_str = String::from_utf8_lossy(&buf[..header_end]);
        let status_line = resp_str.lines().next().unwrap_or_default();
        if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
            return Err(io::Error::other(format!(
                "HTTP proxy CONNECT rejected: {}",
                status_line
            )));
        }

        Ok::<Vec<u8>, io::Error>(buf[header_end..].to_vec())
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "HTTP proxy CONNECT handshake with {} timed out",
                proxy_addr
            ),
        )
    })??;

    if !leftover.is_empty() {
        client_stream.write_all(&leftover).await?;
    }

    debug!(
        "HTTP proxy handshake established for {}:{}",
        target_host, port
    );
    relay_tcp(client_stream, proxy_stream).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_http_connect_preserves_early_payload_after_headers() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();

        let client_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_listener.local_addr().unwrap();

        // Mock HTTP proxy that coalesces "200 Connection Established" and server banner
        let proxy_task = tokio::spawn(async move {
            let (mut s, _) = proxy_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 512];
            let n = s.read(&mut req_buf).await.unwrap();
            assert!(String::from_utf8_lossy(&req_buf[..n]).starts_with("CONNECT example.com:443"));
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY-BANNER")
                .await
                .unwrap();
            s.shutdown().await.unwrap();
        });

        let client_task = tokio::spawn(async move {
            let mut c = TcpStream::connect(client_addr).await.unwrap();
            let mut resp = Vec::new();
            c.read_to_end(&mut resp).await.unwrap();
            assert_eq!(&resp, b"EARLY-BANNER");
        });

        let (accepted_client, _) = client_listener.accept().await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(2),
            handle_http_proxy(
                accepted_client,
                &proxy_addr.to_string(),
                "example.com",
                443,
                None,
            ),
        )
        .await
        .expect("HTTP proxy relay timed out")
        .unwrap();

        proxy_task.await.unwrap();
        client_task.await.unwrap();
    }
}
