use std::io;
use tokio::net::TcpStream;
use tracing::debug;

use crate::outbound::{connect_host, relay_tcp};

pub async fn handle_direct(
    client_stream: TcpStream,
    target_host: &str,
    port: u16,
    egress_mark: Option<u32>,
) -> io::Result<()> {
    debug!("Connecting directly to {}:{}", target_host, port);

    let target_stream = connect_host(target_host, port, egress_mark).await?;
    relay_tcp(client_stream, target_stream).await
}
