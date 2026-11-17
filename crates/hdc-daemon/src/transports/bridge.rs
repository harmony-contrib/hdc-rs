//! Emulator bridge transport adapter (`HdcDaemonBridge`).

use hdc_core::transport::tcp::TcpSessionTransport;
use hdc_core::transport::SessionTransport;
use hdc_core::Result;
use std::net::SocketAddr;
use tokio::net::TcpStream;

pub struct BridgeDaemonTransport;

impl BridgeDaemonTransport {
    pub async fn connect_bridge(addr: SocketAddr) -> Result<Box<dyn SessionTransport>> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Box::new(TcpSessionTransport::new(stream)))
    }
}
