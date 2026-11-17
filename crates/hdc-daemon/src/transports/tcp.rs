//! Daemon TCP session listener (`HdcDaemonTCP`) and UDP port 8710 LAN discovery responder.

use hdc_core::transport::tcp::TcpSessionTransport;
use hdc_core::transport::SessionTransport;
use hdc_core::Result;
use hdc_proto::constants::{DEFAULT_PORT, HANDSHAKE_MESSAGE};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::net::{TcpListener, UdpSocket};

pub struct DaemonTcpListener {
    listener: TcpListener,
    local_addr: SocketAddr,
}

impl DaemonTcpListener {
    pub async fn bind(bind_addr: SocketAddr) -> Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn accept(&self) -> Result<(Box<dyn SessionTransport>, SocketAddr)> {
        let (stream, peer) = self.listener.accept().await?;
        Ok((Box::new(TcpSessionTransport::new(stream)), peer))
    }
}

/// Responds to UDP `"OHOS HDC"` broadcast probes on `udp_port` (usually `DEFAULT_PORT = 8710`)
/// with `"OHOS HDC-<daemon_tcp_port>"` (`HdcDaemonTCP::RecvUDP`/`TransmitConfig` in
/// `src/daemon/daemon_tcp.cpp`).
///
/// Upstream always replies to `srcIP:8710` (`DEFAULT_PORT`), *not* to the source port, and
/// always starts this responder whenever TCP is enabled. An `udp_port` of `0` binds an
/// ephemeral port (host tests), while production callers use [`DEFAULT_PORT`].
pub async fn serve_udp_discovery_responder(
    udp_port: u16,
    daemon_tcp_port: u16,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()> {
    let port = if udp_port == 0 {
        DEFAULT_PORT
    } else {
        udp_port
    };
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)).await?;
    let reply = format!("{HANDSHAKE_MESSAGE}-{daemon_tcp_port}");
    let mut buf = [0u8; 256];
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            res = sock.recv_from(&mut buf) => {
                let Ok((n, src)) = res else { break; };
                if &buf[..n] == HANDSHAKE_MESSAGE.as_bytes() {
                    // daemon_tcp.cpp:55-68 -> `uv_ip4_addr(srcIP, DEFAULT_PORT)`.
                    let dest = SocketAddr::new(src.ip(), DEFAULT_PORT);
                    let _ = sock.send_to(reply.as_bytes(), dest).await;
                }
            }
        }
    }
    Ok(())
}
