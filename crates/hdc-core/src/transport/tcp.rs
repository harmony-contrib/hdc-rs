//! TCP session transport with optional TLS 1.3 PSK record layer and UDP LAN discovery.

use super::{BoxFuture, SessionTransport};
use crate::config::parse_connect_key_ip_port;
use crate::crypto::{Tls13PskClient, Tls13PskServer};
use crate::{HdcError, Result};
use hdc_proto::constants::{DEFAULT_PORT, HANDSHAKE_MESSAGE};
use hdc_proto::{ConnType, SessionFrame};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

enum TlsLayer {
    Plain,
    Client(Tls13PskClient),
    Server(Tls13PskServer),
}

pub struct TcpSessionTransport {
    stream: TcpStream,
    plain_buf: Vec<u8>,
    tls: TlsLayer,
}

impl TcpSessionTransport {
    pub fn new(stream: TcpStream) -> Self {
        let _ = stream.set_nodelay(true);
        Self {
            stream,
            plain_buf: Vec::with_capacity(64 * 1024),
            tls: TlsLayer::Plain,
        }
    }

    pub async fn connect(connect_key: &str) -> Result<Self> {
        let (host, port) = parse_connect_key_ip_port(connect_key)
            .ok_or_else(|| HdcError::InvalidArgument(format!("invalid TCP target key: {connect_key}")))?;
        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| HdcError::Timeout(format!("TCP connect timeout: {connect_key}")))??;
        Ok(Self::new(stream))
    }

    pub fn into_inner(self) -> TcpStream {
        self.stream
    }
}

impl SessionTransport for TcpSessionTransport {
    fn conn_type(&self) -> ConnType {
        ConnType::Tcp
    }

    fn enable_tls_client(&mut self, tls: Tls13PskClient) {
        self.tls = TlsLayer::Client(tls);
    }

    fn enable_tls_server(&mut self, tls: Tls13PskServer) {
        self.tls = TlsLayer::Server(tls);
    }

    fn is_tls_active(&self) -> bool {
        !matches!(self.tls, TlsLayer::Plain)
    }

    fn send_frame<'a>(&'a mut self, frame: &'a SessionFrame) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let encoded = frame.encode();
            match &mut self.tls {
                TlsLayer::Plain => {
                    self.stream.write_all(&encoded).await?;
                }
                TlsLayer::Client(cli) => {
                    let enc = cli.encrypt(&encoded)?;
                    self.stream.write_all(&enc).await?;
                }
                TlsLayer::Server(srv) => {
                    let enc = srv.encrypt(&encoded)?;
                    self.stream.write_all(&enc).await?;
                }
            }
            self.stream.flush().await?;
            Ok(())
        })
    }

    fn recv_frame<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<SessionFrame>>> {
        Box::pin(async move {
            let mut tmp = [0u8; 32 * 1024];
            loop {
                if let Some((frame, consumed)) = SessionFrame::try_decode(&self.plain_buf)? {
                    self.plain_buf.drain(..consumed);
                    return Ok(Some(frame));
                }
                let n = self.stream.read(&mut tmp).await?;
                if n == 0 {
                    return Ok(None);
                }
                match &mut self.tls {
                    TlsLayer::Plain => {
                        self.plain_buf.extend_from_slice(&tmp[..n]);
                    }
                    TlsLayer::Client(cli) => {
                        cli.feed_encrypted(&tmp[..n]);
                        cli.decrypt_into(&mut self.plain_buf)?;
                    }
                    TlsLayer::Server(srv) => {
                        srv.feed_encrypted(&tmp[..n]);
                        srv.decrypt_into(&mut self.plain_buf)?;
                    }
                }
            }
        })
    }
}

/// Broadcasts UDP `"OHOS HDC"` on port 8710 and collects `"OHOS HDC-<tcp_port>"` responses
/// (`HdcHostTCP::FindLanDaemon` in `src/host/host_tcp.cpp`).
pub async fn discover_lan_daemons(timeout: Duration) -> Result<Vec<String>> {
    let sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)).await?;
    sock.set_broadcast(true)?;
    let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), DEFAULT_PORT);
    let _ = sock.send_to(HANDSHAKE_MESSAGE.as_bytes(), target).await;

    let mut found = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 256];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                if let Some((_, port_str)) = text.split_once('-') {
                    if let Ok(port) = port_str.trim_matches('\0').trim().parse::<u16>() {
                        if port > 0 {
                            let addr = format!("{}:{port}", src.ip());
                            if !found.contains(&addr) {
                                found.push(addr);
                            }
                        }
                    }
                }
            }
            _ => break,
        }
    }
    Ok(found)
}
