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
        let (host, port) = parse_connect_key_ip_port(connect_key).ok_or_else(|| {
            HdcError::InvalidArgument(format!("invalid TCP target key: {connect_key}"))
        })?;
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

    fn enable_tls_client(&mut self, mut tls: Tls13PskClient) {
        // Any bytes already buffered after the plaintext NewSessionTicket frame are the
        // first encrypted records; feed them to the record layer instead of parsing them
        // as HDC frame lengths.
        if !self.plain_buf.is_empty() {
            let buffered = std::mem::take(&mut self.plain_buf);
            tls.feed_encrypted(&buffered);
            let _ = tls.decrypt_into(&mut self.plain_buf);
        }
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
                // P1-3 robustness: if the daemon skips the plaintext NewSessionTicket
                // flight and sends encrypted bytes directly after ClientFinished, surface
                // the pending record so `HdcSession` can activate the TLS layer.
                if matches!(self.tls, TlsLayer::Plain)
                    && self.plain_buf.len() >= 3
                    && self.plain_buf[0] == 0x17
                    && self.plain_buf[1] == 0x03
                    && self.plain_buf[2] == 0x03
                {
                    return Err(HdcError::TlsRecordPending);
                }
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

/// Broadcasts UDP `"OHOS HDC"` on port 8710 from every IPv4 interface and collects
/// `"OHOS HDC-<tcp_port>"` responses (`HdcHostTCP::FindLanDaemon` / `BroadcastFindDaemon`,
/// `host_tcp.cpp:30-107`; `HdcTCPBase::RecvUDP`, `common/tcp.cpp:37-73`).
pub async fn discover_lan_daemons(timeout: Duration) -> Result<Vec<String>> {
    let recv = bind_discovery_socket()?;
    send_discovery_probes();

    let mut found = Vec::new();
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 256];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        let rem = deadline - now;
        match tokio::time::timeout(rem, recv.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                // Upstream accepts only responses containing '-' with a non-zero port and an
                // AF_INET6 source address (`host_tcp.cpp:39-56`).
                let text = String::from_utf8_lossy(&buf[..n]);
                let Some((_, port_str)) = text.split_once('-') else {
                    continue;
                };
                let Ok(port) = port_str.trim_matches('\0').trim().parse::<u16>() else {
                    continue;
                };
                if port == 0 {
                    continue;
                }
                // A dual-stack socket reports IPv4 peers as IPv4-mapped IPv6, matching the
                // `::ffff:a.b.c.d:port` form returned by `uv_ip6_name`.
                let ip = match src.ip() {
                    IpAddr::V6(v6) => v6.to_string(),
                    IpAddr::V4(v4) => format!("::ffff:{v4}"),
                };
                let addr = format!("{ip}:{port}");
                if !found.contains(&addr) {
                    found.push(addr);
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }
    Ok(found)
}

/// Binds UDP 8710 with `SO_REUSEADDR` (dual-stack when possible), falling back to an
/// ephemeral port if the well-known discovery socket is unavailable.
fn bind_discovery_socket() -> Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let mut variants = vec![
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), DEFAULT_PORT),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_PORT),
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    ]
    .into_iter();
    let mut last_err = None;
    for addr in variants.by_ref() {
        let domain = match addr {
            SocketAddr::V6(_) => Domain::IPV6,
            SocketAddr::V4(_) => Domain::IPV4,
        };
        let socket = match Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)) {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let _ = socket.set_reuse_address(true);
        #[cfg(unix)]
        let _ = socket.set_reuse_port(true);
        if addr.is_ipv6() {
            let _ = socket.set_only_v6(false);
        }
        if let Err(e) = socket.bind(&addr.into()) {
            last_err = Some(e);
            continue;
        }
        socket.set_nonblocking(true)?;
        let std_sock: std::net::UdpSocket = socket.into();
        return UdpSocket::from_std(std_sock).map_err(HdcError::from);
    }
    Err(HdcError::Io(last_err.unwrap_or_else(|| {
        std::io::Error::other("no usable UDP discovery socket")
    })))
}

/// Number of IPv4 interfaces probed by LAN discovery. Upstream spends `TIME_BASE` (1s) per
/// interface (`host_tcp.cpp:180-201`), so the caller uses this to size the collection window.
pub fn discovery_interface_count() -> usize {
    #[cfg(unix)]
    {
        ipv4_broadcasts().len().max(1)
    }
    #[cfg(not(unix))]
    {
        1
    }
}

/// Sends `"OHOS HDC"` to each IPv4 interface's directed broadcast address.
#[cfg(unix)]
fn send_discovery_probes() {
    for (iface, broadcast) in ipv4_broadcasts() {
        let Ok(sock) = std::net::UdpSocket::bind((iface, 0)) else {
            continue;
        };
        let _ = sock.set_broadcast(true);
        let _ = sock.send_to(HANDSHAKE_MESSAGE.as_bytes(), (broadcast, DEFAULT_PORT));
    }
}

/// Non-Unix fallback: best-effort limited broadcast from the wildcard address.
#[cfg(not(unix))]
fn send_discovery_probes() {
    if let Ok(sock) = std::net::UdpSocket::bind(("0.0.0.0", 0)) {
        let _ = sock.set_broadcast(true);
        let _ = sock.send_to(
            HANDSHAKE_MESSAGE.as_bytes(),
            (Ipv4Addr::BROADCAST, DEFAULT_PORT),
        );
    }
}

/// Enumerates `(interface_addr, directed_broadcast)` for every AF_INET interface.
#[cfg(unix)]
fn ipv4_broadcasts() -> Vec<(Ipv4Addr, Ipv4Addr)> {
    use std::collections::HashSet;

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    // SAFETY: `getifaddrs` fills a linked list owned by libc; entries are only read and the
    // list is released with `freeifaddrs` before returning.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_addr.is_null() && !ifa.ifa_netmask.is_null() {
                let addr = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                let mask = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                if i32::from(addr.sin_family) == libc::AF_INET {
                    let iface = Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes());
                    let mask = Ipv4Addr::from(mask.sin_addr.s_addr.to_ne_bytes());
                    if iface.is_unspecified() {
                        cur = ifa.ifa_next;
                        continue;
                    }
                    let net = u32::from_be_bytes(iface.octets());
                    let mask_bits = u32::from_be_bytes(mask.octets());
                    let bcast = Ipv4Addr::from((net | !mask_bits).to_be_bytes());
                    if seen.insert((iface, bcast)) {
                        out.push((iface, bcast));
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hdc_proto::constants::BUF_SIZE_PSK;
    use hdc_proto::enums::HdcCommand;

    /// P1-3 regression: an encrypted AUTH_OK arriving immediately after ClientFinished
    /// (no plaintext NewSessionTicket flight) must activate the TLS record layer instead
    /// of being misread as an HDC frame length.
    #[tokio::test]
    async fn encrypted_frame_without_nst_activates_tls_layer() {
        let psk = [0x42u8; BUF_SIZE_PSK];
        let mut cli = Tls13PskClient::new(&psk).unwrap();
        let mut srv = Tls13PskServer::new(&psk).unwrap();
        let ch = cli.perform_handshake(&[]).unwrap().unwrap();
        let sh = srv.perform_handshake(&ch).unwrap().unwrap();
        let cfin = cli.perform_handshake(&sh).unwrap().unwrap();
        // Server processes ClientFinished; its NewSessionTicket record is *not* written to
        // the socket (the daemon skipped the 4th HDC flight). Feed it to the client only so
        // both sides advance their server-application record sequence consistently.
        let nst = srv.perform_handshake(&cfin).unwrap().unwrap();
        cli.feed_encrypted(&nst);
        cli.decrypt_into(&mut Vec::new()).unwrap();
        assert!(cli.is_finished());

        let auth_ok = SessionFrame {
            channel_id: 0,
            command: HdcCommand::KernelHandshake as u16,
            payload: b"auth-ok".to_vec(),
        };
        let encrypted = srv.encrypt(&auth_ok.encode()).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            sock.write_all(&encrypted).await.unwrap();
            sock.flush().await.unwrap();
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let mut tp = TcpSessionTransport::new(stream);
        let err = tp.recv_frame().await.unwrap_err();
        assert!(matches!(err, HdcError::TlsRecordPending));

        // The session driver's recovery path.
        tp.enable_tls_client(cli);
        assert!(tp.is_tls_active());
        let got = tp.recv_frame().await.unwrap().unwrap();
        assert_eq!(got, auth_ok);
        server.await.unwrap();
    }
}
