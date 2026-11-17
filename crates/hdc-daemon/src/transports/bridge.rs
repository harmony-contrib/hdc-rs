//! Emulator bridge transport adapter (`HdcDaemonBridge`).
//!
//! Live `/dev/express_bridge` IOC_BIND/IOC_CONNECT support is Linux-only; a TCP adapter
//! remains as the host test double and for proxied emulator endpoints.

use hdc_core::transport::tcp::TcpSessionTransport;
use hdc_core::transport::SessionTransport;
use hdc_core::Result;
use std::net::SocketAddr;
use tokio::net::TcpStream;

pub struct BridgeDaemonTransport;

impl BridgeDaemonTransport {
    /// TCP test double: connects to a proxied bridge endpoint.
    pub async fn connect_bridge(addr: SocketAddr) -> Result<Box<dyn SessionTransport>> {
        let stream = TcpStream::connect(addr).await?;
        Ok(Box::new(TcpSessionTransport::new(stream)))
    }
}

#[cfg(target_os = "linux")]
pub use linux_bridge::BridgeDaemonListener;

#[cfg(target_os = "linux")]
mod linux_bridge {
    use super::*;
    use hdc_core::transport::BoxFuture;
    use hdc_proto::constants::DEFAULT_PORT;
    use hdc_proto::enums::ConnType;
    use hdc_proto::SessionFrame;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;
    use std::path::Path;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const BRIDGE_DEVICE: &str = "/dev/express_bridge";
    const IOC_MAGIC: u64 = 0xE6;
    const IOC_WRITE: u64 = 1;
    /// `_IOW(IOC_MAGIC, 1, int)`
    pub const IOC_BIND: u64 = (IOC_WRITE << 30) | (4 << 16) | (IOC_MAGIC << 8) | 1;
    /// `_IOW(IOC_MAGIC, 2, int)`
    pub const IOC_CONNECT: u64 = (IOC_WRITE << 30) | (4 << 16) | (IOC_MAGIC << 8) | 2;
    pub const SOCKET_FD_LEN: usize = 4;

    fn clear_nonblocking(fd: std::os::unix::io::RawFd) {
        // SAFETY: fd is a valid open descriptor owned by the caller.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
            }
        }
    }

    /// `/dev/express_bridge` binding pipe (`HdcDaemonBridge::SetBridgeListen`).
    pub struct BridgeDaemonListener {
        pipe: tokio::fs::File,
        listen_port: u16,
    }

    impl BridgeDaemonListener {
        pub fn bind(port: u16) -> std::io::Result<Self> {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(Path::new(BRIDGE_DEVICE))?;
            let raw = file.as_raw_fd();
            // SAFETY: ioctl with an integer argument expected by the express bridge driver.
            let ret = unsafe { libc::ioctl(raw, IOC_BIND as _, port as libc::c_ulong) };
            if ret < 0 {
                return Err(std::io::Error::last_os_error());
            }
            clear_nonblocking(raw);
            Ok(Self {
                pipe: tokio::fs::File::from_std(file),
                listen_port: if port == 0 { DEFAULT_PORT } else { port },
            })
        }

        pub fn local_port(&self) -> u16 {
            self.listen_port
        }

        /// Reads a 4-byte port request then `IOC_CONNECT`s a new client fd
        /// (`HdcDaemonBridge::AcceptClient`, `daemon_bridge.cpp:62-111`).
        pub async fn accept(&mut self) -> std::io::Result<Box<dyn SessionTransport>> {
            let mut buf = [0u8; SOCKET_FD_LEN];
            self.pipe.read_exact(&mut buf).await?;
            let new_port = i32::from_ne_bytes(buf) as u32;
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(Path::new(BRIDGE_DEVICE))?;
            let raw = file.as_raw_fd();
            // SAFETY: ioctl with an integer argument expected by the express bridge driver.
            let ret = unsafe { libc::ioctl(raw, IOC_CONNECT as _, new_port as libc::c_ulong) };
            if ret < 0 {
                return Err(std::io::Error::last_os_error());
            }
            clear_nonblocking(raw);
            Ok(Box::new(StreamSessionTransport::new(
                tokio::fs::File::from_std(file),
            )))
        }
    }

    /// Frame codec over an arbitrary stream fd returned by `IOC_CONNECT`.
    struct StreamSessionTransport {
        stream: tokio::fs::File,
        plain_buf: Vec<u8>,
    }

    impl StreamSessionTransport {
        fn new(stream: tokio::fs::File) -> Self {
            Self {
                stream,
                plain_buf: Vec::with_capacity(64 * 1024),
            }
        }
    }

    impl SessionTransport for StreamSessionTransport {
        fn conn_type(&self) -> ConnType {
            ConnType::Tcp
        }

        fn send_frame<'a>(&'a mut self, frame: &'a SessionFrame) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.stream.write_all(&frame.encode()).await?;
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
                    self.plain_buf.extend_from_slice(&tmp[..n]);
                }
            })
        }
    }
}
