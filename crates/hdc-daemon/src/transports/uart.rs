//! Daemon UART listener adapter (`HdcDaemonUART`).

use hdc_core::transport::uart::{AsyncByteDuplex, UartLinkTransport};
use hdc_core::transport::SessionTransport;
#[cfg(unix)]
use hdc_core::Result;
#[cfg(unix)]
use hdc_proto::constants::UART_DAEMON_BAUD;

pub struct DaemonUartListener;

/// Upstream compile-time UART node (`UART_HDC_NODE` in `src/common/define.h:204`).
pub const UART_HDC_NODE: &str = "/dev/ttyS4";

impl DaemonUartListener {
    pub fn wrap_wire<W: AsyncByteDuplex + 'static>(
        wire: W,
        session_id: u32,
    ) -> Box<dyn SessionTransport> {
        Box::new(UartLinkTransport::new(wire, session_id))
    }

    #[cfg(unix)]
    pub fn open_os_serial(port_path: &str, session_id: u32) -> Result<Box<dyn SessionTransport>> {
        let file = hdc_core::transport::uart::open_os_serial(port_path, UART_DAEMON_BAUD)?;
        Ok(Box::new(UartLinkTransport::new(file, session_id)))
    }

    /// Serves one UART session at a time and re-opens the device every 1.5 s, mirroring
    /// `HdcDaemonUART::WatcherTimerCallBack`/`Initial` in `src/daemon/daemon_uart.cpp`.
    #[cfg(unix)]
    pub async fn serve_device(
        daemon: std::sync::Arc<crate::HdcDaemon>,
        port_path: String,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            if std::path::Path::new(&port_path).exists() {
                match Self::open_os_serial(&port_path, 0) {
                    Ok(transport) => {
                        if daemon.serve_transport(transport).await.is_err() {
                            log::warn!("UART session on {port_path} ended with error");
                        }
                    }
                    Err(e) => log::debug!("open uart {port_path} failed: {e}"),
                }
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(1500)) => {}
            }
        }
    }
}
