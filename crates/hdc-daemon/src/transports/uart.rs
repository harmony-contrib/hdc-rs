//! Daemon UART listener adapter (`HdcDaemonUART`), supporting both Unix `/dev/tty*`
//! and Windows `COMx` serial endpoints.

use hdc_core::transport::uart::{
    open_os_serial as open_host_or_daemon_serial, parse_uart_connect_key, AsyncByteDuplex,
    UartLinkTransport,
};
use hdc_core::transport::SessionTransport;
use hdc_core::Result;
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

    pub fn open_os_serial(port_spec: &str, session_id: u32) -> Result<Box<dyn SessionTransport>> {
        let (port_path, baud) = parse_uart_connect_key(port_spec, UART_DAEMON_BAUD)?;
        let serial = open_host_or_daemon_serial(&port_path, baud)?;
        Ok(Box::new(UartLinkTransport::new(serial, session_id)))
    }

    /// Serves one UART session at a time and re-opens the device every 1.5 s, mirroring
    /// `HdcDaemonUART::WatcherTimerCallBack`/`Initial` in `src/daemon/daemon_uart.cpp`.
    pub async fn serve_device(
        daemon: std::sync::Arc<crate::HdcDaemon>,
        port_spec: String,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) {
        loop {
            if *shutdown.borrow() {
                break;
            }
            let port_only = port_spec.split(',').next().unwrap_or(&port_spec);
            let candidate_exists = cfg!(windows) || std::path::Path::new(port_only).exists();
            if candidate_exists {
                match Self::open_os_serial(&port_spec, 0) {
                    Ok(transport) => {
                        if daemon.serve_transport(transport).await.is_err() {
                            log::warn!("UART session on {port_spec} ended with error");
                        }
                    }
                    Err(e) => log::debug!("open uart {port_spec} failed: {e}"),
                }
            }
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tokio::time::sleep(std::time::Duration::from_millis(1500)) => {}
            }
        }
    }
}
