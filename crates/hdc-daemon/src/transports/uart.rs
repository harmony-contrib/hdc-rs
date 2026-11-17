//! Daemon UART listener adapter (`HdcDaemonUART`).

use hdc_core::transport::uart::{AsyncByteDuplex, UartLinkTransport};
use hdc_core::transport::SessionTransport;
#[cfg(unix)]
use hdc_core::Result;
#[cfg(unix)]
use hdc_proto::constants::UART_DAEMON_BAUD;

pub struct DaemonUartListener;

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
}
