//! Daemon-side session transport listeners and adapters: TCP (+ UDP discovery),
//! USB FunctionFS descriptors & endpoints, UART stop-and-wait, and emulator bridge.

pub mod bridge;
pub mod tcp;
pub mod uart;
pub mod usb_ffs;

#[cfg(target_os = "linux")]
pub use bridge::BridgeDaemonListener;
pub use bridge::BridgeDaemonTransport;
pub use tcp::{serve_udp_discovery_responder, DaemonTcpListener};
pub use uart::{DaemonUartListener, UART_HDC_NODE};
pub use usb_ffs::{
    build_usb_ffs_descriptors, detect_usb_ffs_base, UsbFfsEndpoints, USB_FFS_DESCS_MAGIC,
    USB_FFS_STRINGS_MAGIC,
};
