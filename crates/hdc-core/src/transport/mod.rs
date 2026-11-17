//! Pluggable session transports: TCP (+ TLS 1.3 PSK), USB (`nusb` + mock), and UART (OS serial + mock).

pub mod tcp;
pub mod uart;
pub mod usb;

use crate::Result;
use hdc_proto::{ConnType, SessionFrame};
use std::future::Future;
use std::pin::Pin;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Abstract bidirectional framed session transport between HDC Host and Daemon.
pub trait SessionTransport: Send {
    fn conn_type(&self) -> ConnType;
    fn send_frame<'a>(&'a mut self, frame: &'a SessionFrame) -> BoxFuture<'a, Result<()>>;
    fn recv_frame<'a>(&'a mut self) -> BoxFuture<'a, Result<Option<SessionFrame>>>;

    /// Upgrades TCP transport to TLS 1.3 PSK client after 4-flight handshake.
    fn enable_tls_client(&mut self, _tls: crate::crypto::Tls13PskClient) {}
    /// Upgrades TCP transport to TLS 1.3 PSK server after 4-flight handshake.
    fn enable_tls_server(&mut self, _tls: crate::crypto::Tls13PskServer) {}
    /// Returns true once TLS 1.3 PSK stream encryption is active.
    fn is_tls_active(&self) -> bool {
        false
    }
    /// Optional USB soft-reset / disconnect hook.
    fn send_reset<'a>(&'a mut self, _session_id: u32) -> BoxFuture<'a, Result<()>> {
        Box::pin(async { Ok(()) })
    }
}
