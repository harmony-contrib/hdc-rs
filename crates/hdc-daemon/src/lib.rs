//! Pure-Rust OpenHarmony Device Connector daemon (`hdcd`) and on-device auxiliary helpers.

pub mod app;
pub mod auth;
pub mod aux;
pub mod daemon;
pub mod flashd;
pub mod forward;
pub mod jdwp;
pub mod providers;
pub mod shell;
pub mod transports;
pub mod unity;

pub use auth::{DaemonAuthManager, DaemonAuthState};
pub use aux::{CredentialServer, JdwpProcessRegistrar, SudoEnvSanitizer, UserPermitClient};
pub use daemon::{HdcDaemon, HdcDaemonBuilder, HdcDaemonConfig};
pub use jdwp::{JdwpRegistry, TrackFilter};
pub use providers::{
    AuthConfirmProvider, BmCallRecord, BmExecutor, FlashBackend, MemoryFlashBackend,
    MemoryPropertyStore, StaticAuthConfirm, SystemOrSimBmExecutor, SystemPropertyProvider,
    UserPermit,
};
