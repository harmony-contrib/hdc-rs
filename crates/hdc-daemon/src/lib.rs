//! Pure-Rust OpenHarmony Device Connector daemon (`hdcd`) and on-device auxiliary helpers.

pub mod app;
pub mod auth;
pub mod aux;
pub mod daemon;
pub mod flashd;
pub mod forward;
pub mod jdwp;
pub mod platform;
pub mod providers;
pub mod shell;
pub mod transports;
pub mod unity;

pub use auth::{DaemonAuthManager, DaemonAuthState};
pub use aux::{CredentialServer, JdwpProcessRegistrar, SudoEnvSanitizer, UserPermitClient};
pub use daemon::{
    apply_startup_security, default_known_hosts_path, detach_background, resolve_daemon_properties,
    DaemonMode, DaemonProperties, DaemonStartup, HdcDaemon, HdcDaemonBuilder, HdcDaemonConfig,
    StartupPrivilege, DEFAULT_UV_THREADS, DEVICE_KNOWN_HOSTS_PATH,
};
pub use jdwp::{JdwpRegistry, TrackFilter};
pub use providers::{
    default_property_store, is_device_profile, AuthConfirmProvider, BmCallRecord, BmExecutor,
    FlashBackend, MemoryFlashBackend, MemoryPropertyStore, StaticAuthConfirm,
    SystemOrSimBmExecutor, SystemPropertyProvider, SystemPropertyStore, UserPermit,
};
