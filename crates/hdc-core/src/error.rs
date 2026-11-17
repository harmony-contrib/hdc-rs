//! Error types for `hdc-core`.

use hdc_proto::ProtoError;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HdcError {
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("command failed: {0}")]
    CommandFailed(String),

    /// Raw connection reason; the CLI owns the `[E002110] ...` presentation.
    #[error("{0}")]
    ConnectionFailed(String),

    #[error("authentication failed: {0}")]
    AuthFailed(String),

    #[error("crypto error: {0}")]
    Crypto(String),

    #[error("TLS-PSK error: {0}")]
    TlsPsk(String),

    /// A TLS record arrived on the plain layer while a finished TLS client is pending.
    /// The session driver enables the record layer and retries the read.
    #[error("TLS record pending activation")]
    TlsRecordPending,

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("timeout: {0}")]
    Timeout(String),

    #[error("USB error: {0}")]
    Usb(String),

    #[error("UART error: {0}")]
    Uart(String),

    #[error("channel closed")]
    ChannelClosed,
}

pub type Result<T> = std::result::Result<T, HdcError>;
