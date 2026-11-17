//! Zero-IO wire protocol and codecs for OpenHarmony Device Connector (HDC) v3.2.0g.

pub mod constants;
pub mod enums;
pub mod error_codes;
pub mod headers;
pub mod ipc;
pub mod lz4;
pub mod serial_struct;
pub mod tar;
pub mod tlv;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("truncated {0}")]
    Truncated(&'static str),
    #[error("invalid magic in {0}")]
    InvalidMagic(&'static str),
    #[error("invalid wire type: {0}")]
    InvalidWireType(u32),
    #[error("unexpected wire type: expected {expected}, got {actual}")]
    UnexpectedWireType { expected: u32, actual: u32 },
    #[error("malformed varint")]
    MalformedVarint,
    #[error("size limit exceeded")]
    SizeLimitExceeded,
    #[error("invalid PayloadProtect vCode: {0:#04x}")]
    InvalidProtectVCode(u8),
    #[error("checksum mismatch")]
    ChecksumMismatch,
    #[error("malformed TLV: {0}")]
    MalformedTlv(&'static str),
    #[error("invalid handshake: {0}")]
    InvalidHandshake(&'static str),
    #[error("invalid tar archive: {0}")]
    InvalidTar(&'static str),
    #[error("LZ4 error: {0}")]
    Lz4Error(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ProtoError>;

pub use constants::*;
pub use enums::*;
pub use headers::{
    decode_channel_cmd_payload, encode_channel_cmd_payload, encode_channel_frame, ChannelHandShake,
    FeatureFlagsUnion, PayloadHead, SessionFrame, UartHead, UsbHead, CHANNEL_HANDSHAKE_SIZE,
    PAYLOAD_HEAD_SIZE, UART_HEAD_SIZE, USB_HEAD_SIZE,
};
pub use ipc::{encode_track_jpid_frame, CredentialMessage, JsMsgHeader};
pub use serial_struct::{
    FileMode, HeartbeatMsg, PayloadProtect, SerialStruct, SessionHandShake, TransferConfig,
    TransferPayload,
};
pub use tlv::{registered_shell_tags, StringTlvMap, TlvBuf};
