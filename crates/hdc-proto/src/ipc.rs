//! Auxiliary IPC wire formats:
//! - JDWP registration frame (`JsMsgHeader` on `\0ohjpid-control`)
//! - `track-jpid` `%04x\n` length-prefixed framing
//! - OHOS `CredentialMessage` (`[1B ver][3B method][4B len][body]`)

use crate::{ProtoError, Result};

/// `JsMsgHeader` (`src/daemon/jdwp.h:46-50` & `src/register/hdc_jdwp.cpp:143`):
/// `[msgLen: u32 LE][pid: u32 LE][isDebug: u8][pkgName bytes...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsMsgHeader {
    pub pid: u32,
    pub is_debug: bool,
    pub pkg_name: String,
}

impl JsMsgHeader {
    pub const HEADER_SIZE: usize = 9;
    pub const MIN_PKG_SIZE: usize = 7;
    pub const MAX_PKG_SIZE: usize = 512;

    pub fn encode(&self) -> Vec<u8> {
        let pkg = self.pkg_name.as_bytes();
        let total = (Self::HEADER_SIZE + pkg.len()) as u32;
        let mut out = Vec::with_capacity(total as usize);
        out.extend_from_slice(&total.to_le_bytes());
        out.extend_from_slice(&self.pid.to_le_bytes());
        out.push(u8::from(self.is_debug));
        out.extend_from_slice(pkg);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::HEADER_SIZE {
            return Err(ProtoError::Truncated("JsMsgHeader"));
        }
        let msg_len = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
        // C++ requires `JS_PKG_MIN_SIZE (7) + sizeof(JsMsgHeader) (9)` up to
        // `JS_PKG_MAX_SIZE (512) + sizeof(JsMsgHeader)` (`jdwp.cpp:249-250`).
        let min_len = Self::HEADER_SIZE + Self::MIN_PKG_SIZE;
        let max_len = Self::HEADER_SIZE + Self::MAX_PKG_SIZE;
        if !(min_len..=max_len).contains(&msg_len) {
            return Err(ProtoError::SizeLimitExceeded);
        }
        if bytes.len() < msg_len {
            return Err(ProtoError::Truncated("JsMsgHeader body"));
        }
        let pid = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let is_debug = bytes[8] != 0;
        let pkg_name = String::from_utf8_lossy(&bytes[9..msg_len]).into_owned();
        Ok(Self {
            pid,
            is_debug,
            pkg_name,
        })
    }
}

/// Formats a `track-jpid` output frame: `%04x\n` + body.
///
/// An empty body emits nothing at all, matching C++ `SendProcessList`
/// (`jdwp.cpp:545-575`) which refuses to send an empty result. For bodies of
/// 0x10000 bytes or more, C++ only copies `headerLen = 5` bytes of the formatted
/// header, so the surplus hex digits (and newline) are truncated exactly as
/// done here.
pub fn encode_track_jpid_frame(body: &str) -> String {
    if body.is_empty() {
        return String::new();
    }
    let head = format!("{:04x}\n", body.len());
    let mut out = String::with_capacity(5 + body.len());
    out.push_str(&head[..5]);
    out.push_str(body);
    out
}

pub const CREDENTIAL_MAX_LEN: usize = 4096;

/// OHOS `CredentialMessage` (`src/common/credential_message.h/.cpp`):
/// `[1 ASCII digit version][3 zero-padded digits method][4 zero-padded digits len][body]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredentialMessage {
    pub version: u8,
    pub method_type: u16,
    pub body: Vec<u8>,
}

impl CredentialMessage {
    pub const HEADER_LEN: usize = 8;

    pub fn encode(&self) -> Result<Vec<u8>> {
        if !(1..=9).contains(&self.version)
            || self.method_type > 999
            || self.body.len() > CREDENTIAL_MAX_LEN
        {
            return Err(ProtoError::MalformedTlv("invalid CredentialMessage field"));
        }
        let hdr = format!(
            "{}{:03}{:04}",
            self.version,
            self.method_type,
            self.body.len()
        );
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.body.len());
        out.extend_from_slice(hdr.as_bytes());
        out.extend_from_slice(&self.body);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < Self::HEADER_LEN {
            return Err(ProtoError::Truncated("CredentialMessage"));
        }
        let hdr = std::str::from_utf8(&bytes[..Self::HEADER_LEN])
            .map_err(|_| ProtoError::MalformedTlv("CredentialMessage non-utf8 header"))?;
        let version: u8 = hdr[0..1]
            .parse()
            .map_err(|_| ProtoError::MalformedTlv("CredentialMessage version"))?;
        if !(1..=9).contains(&version) {
            return Err(ProtoError::MalformedTlv("CredentialMessage version range"));
        }
        let method_type: u16 = hdr[1..4]
            .parse()
            .map_err(|_| ProtoError::MalformedTlv("CredentialMessage method"))?;
        let body_len: usize = hdr[4..8]
            .parse()
            .map_err(|_| ProtoError::MalformedTlv("CredentialMessage len"))?;
        if body_len == 0
            || body_len > CREDENTIAL_MAX_LEN
            || bytes.len() < Self::HEADER_LEN + body_len
        {
            return Err(ProtoError::MalformedTlv("CredentialMessage body bounds"));
        }
        Ok(Self {
            version,
            method_type,
            body: bytes[Self::HEADER_LEN..Self::HEADER_LEN + body_len].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_msg_and_credential_roundtrip() {
        let msg = JsMsgHeader {
            pid: 4321,
            is_debug: true,
            pkg_name: "com.example.demo".to_string(),
        };
        let enc = msg.encode();
        assert_eq!(JsMsgHeader::decode(&enc).unwrap(), msg);

        // C++ refuses to send an empty list at all.
        assert_eq!(encode_track_jpid_frame(""), "");
        assert_eq!(
            encode_track_jpid_frame("123 com.app\n"),
            "000c\n123 com.app\n"
        );

        let cm = CredentialMessage {
            version: 1,
            method_type: 2,
            body: b"secret".to_vec(),
        };
        let cm_enc = cm.encode().unwrap();
        assert_eq!(&cm_enc[..8], b"10020006");
        assert_eq!(CredentialMessage::decode(&cm_enc).unwrap(), cm);
    }

    #[test]
    fn js_msg_header_package_length_bounds() {
        let make = |pkg_len: usize| JsMsgHeader {
            pid: 1,
            is_debug: false,
            pkg_name: "p".repeat(pkg_len),
        };

        // JS_PKG_MIN_SIZE is 7: 16 bytes total is the minimum accepted.
        let min = make(JsMsgHeader::MIN_PKG_SIZE).encode();
        assert_eq!(min.len(), 16);
        assert!(JsMsgHeader::decode(&min).is_ok());

        let too_short = make(JsMsgHeader::MIN_PKG_SIZE - 1).encode();
        assert_eq!(too_short.len(), 15);
        assert!(JsMsgHeader::decode(&too_short).is_err());

        // JS_PKG_MAX_SIZE is 512: 521 bytes total is the maximum accepted.
        let max = make(JsMsgHeader::MAX_PKG_SIZE).encode();
        assert_eq!(max.len(), 521);
        assert!(JsMsgHeader::decode(&max).is_ok());

        let too_long = make(JsMsgHeader::MAX_PKG_SIZE + 1).encode();
        assert_eq!(too_long.len(), 522);
        assert!(JsMsgHeader::decode(&too_long).is_err());
    }

    #[test]
    fn track_jpid_frame_truncates_like_cpp_on_overflow() {
        let body = "x".repeat(0xFFFF);
        let frame = encode_track_jpid_frame(&body);
        assert_eq!(&frame[..5], "ffff\n");

        // >= 0x10000: C++ `memcpy_s` copies only the first 5 header bytes.
        let body = "x".repeat(0x10000);
        let frame = encode_track_jpid_frame(&body);
        assert_eq!(frame.len(), 5 + 0x10000);
        assert_eq!(&frame[..5], "10000");
    }
}
