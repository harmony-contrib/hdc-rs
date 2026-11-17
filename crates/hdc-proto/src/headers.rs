//! Wire header structures and framing codecs:
//! `PayloadHead`, `UsbHead`, `UartHead`, `ChannelHandShake`, `FeatureFlagsUnion`.

use crate::constants::{
    get_version_with_hash, BANNER_FEATURE_TAG_OFFSET, HANDSHAKE_MESSAGE, HDC_BUF_MAX_BYTES,
    HUGE_BUF_TAG, MAX_CONNECTKEY_SIZE, MAX_UART_SIZE_IOBUF, PACKET_FLAG, PAYLOAD_PROTECT_VCODE,
    SERVICE_KILL_OFFSET, SERVICE_KILL_TAG, USB_PACKET_FLAG, VER_PROTOCOL, WAIT_DEVICE_TAG,
};
use crate::enums::{uart_option, usb_option, HdcCommand};
use crate::serial_struct::{PayloadProtect, SerialStruct};
use crate::{ProtoError, Result};

pub const PAYLOAD_HEAD_SIZE: usize = 11;
pub const USB_HEAD_SIZE: usize = 11;
pub const UART_HEAD_SIZE: usize = 24;
pub const CHANNEL_HANDSHAKE_SIZE: usize = 44;
pub const CHANNEL_HANDSHAKE_WITH_VERSION_SIZE: usize = 108;
/// `BUF_SIZE_TINY` (`sizeof(ChannelHandShake::version)`), including the NUL.
pub const CHANNEL_VERSION_FIELD_LEN: usize = 64;

/// 11-byte big-endian header preceding `PayloadProtect + data` on every session frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PayloadHead {
    pub flag: [u8; 2],
    pub reserve: [u8; 2],
    pub protocol_ver: u8,
    pub head_size: u16,
    pub data_size: u32,
}

impl Default for PayloadHead {
    fn default() -> Self {
        Self {
            flag: PACKET_FLAG,
            reserve: [0, 0],
            protocol_ver: VER_PROTOCOL,
            head_size: 0,
            data_size: 0,
        }
    }
}

impl PayloadHead {
    pub fn encode(&self) -> [u8; PAYLOAD_HEAD_SIZE] {
        let mut out = [0u8; PAYLOAD_HEAD_SIZE];
        out[0..2].copy_from_slice(&self.flag);
        out[2..4].copy_from_slice(&self.reserve);
        out[4] = self.protocol_ver;
        out[5..7].copy_from_slice(&self.head_size.to_be_bytes());
        out[7..11].copy_from_slice(&self.data_size.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < PAYLOAD_HEAD_SIZE {
            return Err(ProtoError::Truncated("PayloadHead"));
        }
        if bytes[0..2] != PACKET_FLAG {
            return Err(ProtoError::InvalidMagic("PayloadHead"));
        }
        let head_size = u16::from_be_bytes([bytes[5], bytes[6]]);
        let data_size = u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        let total = u64::from(head_size) + u64::from(data_size);
        if total == 0 || total > u64::from(HDC_BUF_MAX_BYTES) {
            return Err(ProtoError::SizeLimitExceeded);
        }
        Ok(Self {
            flag: [bytes[0], bytes[1]],
            reserve: [bytes[2], bytes[3]],
            protocol_ver: bytes[4],
            head_size,
            data_size,
        })
    }
}

/// Complete decoded session frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFrame {
    pub channel_id: u32,
    pub command: u16,
    pub payload: Vec<u8>,
}

impl SessionFrame {
    pub fn encode(&self) -> Vec<u8> {
        let protect = PayloadProtect {
            channel_id: self.channel_id,
            command_flag: u32::from(self.command),
            check_sum: 0,
            v_code: PAYLOAD_PROTECT_VCODE,
        };
        let protect_bytes = protect.encode_to_vec();
        let head = PayloadHead {
            head_size: protect_bytes.len() as u16,
            data_size: self.payload.len() as u32,
            ..Default::default()
        };
        let mut out =
            Vec::with_capacity(PAYLOAD_HEAD_SIZE + protect_bytes.len() + self.payload.len());
        out.extend_from_slice(&head.encode());
        out.extend_from_slice(&protect_bytes);
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn command_enum(&self) -> Option<HdcCommand> {
        HdcCommand::try_from_u16(self.command)
    }

    /// Attempts to peel one complete `SessionFrame` from a streaming accumulation buffer.
    /// Returns `Ok(None)` if more bytes are needed.
    pub fn try_decode(buf: &[u8]) -> Result<Option<(Self, usize)>> {
        if buf.len() < PAYLOAD_HEAD_SIZE {
            return Ok(None);
        }
        let head = PayloadHead::decode(&buf[..PAYLOAD_HEAD_SIZE])?;
        let head_size = usize::from(head.head_size);
        let data_size = head.data_size as usize;
        let total = PAYLOAD_HEAD_SIZE + head_size + data_size;
        if buf.len() < total {
            return Ok(None);
        }
        let protect_slice = &buf[PAYLOAD_HEAD_SIZE..PAYLOAD_HEAD_SIZE + head_size];
        let protect = PayloadProtect::decode_from(protect_slice)?;
        if protect.v_code != PAYLOAD_PROTECT_VCODE {
            return Err(ProtoError::InvalidProtectVCode(protect.v_code));
        }
        let payload = buf[PAYLOAD_HEAD_SIZE + head_size..total].to_vec();
        Ok(Some((
            Self {
                channel_id: protect.channel_id,
                command: protect.command_flag as u16,
                payload,
            },
            total,
        )))
    }
}

/// 11-byte big-endian USB block framing header (`"UB"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsbHead {
    pub flag: [u8; 2],
    pub option: u8,
    pub session_id: u32,
    pub data_size: u32,
}

impl Default for UsbHead {
    fn default() -> Self {
        Self {
            flag: USB_PACKET_FLAG,
            option: usb_option::HEADER,
            session_id: 0,
            data_size: 0,
        }
    }
}

impl UsbHead {
    pub fn encode(&self) -> [u8; USB_HEAD_SIZE] {
        let mut out = [0u8; USB_HEAD_SIZE];
        out[0..2].copy_from_slice(&self.flag);
        out[2] = self.option;
        out[3..7].copy_from_slice(&self.session_id.to_be_bytes());
        out[7..11].copy_from_slice(&self.data_size.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < USB_HEAD_SIZE {
            return Err(ProtoError::Truncated("UsbHead"));
        }
        if bytes[0..2] != USB_PACKET_FLAG {
            return Err(ProtoError::InvalidMagic("UsbHead"));
        }
        Ok(Self {
            flag: [bytes[0], bytes[1]],
            option: bytes[2],
            session_id: u32::from_be_bytes([bytes[3], bytes[4], bytes[5], bytes[6]]),
            data_size: u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]),
        })
    }

    /// Matches `HdcUSBBase::IsUsbPacketHeader` (`src/common/usb.cpp`).
    pub fn is_packet_header(bytes: &[u8]) -> bool {
        if bytes.len() != USB_HEAD_SIZE || bytes[0..2] != USB_PACKET_FLAG {
            return false;
        }
        let option = bytes[2];
        let data_size = u32::from_be_bytes([bytes[7], bytes[8], bytes[9], bytes[10]]);
        data_size == 0 || (option & usb_option::HEADER) != 0
    }
}

/// 24-byte ALL LITTLE-ENDIAN UART framing header (`"HW"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UartHead {
    pub flag: [u8; 2],
    pub option: u16,
    pub session_id: u32,
    pub data_size: u32,
    pub package_index: u32,
    pub data_checksum: u32,
    pub head_checksum: u32,
}

impl Default for UartHead {
    fn default() -> Self {
        Self {
            flag: PACKET_FLAG,
            option: 0,
            session_id: 0,
            data_size: 0,
            package_index: 0,
            data_checksum: 0,
            head_checksum: 0,
        }
    }
}

impl UartHead {
    pub const MAX_PAYLOAD_LEN: usize = MAX_UART_SIZE_IOBUF - UART_HEAD_SIZE;

    pub fn calc_checksum(bytes: &[u8]) -> u32 {
        bytes
            .iter()
            .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
    }

    pub fn encode_with_checksums(&mut self, payload: &[u8]) -> [u8; UART_HEAD_SIZE] {
        self.flag = PACKET_FLAG;
        self.data_size = payload.len() as u32;
        self.data_checksum = if payload.is_empty() {
            0
        } else {
            Self::calc_checksum(payload)
        };
        let mut out = [0u8; UART_HEAD_SIZE];
        out[0..2].copy_from_slice(&self.flag);
        out[2..4].copy_from_slice(&self.option.to_le_bytes());
        out[4..8].copy_from_slice(&self.session_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.data_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.package_index.to_le_bytes());
        out[16..20].copy_from_slice(&self.data_checksum.to_le_bytes());
        self.head_checksum = Self::calc_checksum(&out[0..20]);
        out[20..24].copy_from_slice(&self.head_checksum.to_le_bytes());
        out
    }

    pub fn decode_and_verify(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < UART_HEAD_SIZE {
            return Err(ProtoError::Truncated("UartHead"));
        }
        if bytes[0..2] != PACKET_FLAG {
            return Err(ProtoError::InvalidMagic("UartHead"));
        }
        let expected_head_sum = Self::calc_checksum(&bytes[0..20]);
        let head_checksum = u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
        if head_checksum != expected_head_sum {
            return Err(ProtoError::ChecksumMismatch);
        }
        let data_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        if (data_size as usize) > Self::MAX_PAYLOAD_LEN {
            return Err(ProtoError::SizeLimitExceeded);
        }
        Ok(Self {
            flag: [bytes[0], bytes[1]],
            option: u16::from_le_bytes([bytes[2], bytes[3]]),
            session_id: u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
            data_size,
            package_index: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            data_checksum: u32::from_le_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]),
            head_checksum,
        })
    }

    pub fn ack(session_id: u32, package_index: u32) -> [u8; UART_HEAD_SIZE] {
        let mut h = Self {
            option: uart_option::ACK,
            session_id,
            package_index,
            ..Default::default()
        };
        h.encode_with_checksums(&[])
    }
}

/// Client <-> Server TCP/UDS channel handshake (`ChannelHandShake` in `src/common/channel.h`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelHandShake {
    pub banner: [u8; 12],
    /// Big-endian `channelId` when server -> client, or NUL-padded `connectKey` when client -> server.
    pub union_bytes: [u8; MAX_CONNECTKEY_SIZE],
    pub version: Option<String>,
}

impl ChannelHandShake {
    /// Server-side handshake in the default (`HDC_VERSION_CHECK` disabled) 44-byte form.
    pub fn from_server(channel_id: u32, huge_buf: bool, service_kill_tag: bool) -> Self {
        let mut banner = [0u8; 12];
        banner[..HANDSHAKE_MESSAGE.len()].copy_from_slice(HANDSHAKE_MESSAGE.as_bytes());
        if service_kill_tag {
            banner[SERVICE_KILL_OFFSET] = SERVICE_KILL_TAG;
        }
        if huge_buf {
            banner[BANNER_FEATURE_TAG_OFFSET] = HUGE_BUF_TAG;
        }
        let mut union_bytes = [0u8; MAX_CONNECTKEY_SIZE];
        union_bytes[0..4].copy_from_slice(&channel_id.to_be_bytes());
        Self {
            banner,
            union_bytes,
            version: None,
        }
    }

    /// Server-side handshake with the optional `HDC_VERSION_CHECK` mode.
    ///
    /// When `version_check` is true this mirrors `server_for_client.cpp:198-209`:
    /// the version field carries `GetVersion() + HDC_MSG_HASH`, producing the
    /// 108-byte form. When false it stays the 44-byte form.
    pub fn from_server_with_version_check(
        channel_id: u32,
        huge_buf: bool,
        service_kill_tag: bool,
        version_check: bool,
    ) -> Self {
        let mut shake = Self::from_server(channel_id, huge_buf, service_kill_tag);
        if version_check {
            shake.version = Some(get_version_with_hash());
        }
        shake
    }

    pub fn from_client(server_banner: [u8; 12], connect_key: &str, is_wait_with_key: bool) -> Self {
        let mut banner = server_banner;
        if is_wait_with_key && !connect_key.is_empty() {
            banner[BANNER_FEATURE_TAG_OFFSET] = WAIT_DEVICE_TAG;
        }
        let mut union_bytes = [0u8; MAX_CONNECTKEY_SIZE];
        let key_bytes = connect_key.as_bytes();
        let copy_len = key_bytes.len().min(MAX_CONNECTKEY_SIZE.saturating_sub(1));
        union_bytes[..copy_len].copy_from_slice(&key_bytes[..copy_len]);
        Self {
            banner,
            union_bytes,
            version: None,
        }
    }

    /// Checked client constructor: C++ `strcpy_s`/`memcpy_s` into the 32-byte
    /// union fails for a connect key of 32 bytes or more, aborting the handshake
    /// (`client.cpp:1153-1156`). The unchecked [`Self::from_client`] preserves
    /// the historical truncating behavior.
    pub fn from_client_checked(
        server_banner: [u8; 12],
        connect_key: &str,
        is_wait_with_key: bool,
    ) -> Result<Self> {
        if connect_key.len() >= MAX_CONNECTKEY_SIZE {
            return Err(ProtoError::InvalidHandshake(
                "connect key must be shorter than 32 bytes",
            ));
        }
        Ok(Self::from_client(
            server_banner,
            connect_key,
            is_wait_with_key,
        ))
    }

    pub fn is_valid_banner(&self) -> bool {
        &self.banner[..HANDSHAKE_MESSAGE.len()] == HANDSHAKE_MESSAGE.as_bytes()
    }

    pub fn is_huge_buf(&self) -> bool {
        self.banner[BANNER_FEATURE_TAG_OFFSET] == HUGE_BUF_TAG
    }

    pub fn is_wait_tag(&self) -> bool {
        self.banner[BANNER_FEATURE_TAG_OFFSET] == WAIT_DEVICE_TAG
    }

    pub fn channel_id(&self) -> u32 {
        u32::from_be_bytes([
            self.union_bytes[0],
            self.union_bytes[1],
            self.union_bytes[2],
            self.union_bytes[3],
        ])
    }

    pub fn connect_key(&self) -> String {
        let end = self
            .union_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.union_bytes.len());
        String::from_utf8_lossy(&self.union_bytes[..end]).into_owned()
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(if self.version.is_some() {
            CHANNEL_HANDSHAKE_WITH_VERSION_SIZE
        } else {
            CHANNEL_HANDSHAKE_SIZE
        });
        out.extend_from_slice(&self.banner);
        out.extend_from_slice(&self.union_bytes);
        if let Some(ref ver) = self.version {
            let mut vbuf = [0u8; 64];
            let vb = ver.as_bytes();
            let copy_len = vb.len().min(63);
            vbuf[..copy_len].copy_from_slice(&vb[..copy_len]);
            out.extend_from_slice(&vbuf);
        }
        out
    }

    /// Checked encoder for the version-sensitive handshake paths.
    ///
    /// C++ aborts the handshake instead of truncating when `strcpy_s` fails:
    /// the connect key must be NUL-terminated inside 32 bytes and the version
    /// string must fit 63 characters plus NUL inside the 64-byte field
    /// (`client.cpp:1153-1156`, `server_for_client.cpp:200-203`).
    pub fn encode_checked(&self) -> Result<Vec<u8>> {
        let key_len = self
            .union_bytes
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.union_bytes.len());
        if key_len >= MAX_CONNECTKEY_SIZE {
            return Err(ProtoError::InvalidHandshake(
                "connect key is not NUL-terminated within 32 bytes",
            ));
        }
        if let Some(ref ver) = self.version {
            if ver.len() >= CHANNEL_VERSION_FIELD_LEN {
                return Err(ProtoError::InvalidHandshake(
                    "version string must be shorter than 64 bytes",
                ));
            }
        }
        Ok(self.encode())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < CHANNEL_HANDSHAKE_SIZE {
            return Err(ProtoError::Truncated("ChannelHandShake"));
        }
        let mut banner = [0u8; 12];
        banner.copy_from_slice(&bytes[0..12]);
        if &banner[..HANDSHAKE_MESSAGE.len()] != HANDSHAKE_MESSAGE.as_bytes() {
            return Err(ProtoError::InvalidMagic("ChannelHandShake"));
        }
        let mut union_bytes = [0u8; MAX_CONNECTKEY_SIZE];
        union_bytes.copy_from_slice(&bytes[12..44]);
        let version = if bytes.len() >= CHANNEL_HANDSHAKE_WITH_VERSION_SIZE {
            let vslice = &bytes[44..108];
            let end = vslice.iter().position(|&b| b == 0).unwrap_or(vslice.len());
            Some(String::from_utf8_lossy(&vslice[..end]).into_owned())
        } else {
            None
        };
        Ok(Self {
            banner,
            union_bytes,
            version,
        })
    }
}

/// 8-byte `FeatureFlagsUnion` exchanged in `CMD_FILE_BEGIN` / `CMD_APP_BEGIN`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FeatureFlagsUnion {
    pub huge_buf: bool,
    pub compress_lz4: bool,
    pub sandbox_support: bool,
}

impl Default for FeatureFlagsUnion {
    fn default() -> Self {
        Self {
            huge_buf: true,
            compress_lz4: false,
            sandbox_support: true,
        }
    }
}

impl FeatureFlagsUnion {
    pub fn encode(&self) -> [u8; 8] {
        let mut raw = [0u8; 8];
        if self.huge_buf {
            raw[0] |= 0x01;
        }
        if self.compress_lz4 {
            raw[0] |= 0x02;
        }
        if self.sandbox_support {
            raw[0] |= 0x04;
        }
        raw
    }

    pub fn decode(bytes: &[u8]) -> Self {
        // Preserve the historical lenient behavior for callers that cannot use
        // `decode_checked`: only 0- and 8-byte payloads are well-formed; anything
        // else falls back to the stable-buffer defaults.
        Self::decode_checked(bytes).unwrap_or(Self {
            huge_buf: false,
            compress_lz4: false,
            sandbox_support: false,
        })
    }

    /// C++ `CheckFeatures` (`transfer.cpp:1055-1075`) accepts exactly 0 or 8
    /// payload bytes; any other length is invalid.
    pub fn decode_checked(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            0 => Some(Self {
                huge_buf: false,
                compress_lz4: false,
                sandbox_support: false,
            }),
            8 => Some(Self {
                huge_buf: (bytes[0] & 0x01) != 0,
                compress_lz4: (bytes[0] & 0x02) != 0,
                // C++ `reserveBits1` is the 6-bit field starting at bit 2;
                // `AddFeatures` sets it to 1, i.e. 0x04.
                sandbox_support: (bytes[0] & 0x04) != 0,
            }),
            _ => None,
        }
    }
}

/// Wraps a payload with 4-byte big-endian length prefix for client<->server channel stream.
pub fn encode_channel_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Encodes a remote-task channel payload `[u16 LE commandFlag][payload]` (for `SendChannelWithCmd`).
pub fn encode_channel_cmd_payload(cmd: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + payload.len());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

/// Decodes a remote-task channel payload `[u16 LE commandFlag][payload]`.
pub fn decode_channel_cmd_payload(data: &[u8]) -> Result<(u16, &[u8])> {
    if data.len() < 2 {
        return Err(ProtoError::Truncated("channel command payload"));
    }
    let cmd = u16::from_le_bytes([data[0], data[1]]);
    Ok((cmd, &data[2..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_frame_roundtrip_and_partial() {
        let frame = SessionFrame {
            channel_id: 42,
            command: HdcCommand::UnityExecute as u16,
            payload: b"ls -la\0".to_vec(),
        };
        let bytes = frame.encode();
        assert_eq!(&bytes[0..2], b"HW");
        assert!(SessionFrame::try_decode(&bytes[..bytes.len() - 1])
            .unwrap()
            .is_none());
        let (decoded, consumed) = SessionFrame::try_decode(&bytes).unwrap().unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(decoded, frame);
    }

    #[test]
    fn uart_head_checksum_and_ack() {
        let payload = b"hello uart";
        let mut h = UartHead {
            option: uart_option::TAIL,
            session_id: 99,
            package_index: 1,
            ..Default::default()
        };
        let raw = h.encode_with_checksums(payload);
        let decoded = UartHead::decode_and_verify(&raw).unwrap();
        assert_eq!(decoded.session_id, 99);
        assert_eq!(decoded.data_size, payload.len() as u32);
        assert_eq!(decoded.data_checksum, UartHead::calc_checksum(payload));

        let ack = UartHead::ack(99, 1);
        let dec_ack = UartHead::decode_and_verify(&ack).unwrap();
        assert_eq!(dec_ack.option, uart_option::ACK);
        assert_eq!(dec_ack.data_size, 0);
    }

    #[test]
    fn channel_handshake_roundtrip_44_bytes() {
        let srv = ChannelHandShake::from_server(0x1122_3344, true, false);
        let raw = srv.encode();
        assert_eq!(raw.len(), 44);
        let dec = ChannelHandShake::decode(&raw).unwrap();
        assert!(dec.is_valid_banner());
        assert!(dec.is_huge_buf());
        assert_eq!(dec.channel_id(), 0x1122_3344);

        let cli = ChannelHandShake::from_client(dec.banner, "127.0.0.1:55555", false);
        let cli_dec = ChannelHandShake::decode(&cli.encode()).unwrap();
        assert_eq!(cli_dec.connect_key(), "127.0.0.1:55555");
    }

    #[test]
    fn feature_flags_encoding() {
        let ff = FeatureFlagsUnion::default();
        assert_eq!(ff.encode(), [0x05, 0, 0, 0, 0, 0, 0, 0]);
        // AddFeatures never sets compressLz4; bit 1 (0x02) stays clear.
        assert_eq!(ff.encode()[0] & 0x02, 0);
        assert_eq!(FeatureFlagsUnion::decode(&[0x05, 0, 0, 0, 0, 0, 0, 0]), ff);
        assert_eq!(
            FeatureFlagsUnion::decode(&[]),
            FeatureFlagsUnion {
                huge_buf: false,
                compress_lz4: false,
                sandbox_support: false
            }
        );

        // Explicit bit assignment: huge=1, lz4=2, sandbox=4.
        let all = FeatureFlagsUnion {
            huge_buf: true,
            compress_lz4: true,
            sandbox_support: true,
        };
        assert_eq!(all.encode()[0], 0x07);
    }

    #[test]
    fn feature_flags_decode_only_accepts_0_or_8_bytes() {
        let stable = FeatureFlagsUnion {
            huge_buf: false,
            compress_lz4: false,
            sandbox_support: false,
        };
        assert_eq!(FeatureFlagsUnion::decode_checked(&[]), Some(stable));
        assert!(
            FeatureFlagsUnion::decode_checked(&[0x05, 0, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .sandbox_support
        );
        for len in [1usize, 7, 9, 16] {
            assert_eq!(FeatureFlagsUnion::decode_checked(&vec![0xFF; len]), None);
        }
        // Lenient decode falls back to stable defaults for invalid lengths.
        assert_eq!(FeatureFlagsUnion::decode(&[0x07]), stable);
    }

    #[test]
    fn channel_handshake_44_and_108_byte_forms() {
        let plain = ChannelHandShake::from_server(0x0102_0304, true, false);
        let plain_raw = plain.encode_checked().unwrap();
        assert_eq!(plain_raw.len(), CHANNEL_HANDSHAKE_SIZE);
        let decoded = ChannelHandShake::decode(&plain_raw).unwrap();
        assert_eq!(decoded.version, None);
        assert_eq!(decoded.channel_id(), 0x0102_0304);

        let disabled = ChannelHandShake::from_server_with_version_check(9, true, false, false);
        assert_eq!(
            disabled.encode_checked().unwrap().len(),
            CHANNEL_HANDSHAKE_SIZE
        );

        let versioned = ChannelHandShake::from_server_with_version_check(9, true, true, true);
        let versioned_raw = versioned.encode_checked().unwrap();
        assert_eq!(versioned_raw.len(), CHANNEL_HANDSHAKE_WITH_VERSION_SIZE);
        let decoded = ChannelHandShake::decode(&versioned_raw).unwrap();
        assert_eq!(
            decoded.version.as_deref(),
            Some(get_version_with_hash().as_str())
        );
        assert_eq!(decoded.channel_id(), 9);
        assert_eq!(decoded.banner[SERVICE_KILL_OFFSET], SERVICE_KILL_TAG);
    }

    #[test]
    fn channel_handshake_checked_boundaries() {
        let banner = ChannelHandShake::from_server(1, true, false).banner;

        // 31-byte connect keys fit; 32 bytes (no room for NUL) fail.
        assert!(ChannelHandShake::from_client_checked(banner, &"k".repeat(31), false).is_ok());
        assert!(ChannelHandShake::from_client_checked(banner, &"k".repeat(32), false).is_err());
        assert!(ChannelHandShake::from_client_checked(banner, &"k".repeat(40), false).is_err());
        // The legacy constructor still truncates to 31 bytes.
        let legacy = ChannelHandShake::from_client(banner, &"k".repeat(40), false);
        assert_eq!(legacy.connect_key().len(), 31);

        let mut raw32 = ChannelHandShake::from_client(banner, "", false);
        raw32.union_bytes = [b'k'; MAX_CONNECTKEY_SIZE];
        assert!(raw32.encode_checked().is_err());

        // Version: 63 chars fit (64 with NUL); 64 chars overflow the field.
        let mut shake = ChannelHandShake::from_server(1, true, false);
        shake.version = Some("v".repeat(63));
        assert_eq!(
            shake.encode_checked().unwrap().len(),
            CHANNEL_HANDSHAKE_WITH_VERSION_SIZE
        );
        shake.version = Some("v".repeat(64));
        assert!(shake.encode_checked().is_err());
        // Unchecked encoder retains historical truncation.
        assert_eq!(shake.encode().len(), CHANNEL_HANDSHAKE_WITH_VERSION_SIZE);
    }
}
