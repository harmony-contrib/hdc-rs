//! Pure-Rust implementation of `Hdc::SerialStruct` wire serialization.
//!
//! CRITICAL WIRE COMPATIBILITY RULES (from `src/common/serial_struct_define.h` & `serial_struct.h`):
//! 1. Unlike Protobuf v3 (`prost`), `Hdc::SerialStruct` **UNCONDITIONALLY WRITES** `0`, `false`,
//!    and `""` for all integer, boolean, enum, and string/bytes fields. C++ constructs target
//!    structs uninitialized on the stack and relies on every field tag arriving on the wire.
//! 2. Standard Protobuf `int32` encodes negative numbers as 10-byte sign-extended varints,
//!    whereas `Hdc::SerialStruct` casts `int32_t` to `uint32_t` and writes a 5-byte varint.
//! 3. `ReadMessage` in C++ treats unknown/zero tag keys as 1-byte NOPs; crucially, `CMD_FILE_DATA`
//!    and `CMD_APP_DATA` zero-pad `TransferPayload` to a fixed 64-byte `payloadPrefixReserve` slot.
//!    Therefore decoding MUST ignore `0x00` padding bytes rather than failing on tag `0`.

use crate::constants::{PAYLOAD_PREFIX_RESERVE, PAYLOAD_PROTECT_VCODE};
use crate::{ProtoError, Result};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    StartGroup = 3,
    EndGroup = 4,
    Fixed32 = 5,
}

impl TryFrom<u32> for WireType {
    type Error = ProtoError;
    fn try_from(v: u32) -> Result<Self> {
        match v {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            3 => Ok(Self::StartGroup),
            4 => Ok(Self::EndGroup),
            5 => Ok(Self::Fixed32),
            other => Err(ProtoError::InvalidWireType(other)),
        }
    }
}

pub const MAX_STRING_SIZE: usize = 10 * 1024 * 1024;

#[inline]
pub fn make_tag_wire_type(tag: u32, wire_type: WireType) -> u32 {
    (tag << 3) | (wire_type as u32)
}

#[inline]
pub fn split_tag_wire_type(tag_key: u32) -> Result<(u32, WireType)> {
    let wt = WireType::try_from(tag_key & 0b0111)?;
    Ok((tag_key >> 3, wt))
}

#[inline]
pub fn make_zigzag32(value: i32) -> u32 {
    ((value as u32) << 1) ^ ((value >> 31) as u32)
}

#[inline]
pub fn read_zigzag32(value: u32) -> i32 {
    ((value >> 1) as i32) ^ (-((value & 1) as i32))
}

#[inline]
pub fn make_zigzag64(value: i64) -> u64 {
    ((value as u64) << 1) ^ ((value >> 63) as u64)
}

#[inline]
pub fn read_zigzag64(value: u64) -> i64 {
    ((value >> 1) as i64) ^ (-((value & 1) as i64))
}

pub fn write_varint_u32(mut value: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

pub fn write_varint_u64(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            b |= 0x80;
            out.push(b);
        } else {
            out.push(b);
            break;
        }
    }
}

pub fn read_varint_u32(input: &mut &[u8]) -> Result<u32> {
    let mut val = 0u32;
    for shift in (0..5).map(|i| i * 7) {
        if input.is_empty() {
            return Err(ProtoError::Truncated("varint u32"));
        }
        let b = input[0];
        *input = &input[1..];
        val |= ((b & 0x7f) as u32) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err(ProtoError::MalformedVarint)
}

pub fn read_varint_u64(input: &mut &[u8]) -> Result<u64> {
    let mut val = 0u64;
    for shift in (0..10).map(|i| i * 7) {
        if input.is_empty() {
            return Err(ProtoError::Truncated("varint u64"));
        }
        let b = input[0];
        *input = &input[1..];
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
    }
    Err(ProtoError::MalformedVarint)
}

fn write_tag(tag: u32, wire_type: WireType, out: &mut Vec<u8>) {
    write_varint_u32(make_tag_wire_type(tag, wire_type), out);
}

fn write_u8_field(tag: u32, value: u8, out: &mut Vec<u8>) {
    write_tag(tag, WireType::Varint, out);
    write_varint_u32(u32::from(value), out);
}

fn write_u32_field(tag: u32, value: u32, out: &mut Vec<u8>) {
    write_tag(tag, WireType::Varint, out);
    write_varint_u32(value, out);
}

fn write_u64_field(tag: u32, value: u64, out: &mut Vec<u8>) {
    write_tag(tag, WireType::Varint, out);
    write_varint_u64(value, out);
}

fn write_bool_field(tag: u32, value: bool, out: &mut Vec<u8>) {
    write_u32_field(tag, u32::from(value), out);
}

fn write_bytes_field(tag: u32, value: &[u8], out: &mut Vec<u8>) {
    write_tag(tag, WireType::LengthDelimited, out);
    write_varint_u64(value.len() as u64, out);
    out.extend_from_slice(value);
}

fn read_bytes<'a>(wire_type: WireType, input: &mut &'a [u8]) -> Result<&'a [u8]> {
    if wire_type != WireType::LengthDelimited {
        return Err(ProtoError::UnexpectedWireType {
            expected: WireType::LengthDelimited as u32,
            actual: wire_type as u32,
        });
    }
    let len_u64 = read_varint_u64(input)?;
    let len = usize::try_from(len_u64).map_err(|_| ProtoError::SizeLimitExceeded)?;
    if len > MAX_STRING_SIZE {
        return Err(ProtoError::SizeLimitExceeded);
    }
    if input.len() < len {
        return Err(ProtoError::Truncated("length-delimited field"));
    }
    let (head, rest) = input.split_at(len);
    *input = rest;
    Ok(head)
}

fn read_string(wire_type: WireType, input: &mut &[u8]) -> Result<String> {
    let bytes = read_bytes(wire_type, input)?;
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

fn read_u64_varint(wire_type: WireType, input: &mut &[u8]) -> Result<u64> {
    if wire_type != WireType::Varint {
        return Err(ProtoError::UnexpectedWireType {
            expected: WireType::Varint as u32,
            actual: wire_type as u32,
        });
    }
    read_varint_u64(input)
}

fn read_u32_varint(wire_type: WireType, input: &mut &[u8]) -> Result<u32> {
    if wire_type != WireType::Varint {
        return Err(ProtoError::UnexpectedWireType {
            expected: WireType::Varint as u32,
            actual: wire_type as u32,
        });
    }
    read_varint_u32(input)
}

pub trait SerialStruct: Sized {
    fn encode_into(&self, out: &mut Vec<u8>);
    fn decode_from(bytes: &[u8]) -> Result<Self>;

    fn encode_to_vec(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
}

/// Wire equivalent of `Hdc::HdcTransferBase::TransferConfig`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferConfig {
    pub file_size: u64,
    pub atime: u64,
    pub mtime: u64,
    pub options: String,
    pub path: String,
    pub optional_name: String,
    pub update_if_new: bool,
    pub compress_type: u8,
    pub hold_timestamp: bool,
    pub function_name: String,
    pub client_cwd: String,
    pub reserve1: String,
    pub reserve2: String,
}

impl SerialStruct for TransferConfig {
    fn encode_into(&self, out: &mut Vec<u8>) {
        write_u64_field(1, self.file_size, out);
        write_u64_field(2, self.atime, out);
        write_u64_field(3, self.mtime, out);
        write_bytes_field(4, self.options.as_bytes(), out);
        write_bytes_field(5, self.path.as_bytes(), out);
        write_bytes_field(6, self.optional_name.as_bytes(), out);
        write_bool_field(7, self.update_if_new, out);
        write_u8_field(8, self.compress_type, out);
        write_bool_field(9, self.hold_timestamp, out);
        write_bytes_field(10, self.function_name.as_bytes(), out);
        write_bytes_field(11, self.client_cwd.as_bytes(), out);
        write_bytes_field(12, self.reserve1.as_bytes(), out);
        write_bytes_field(13, self.reserve2.as_bytes(), out);
    }

    fn decode_from(mut input: &[u8]) -> Result<Self> {
        let mut val = Self::default();
        while !input.is_empty() {
            let tag_key = read_varint_u32(&mut input)?;
            if tag_key == 0 {
                continue;
            }
            let (tag, wt) = split_tag_wire_type(tag_key)?;
            match tag {
                1 => val.file_size = read_u64_varint(wt, &mut input)?,
                2 => val.atime = read_u64_varint(wt, &mut input)?,
                3 => val.mtime = read_u64_varint(wt, &mut input)?,
                4 => val.options = read_string(wt, &mut input)?,
                5 => val.path = read_string(wt, &mut input)?,
                6 => val.optional_name = read_string(wt, &mut input)?,
                7 => val.update_if_new = read_u32_varint(wt, &mut input)? != 0,
                8 => val.compress_type = read_u32_varint(wt, &mut input)? as u8,
                9 => val.hold_timestamp = read_u32_varint(wt, &mut input)? != 0,
                10 => val.function_name = read_string(wt, &mut input)?,
                11 => val.client_cwd = read_string(wt, &mut input)?,
                12 => val.reserve1 = read_string(wt, &mut input)?,
                13 => val.reserve2 = read_string(wt, &mut input)?,
                _ => {}
            }
        }
        Ok(val)
    }
}

/// Wire equivalent of `Hdc::HdcTransferBase::FileMode`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileMode {
    pub perm: u64,
    pub u_id: u64,
    pub g_id: u64,
    pub context: String,
    pub full_name: String,
}

impl SerialStruct for FileMode {
    fn encode_into(&self, out: &mut Vec<u8>) {
        write_u64_field(1, self.perm, out);
        write_u64_field(2, self.u_id, out);
        write_u64_field(3, self.g_id, out);
        write_bytes_field(4, self.context.as_bytes(), out);
        write_bytes_field(5, self.full_name.as_bytes(), out);
    }

    fn decode_from(mut input: &[u8]) -> Result<Self> {
        let mut val = Self::default();
        while !input.is_empty() {
            let tag_key = read_varint_u32(&mut input)?;
            if tag_key == 0 {
                continue;
            }
            let (tag, wt) = split_tag_wire_type(tag_key)?;
            match tag {
                1 => val.perm = read_u64_varint(wt, &mut input)?,
                2 => val.u_id = read_u64_varint(wt, &mut input)?,
                3 => val.g_id = read_u64_varint(wt, &mut input)?,
                4 => val.context = read_string(wt, &mut input)?,
                5 => val.full_name = read_string(wt, &mut input)?,
                _ => {}
            }
        }
        Ok(val)
    }
}

/// Wire equivalent of `Hdc::HdcTransferBase::TransferPayload`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransferPayload {
    pub index: u64,
    pub compress_type: u8,
    pub compress_size: u32,
    pub uncompress_size: u32,
}

impl TransferPayload {
    /// Serializes `TransferPayload` into the fixed 64-byte zero-padded prefix slot used by
    /// `CMD_FILE_DATA` / `CMD_APP_DATA`.
    pub fn encode_64byte_prefix(&self) -> Result<[u8; PAYLOAD_PREFIX_RESERVE]> {
        let encoded = self.encode_to_vec();
        if encoded.len() > PAYLOAD_PREFIX_RESERVE {
            return Err(ProtoError::SizeLimitExceeded);
        }
        let mut slot = [0u8; PAYLOAD_PREFIX_RESERVE];
        slot[..encoded.len()].copy_from_slice(&encoded);
        Ok(slot)
    }

    /// Parses a `CMD_FILE_DATA` / `CMD_APP_DATA` 64-byte zero-padded prefix.
    pub fn decode_64byte_prefix(prefix: &[u8]) -> Result<Self> {
        if prefix.len() < PAYLOAD_PREFIX_RESERVE {
            return Err(ProtoError::Truncated("TransferPayload 64-byte prefix"));
        }
        Self::decode_from(&prefix[..PAYLOAD_PREFIX_RESERVE])
    }
}

impl SerialStruct for TransferPayload {
    fn encode_into(&self, out: &mut Vec<u8>) {
        write_u64_field(1, self.index, out);
        write_u8_field(2, self.compress_type, out);
        write_u32_field(3, self.compress_size, out);
        write_u32_field(4, self.uncompress_size, out);
    }

    fn decode_from(mut input: &[u8]) -> Result<Self> {
        let mut val = Self::default();
        while !input.is_empty() {
            let tag_key = read_varint_u32(&mut input)?;
            if tag_key == 0 {
                continue;
            }
            let (tag, wt) = split_tag_wire_type(tag_key)?;
            match tag {
                1 => val.index = read_u64_varint(wt, &mut input)?,
                2 => val.compress_type = read_u32_varint(wt, &mut input)? as u8,
                3 => val.compress_size = read_u32_varint(wt, &mut input)?,
                4 => val.uncompress_size = read_u32_varint(wt, &mut input)?,
                _ => {}
            }
        }
        Ok(val)
    }
}

/// Wire equivalent of `Hdc::HdcSessionBase::SessionHandShake`.
/// Note: `buf` is stored as `Vec<u8>` (not `String`) because `AUTH_SSL_TLS_PSK` carries
/// raw binary TLS 1.3 handshake records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionHandShake {
    pub banner: String,
    pub auth_type: u8,
    pub session_id: u32,
    pub connect_key: String,
    pub buf: Vec<u8>,
    pub version: String,
}

impl SessionHandShake {
    pub fn buf_as_string_lossy(&self) -> String {
        String::from_utf8_lossy(&self.buf).into_owned()
    }
}

impl SerialStruct for SessionHandShake {
    fn encode_into(&self, out: &mut Vec<u8>) {
        write_bytes_field(1, self.banner.as_bytes(), out);
        write_u8_field(2, self.auth_type, out);
        write_u32_field(3, self.session_id, out);
        write_bytes_field(4, self.connect_key.as_bytes(), out);
        write_bytes_field(5, &self.buf, out);
        write_bytes_field(6, self.version.as_bytes(), out);
    }

    fn decode_from(mut input: &[u8]) -> Result<Self> {
        let mut val = Self::default();
        while !input.is_empty() {
            let tag_key = read_varint_u32(&mut input)?;
            if tag_key == 0 {
                continue;
            }
            let (tag, wt) = split_tag_wire_type(tag_key)?;
            match tag {
                1 => val.banner = read_string(wt, &mut input)?,
                2 => val.auth_type = read_u32_varint(wt, &mut input)? as u8,
                3 => val.session_id = read_u32_varint(wt, &mut input)?,
                4 => val.connect_key = read_string(wt, &mut input)?,
                5 => val.buf = read_bytes(wt, &mut input)?.to_vec(),
                6 => val.version = read_string(wt, &mut input)?,
                _ => {}
            }
        }
        Ok(val)
    }
}

/// Wire equivalent of `Hdc::HdcSessionBase::PayloadProtect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadProtect {
    pub channel_id: u32,
    pub command_flag: u32,
    pub check_sum: u8,
    pub v_code: u8,
}

impl Default for PayloadProtect {
    fn default() -> Self {
        Self {
            channel_id: 0,
            command_flag: 0,
            check_sum: 0,
            v_code: PAYLOAD_PROTECT_VCODE,
        }
    }
}

impl SerialStruct for PayloadProtect {
    fn encode_into(&self, out: &mut Vec<u8>) {
        write_u32_field(1, self.channel_id, out);
        write_u32_field(2, self.command_flag, out);
        write_u8_field(3, self.check_sum, out);
        write_u8_field(4, self.v_code, out);
    }

    fn decode_from(mut input: &[u8]) -> Result<Self> {
        let mut val = Self {
            channel_id: 0,
            command_flag: 0,
            check_sum: 0,
            v_code: 0,
        };
        while !input.is_empty() {
            let tag_key = read_varint_u32(&mut input)?;
            if tag_key == 0 {
                continue;
            }
            let (tag, wt) = split_tag_wire_type(tag_key)?;
            match tag {
                1 => val.channel_id = read_u32_varint(wt, &mut input)?,
                2 => val.command_flag = read_u32_varint(wt, &mut input)?,
                3 => val.check_sum = read_u32_varint(wt, &mut input)? as u8,
                4 => val.v_code = read_u32_varint(wt, &mut input)? as u8,
                _ => {}
            }
        }
        Ok(val)
    }
}

/// Wire equivalent of `Hdc::HdcSessionBase::HeartbeatMsg`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeartbeatMsg {
    pub heartbeat_count: u64,
    pub reserved: String,
}

impl SerialStruct for HeartbeatMsg {
    fn encode_into(&self, out: &mut Vec<u8>) {
        write_u64_field(1, self.heartbeat_count, out);
        write_bytes_field(2, self.reserved.as_bytes(), out);
    }

    fn decode_from(mut input: &[u8]) -> Result<Self> {
        let mut val = Self::default();
        while !input.is_empty() {
            let tag_key = read_varint_u32(&mut input)?;
            if tag_key == 0 {
                continue;
            }
            let (tag, wt) = split_tag_wire_type(tag_key)?;
            match tag {
                1 => val.heartbeat_count = read_u64_varint(wt, &mut input)?,
                2 => val.reserved = read_string(wt, &mut input)?,
                _ => {}
            }
        }
        Ok(val)
    }
}

/// Helper matching `SerialStruct::Serializer<std::map<K, V>>` for test parity.
pub fn encode_string_map(tag: u32, map: &BTreeMap<String, String>, out: &mut Vec<u8>) {
    for (k, v) in map {
        let mut entry = Vec::new();
        write_bytes_field(1, k.as_bytes(), &mut entry);
        write_bytes_field(2, v.as_bytes(), &mut entry);
        write_bytes_field(tag, &entry, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zigzag_32_64_matches_cpp_unittest() {
        // Mirrors serial_struct_define_test.cpp cases
        assert_eq!(make_zigzag32(0), 0);
        assert_eq!(make_zigzag32(1), 2);
        assert_eq!(make_zigzag32(-1), 1);
        assert_eq!(make_zigzag32(i32::MAX), u32::MAX - 1);
        assert_eq!(make_zigzag32(i32::MIN), u32::MAX);

        for v in [0, 1, -1, 2, -2, 100, -100, 1000, -1000, i32::MAX, i32::MIN] {
            assert_eq!(read_zigzag32(make_zigzag32(v)), v);
        }

        assert_eq!(make_zigzag64(0), 0);
        assert_eq!(make_zigzag64(1), 2);
        assert_eq!(make_zigzag64(-1), 1);
        assert_eq!(make_zigzag64(i64::MAX), u64::MAX - 1);
        assert_eq!(make_zigzag64(i64::MIN), u64::MAX);

        for v in [0, 1, -1, 2, -2, 100, -100, 1000, -1000, i64::MAX, i64::MIN] {
            assert_eq!(read_zigzag64(make_zigzag64(v)), v);
        }
    }

    #[test]
    fn unconditional_zero_empty_emission() {
        let pp = PayloadProtect {
            channel_id: 0,
            command_flag: 0,
            check_sum: 0,
            v_code: PAYLOAD_PROTECT_VCODE,
        };
        let bytes = pp.encode_to_vec();
        // Field 1: 0x08 0x00; Field 2: 0x10 0x00; Field 3: 0x18 0x00; Field 4: 0x20 0x09
        assert_eq!(bytes, vec![0x08, 0x00, 0x10, 0x00, 0x18, 0x00, 0x20, 0x09]);
        let decoded = PayloadProtect::decode_from(&bytes).unwrap();
        assert_eq!(decoded, pp);

        let hb = HeartbeatMsg::default();
        assert_eq!(hb.encode_to_vec(), vec![0x08, 0x00, 0x12, 0x00]);
    }

    #[test]
    fn transfer_payload_64_byte_zero_padded_roundtrip() {
        let tp = TransferPayload {
            index: 1024 * 1024,
            compress_type: 1,
            compress_size: 400_000,
            uncompress_size: 418_611,
        };
        let prefix = tp.encode_64byte_prefix().unwrap();
        assert_eq!(prefix.len(), 64);
        assert_eq!(&prefix[50..], &[0u8; 14]);
        let decoded = TransferPayload::decode_64byte_prefix(&prefix).unwrap();
        assert_eq!(decoded, tp);
    }

    #[test]
    fn session_handshake_binary_buf_roundtrip() {
        let hs = SessionHandShake {
            banner: "OHOS HDC".to_string(),
            auth_type: 6,
            session_id: 0x1234_5678,
            connect_key: "127.0.0.1:55555".to_string(),
            buf: vec![0x16, 0x03, 0x01, 0x00, 0x00, 0xff, 0xfe],
            version: "Ver: 3.2.0g".to_string(),
        };
        let encoded = hs.encode_to_vec();
        let decoded = SessionHandShake::decode_from(&encoded).unwrap();
        assert_eq!(decoded, hs);
    }

    #[test]
    fn transfer_config_and_file_mode_roundtrip() {
        let cfg = TransferConfig {
            file_size: 16_000_000_000,
            atime: 123,
            mtime: 456,
            options: "-a -z".into(),
            path: "/data/local/tmp/out.bin".into(),
            optional_name: "dir/out.bin".into(),
            update_if_new: true,
            compress_type: 1,
            hold_timestamp: true,
            function_name: "send".into(),
            client_cwd: "/tmp/".into(),
            reserve1: "com.example.app".into(),
            reserve2: String::new(),
        };
        let decoded = TransferConfig::decode_from(&cfg.encode_to_vec()).unwrap();
        assert_eq!(decoded, cfg);

        let fm = FileMode {
            perm: 0o100644,
            u_id: 2000,
            g_id: 2000,
            context: "u:object_r:data_file:s0".into(),
            full_name: "sub/dir".into(),
        };
        let decoded_fm = FileMode::decode_from(&fm.encode_to_vec()).unwrap();
        assert_eq!(decoded_fm, fm);
    }
}
