//! Both TLV formats used in HDC:
//! 1. `StringTlvMap`: ASCII space-padded 16B tag + 16B len (`Base::TlvAppend`/`TlvToStringMap`)
//!    used inside `SessionHandShake::buf`.
//! 2. `TlvBuf`: Binary little-endian 4B tag + 4B len (`src/common/tlv.h/.cpp`)
//!    used inside `CMD_UNITY_EXECUTE_EX` and `CMD_SHELL_INIT`.

use crate::enums::ShellExecuteTag;
use crate::{ProtoError, Result};
use std::collections::{BTreeMap, BTreeSet};

pub const STRING_TLV_TAG_LEN: usize = 16;
pub const STRING_TLV_VAL_LEN: usize = 16;
pub const STRING_TLV_MIN_LEN: usize = STRING_TLV_TAG_LEN + STRING_TLV_VAL_LEN;

/// C `atoi` semantics: skip leading whitespace, optional sign, then accumulate
/// digits, stopping at the first non-digit. No digits yields 0.
fn parse_atoi(bytes: &[u8]) -> i64 {
    let mut i = 0usize;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut sign = 1i64;
    if i < bytes.len() {
        match bytes[i] {
            b'-' => {
                sign = -1;
                i += 1;
            }
            b'+' => i += 1,
            _ => {}
        }
    }
    let start = i;
    let mut value = 0i64;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add(i64::from(bytes[i] - b'0'));
        i += 1;
    }
    if i == start {
        0
    } else {
        sign.saturating_mul(value)
    }
}

/// String-encoded TLV map matching `Hdc::Base::TlvAppend` and `TlvToStringMap`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StringTlvMap {
    pub entries: BTreeMap<String, String>,
    ordered_pairs: Vec<(String, String)>,
}

impl StringTlvMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(&mut self, tag: &str, val: &str) -> bool {
        if tag.is_empty() {
            return false;
        }
        self.entries.insert(tag.to_string(), val.to_string());
        self.ordered_pairs.push((tag.to_string(), val.to_string()));
        true
    }

    pub fn get(&self, tag: &str) -> Option<&str> {
        self.entries.get(tag).map(String::as_str)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = String::new();
        for (tag, val) in &self.ordered_pairs {
            append_string_tlv_raw(&mut out, tag, val);
        }
        out.into_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < STRING_TLV_MIN_LEN {
            return Err(ProtoError::Truncated("StringTlv"));
        }
        let mut map = Self::new();
        let mut rest = bytes;
        while rest.len() >= STRING_TLV_MIN_LEN {
            // Work on raw bytes so invalid UTF-8 cannot shift the fixed 16-byte
            // boundaries. C++ stores the trimmed tag/value bytes verbatim; the
            // `String` API here lossily converts only for display/storage.
            let raw_tag = &rest[..STRING_TLV_TAG_LEN];
            let tag_bytes: Vec<u8> = raw_tag.iter().copied().filter(|&b| b != b' ').collect();
            let tag = String::from_utf8_lossy(&tag_bytes).into_owned();
            rest = &rest[STRING_TLV_TAG_LEN..];

            let raw_len = &rest[..STRING_TLV_VAL_LEN];
            // C++ `TrimSubString(vallen, " ")` removes every space, then `atoi`
            // (`base.cpp:2871`): a non-numeric field parses as 0 and decoding
            // continues rather than failing.
            let len_bytes: Vec<u8> = raw_len.iter().copied().filter(|&b| b != b' ').collect();
            let len = parse_atoi(&len_bytes);
            rest = &rest[STRING_TLV_VAL_LEN..];

            if len < 0 {
                return Err(ProtoError::MalformedTlv("negative StringTlv length"));
            }
            let len = len as usize;
            if rest.len() < len {
                return Err(ProtoError::Truncated("StringTlv value"));
            }
            let val = String::from_utf8_lossy(&rest[..len]).into_owned();
            rest = &rest[len..];

            map.entries.insert(tag.clone(), val.clone());
            map.ordered_pairs.push((tag, val));
        }
        Ok(map)
    }
}

pub fn append_string_tlv_raw(out: &mut String, tag: &str, val: &str) {
    out.push_str(tag);
    if tag.len() < STRING_TLV_TAG_LEN {
        out.extend(std::iter::repeat_n(' ', STRING_TLV_TAG_LEN - tag.len()));
    }
    let len_str = val.len().to_string();
    out.push_str(&len_str);
    if len_str.len() < STRING_TLV_VAL_LEN {
        out.extend(std::iter::repeat_n(' ', STRING_TLV_VAL_LEN - len_str.len()));
    }
    out.push_str(val);
}

pub const TLV_HEAD_SIZE: usize = 8;
pub const TLV_VALUE_MAX_LEN: usize = 16 * 1024 * 1024;

/// Registered shell TLV tags (`Base::REGISTERD_TAG_SET`).
pub fn registered_shell_tags() -> BTreeSet<u32> {
    BTreeSet::from([ShellExecuteTag::Cmd as u32, ShellExecuteTag::Bundle as u32])
}

/// Binary little-endian TLV container matching `Hdc::TlvBuf` (`src/common/tlv.cpp`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlvBuf {
    map: BTreeMap<u32, Vec<u8>>,
    valid_tags: BTreeSet<u32>,
}

impl TlvBuf {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_valid_tags(valid_tags: BTreeSet<u32>) -> Self {
        Self {
            map: BTreeMap::new(),
            valid_tags,
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with_valid_tags(bytes, BTreeSet::new())
    }

    /// Mirrors the C++ `TlvBuf(const uint8_t*, uint32_t, validtags)` constructor:
    /// malformed input never reports an error -- the map is cleared and an empty
    /// buffer is returned. The supplied valid-tag set is always retained, exactly
    /// like the upstream delegating constructor.
    pub fn from_bytes_with_valid_tags(bytes: &[u8], valid_tags: BTreeSet<u32>) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self {
                map: BTreeMap::new(),
                valid_tags,
            });
        }
        let mut map = BTreeMap::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            if bytes.len() - pos < TLV_HEAD_SIZE {
                return Ok(Self {
                    map: BTreeMap::new(),
                    valid_tags,
                });
            }
            let tag = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if len == 0
                || len > bytes.len() - pos
                || len > TLV_VALUE_MAX_LEN
                || map.contains_key(&tag)
            {
                return Ok(Self {
                    map: BTreeMap::new(),
                    valid_tags,
                });
            }
            map.insert(tag, bytes[pos..pos + len].to_vec());
            pos += len;
        }
        Ok(Self { map, valid_tags })
    }

    /// C++ `TlvBuf::Clear` (`tlv.cpp:76-87`) is a no-op when the map is already
    /// empty, so registered valid tags survive in that case.
    pub fn clear(&mut self) {
        if self.map.is_empty() {
            return;
        }
        self.map.clear();
        self.valid_tags.clear();
    }

    pub fn append_str(&mut self, tag: u32, val: &str) -> bool {
        self.append_bytes(tag, val.as_bytes())
    }

    pub fn append_bytes(&mut self, tag: u32, val: &[u8]) -> bool {
        if val.is_empty() || val.len() > TLV_VALUE_MAX_LEN {
            return false;
        }
        if self.map.contains_key(&tag) {
            return false;
        }
        self.map.insert(tag, val.to_vec());
        true
    }

    pub fn find_bytes(&self, tag: u32) -> Option<&[u8]> {
        self.map.get(&tag).map(Vec::as_slice)
    }

    pub fn find_str(&self, tag: u32) -> Option<String> {
        self.map
            .get(&tag)
            .map(|v| String::from_utf8_lossy(v).into_owned())
    }

    pub fn contain_invalid_tag(&self) -> bool {
        if self.map.is_empty() || self.valid_tags.is_empty() {
            return false;
        }
        self.map.keys().any(|tag| !self.valid_tags.contains(tag))
    }

    pub fn byte_len(&self) -> usize {
        self.map.values().map(|v| TLV_HEAD_SIZE + v.len()).sum()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.byte_len());
        for (&tag, val) in &self.map {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&(val.len() as u32).to_le_bytes());
            out.extend_from_slice(val);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn string_tlv_matches_cpp() {
        let mut m = StringTlvMap::new();
        assert!(m.append("authtype", "1"));
        assert!(m.append("emgmsg", ""));
        let encoded = m.encode();
        assert_eq!(&encoded[..33], b"authtype        1               1");
        let decoded = StringTlvMap::decode(&encoded).unwrap();
        assert_eq!(decoded.get("authtype"), Some("1"));
        assert_eq!(decoded.get("emgmsg"), Some(""));
    }

    #[test]
    fn binary_tlv_matches_tlv_ut() {
        let mut tb = TlvBuf::with_valid_tags(BTreeSet::from([1, 2, 3]));
        assert_eq!(tb.byte_len(), 0);
        assert!(tb.append_str(1, "hello world!"));
        // Duplicate rejected
        assert!(!tb.append_str(1, "dup"));
        // Empty rejected
        assert!(!tb.append_bytes(2, &[]));
        assert!(tb.append_bytes(2, &[0xAB; 4]));
        assert!(!tb.contain_invalid_tag());

        let raw = tb.to_bytes();
        assert_eq!(raw.len(), tb.byte_len());
        let parsed = TlvBuf::from_bytes_with_valid_tags(&raw, BTreeSet::from([1, 2])).unwrap();
        assert_eq!(parsed.find_str(1).as_deref(), Some("hello world!"));
        assert_eq!(parsed.find_bytes(2), Some(&[0xAB; 4][..]));

        let mut tb_invalid = parsed;
        assert!(tb_invalid.append_bytes(5, &[1]));
        assert!(tb_invalid.contain_invalid_tag());
    }

    #[test]
    fn string_tlv_non_numeric_length_is_zero_and_continues() {
        // Non-numeric length field: C++ `atoi` yields 0 and the loop continues.
        let mut raw = Vec::new();
        raw.extend_from_slice(b"tag");
        raw.resize(STRING_TLV_TAG_LEN, b' ');
        raw.extend_from_slice(b"xyz");
        raw.resize(STRING_TLV_TAG_LEN + STRING_TLV_VAL_LEN, b' ');
        raw.extend_from_slice(b"value");

        let decoded = StringTlvMap::decode(&raw).unwrap();
        assert_eq!(decoded.get("tag"), Some(""));
        assert_eq!(decoded.entries.len(), 1);

        // `atoi` stops at the first non-digit ("2abc" -> 2).
        let mut raw = Vec::new();
        raw.extend_from_slice(b"num");
        raw.resize(STRING_TLV_TAG_LEN, b' ');
        raw.extend_from_slice(b"2abc");
        raw.resize(STRING_TLV_TAG_LEN + STRING_TLV_VAL_LEN, b' ');
        raw.extend_from_slice(b"hi");
        let decoded = StringTlvMap::decode(&raw).unwrap();
        assert_eq!(decoded.get("num"), Some("hi"));

        // Negative lengths are rejected (`base.cpp:2871-2873`).
        let mut raw = Vec::new();
        raw.extend_from_slice(b"neg");
        raw.resize(STRING_TLV_TAG_LEN, b' ');
        raw.extend_from_slice(b"-1");
        raw.resize(STRING_TLV_TAG_LEN + STRING_TLV_VAL_LEN, b' ');
        assert!(StringTlvMap::decode(&raw).is_err());
    }

    #[test]
    fn binary_tlv_malformed_clears_and_returns_empty() {
        // Empty / truncated header / zero length / duplicate tag all clear the map
        // instead of surfacing an error, matching `tlv.cpp:40-63`.
        assert_eq!(TlvBuf::from_bytes(&[]).unwrap().byte_len(), 0);
        assert_eq!(TlvBuf::from_bytes(&[1, 0, 0, 0, 5]).unwrap().byte_len(), 0);
        assert_eq!(
            TlvBuf::from_bytes(&[1, 0, 0, 0, 0, 0, 0, 0])
                .unwrap()
                .byte_len(),
            0
        );

        let mut dup = Vec::new();
        dup.extend_from_slice(&1u32.to_le_bytes());
        dup.extend_from_slice(&1u32.to_le_bytes());
        dup.push(0xAA);
        dup.extend_from_slice(&1u32.to_le_bytes());
        dup.extend_from_slice(&1u32.to_le_bytes());
        dup.push(0xBB);
        assert_eq!(TlvBuf::from_bytes(&dup).unwrap().byte_len(), 0);
    }

    #[test]
    fn malformed_binary_tlv_retains_valid_tags() {
        // The delegating constructor sets valid tags after parsing, and `Clear`
        // is a no-op on an empty map, so registered tags survive malformed input.
        let mut tb: TlvBuf =
            TlvBuf::from_bytes_with_valid_tags(&[1, 0, 0, 0, 5], BTreeSet::from([1, 2])).unwrap();
        assert!(tb.append_bytes(9, &[0xAA]));
        assert!(tb.contain_invalid_tag());

        // `clear()` on an empty map leaves valid tags intact.
        let mut empty = TlvBuf::with_valid_tags(BTreeSet::from([1, 2]));
        empty.clear();
        assert!(empty.append_bytes(9, &[0xAA]));
        assert!(empty.contain_invalid_tag());
    }
}
