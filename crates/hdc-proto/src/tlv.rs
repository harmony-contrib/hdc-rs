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
        let s = String::from_utf8_lossy(bytes);
        if s.len() < STRING_TLV_MIN_LEN {
            return Err(ProtoError::Truncated("StringTlv"));
        }
        let mut map = Self::new();
        let mut rest = s.as_ref();
        while rest.len() >= STRING_TLV_MIN_LEN {
            let raw_tag = &rest[..STRING_TLV_TAG_LEN];
            let tag = raw_tag.replace(' ', "");
            rest = &rest[STRING_TLV_TAG_LEN..];

            let raw_len = &rest[..STRING_TLV_VAL_LEN];
            let len_str = raw_len.replace(' ', "");
            let len: usize = len_str
                .parse()
                .map_err(|_| ProtoError::MalformedTlv("invalid StringTlv length"))?;
            rest = &rest[STRING_TLV_VAL_LEN..];

            if rest.len() < len {
                return Err(ProtoError::Truncated("StringTlv value"));
            }
            let val = &rest[..len];
            rest = &rest[len..];

            map.entries.insert(tag.clone(), val.to_string());
            map.ordered_pairs.push((tag, val.to_string()));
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

    pub fn from_bytes_with_valid_tags(bytes: &[u8], valid_tags: BTreeSet<u32>) -> Result<Self> {
        let mut buf = Self::with_valid_tags(valid_tags);
        if bytes.is_empty() {
            return Err(ProtoError::Truncated("empty TlvBuf"));
        }
        let mut pos = 0usize;
        while pos < bytes.len() {
            if bytes.len() - pos < TLV_HEAD_SIZE {
                return Err(ProtoError::Truncated("TlvBuf header"));
            }
            let tag = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap());
            pos += 4;
            let len = u32::from_le_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
            pos += 4;
            if len == 0 || len > bytes.len() - pos || len > TLV_VALUE_MAX_LEN {
                return Err(ProtoError::MalformedTlv("invalid TLV length"));
            }
            if !buf.append_bytes(tag, &bytes[pos..pos + len]) {
                return Err(ProtoError::MalformedTlv("duplicate or invalid TLV tag"));
            }
            pos += len;
        }
        Ok(buf)
    }

    pub fn clear(&mut self) {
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
        self.map
            .keys()
            .any(|tag| !self.valid_tags.contains(tag))
    }

    pub fn byte_len(&self) -> usize {
        self.map
            .values()
            .map(|v| TLV_HEAD_SIZE + v.len())
            .sum()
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
}
