//! Password generator and AES-256-GCM password protection matching
//! `src/common/password.cpp` and `src/common/hdc_huks.cpp`.

use crate::{HdcError, Result};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;

pub const PASSWORD_LENGTH: usize = 10;
pub const AES_GCM_NONCE_SIZE: usize = 12;
pub const AES_GCM_TAG_SIZE: usize = 16;

const SPECIAL_CHARS: &[u8] = b"~!@#$%^&*()-_=+\\|[{}];:'\",<.>/?";

/// Generates a 10-byte password: 1 special char + 1 lowercase letter + 8 ASCII digits
/// (`HdcPassword::GeneratePassword`, `src/common/password.cpp:130-147`).
pub fn generate_password() -> [u8; PASSWORD_LENGTH] {
    let mut out = [0u8; PASSWORD_LENGTH];
    let mut rng = rand::thread_rng();
    let r1 = rng.next_u32();
    out[0] = SPECIAL_CHARS[((r1 >> 16) as usize) % SPECIAL_CHARS.len()];
    out[1] = b'a' + ((r1 & 0xffff) as usize % 26) as u8;
    let r2 = rng.next_u32();
    let bytes = r2.to_le_bytes();
    let mut idx = 2;
    for b in bytes {
        if idx >= PASSWORD_LENGTH {
            break;
        }
        out[idx] = ((b >> 4) % 10) + b'0';
        idx += 1;
        if idx < PASSWORD_LENGTH {
            out[idx] = ((b & 0x0f) % 10) + b'0';
            idx += 1;
        }
    }
    out
}

/// AES-256-GCM encrypt returning `[12B nonce][ciphertext][16B tag]` (38B for 10B password).
pub fn aes_gcm_encrypt(key_32: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| HdcError::Crypto(format!("aes-gcm init: {e}")))?;
    let mut nonce_bytes = [0u8; AES_GCM_NONCE_SIZE];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| HdcError::Crypto(format!("aes-gcm encrypt: {e}")))?;
    let mut out = Vec::with_capacity(AES_GCM_NONCE_SIZE + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Decrypts `[12B nonce][ciphertext][16B tag]` produced by `aes_gcm_encrypt`.
pub fn aes_gcm_decrypt(key_32: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < AES_GCM_NONCE_SIZE + AES_GCM_TAG_SIZE {
        return Err(HdcError::Crypto("ciphertext too short".to_string()));
    }
    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| HdcError::Crypto(format!("aes-gcm init: {e}")))?;
    let nonce = Nonce::from_slice(&data[..AES_GCM_NONCE_SIZE]);
    cipher
        .decrypt(nonce, &data[AES_GCM_NONCE_SIZE..])
        .map_err(|e| HdcError::Crypto(format!("aes-gcm decrypt: {e}")))
}

pub fn bytes_to_upper_hex(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

pub fn hex_to_bytes(hex_str: &str) -> Result<Vec<u8>> {
    hex::decode(hex_str).map_err(|e| HdcError::Crypto(format!("hex decode: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_generation_and_gcm_roundtrip() {
        let pwd = generate_password();
        assert!(SPECIAL_CHARS.contains(&pwd[0]));
        assert!(pwd[1].is_ascii_lowercase());
        assert!(pwd[2..].iter().all(|b| b.is_ascii_digit()));

        let key = [0x42u8; 32];
        let enc = aes_gcm_encrypt(&key, &pwd).unwrap();
        // 12 nonce + 10 pwd + 16 tag = 38 bytes = 76 hex chars
        assert_eq!(enc.len(), 38);
        let hex_enc = bytes_to_upper_hex(&enc);
        assert_eq!(hex_enc.len(), 76);
        let dec = aes_gcm_decrypt(&key, &hex_to_bytes(&hex_enc).unwrap()).unwrap();
        assert_eq!(dec.as_slice(), &pwd);
    }
}
