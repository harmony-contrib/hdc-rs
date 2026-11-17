//! Pure-Rust cryptography for HDC authentication and encrypted TCP sessions:
//! - `keys`: RSA-3072 PKCS#8 / SPKI PEM session keys, PSS-SHA512, legacy PKCS#1 v1.5,
//!   OAEP-SHA1 PSK wrapping, and legacy RSA-4096 `keygen` Montgomery `RSAPublicKey` format.
//! - `password`: 10-byte password generation + AES-256-GCM 76-hex-char protection.
//! - `tls_psk`: RFC 8446 TLS 1.3 External PSK (`TLS_AES_128_GCM_SHA256`) state machine.

pub mod keys;
pub mod password;
pub mod tls_psk;

pub use keys::{
    decrypt_psk_oaep_sha1, encrypt_psk_oaep_sha1, generate_legacy_keygen_pair,
    load_or_generate_session_keypair, pubkey_sha256_fingerprint, sign_token_legacy_pkcs1v15,
    sign_token_pss_sha512, verify_token_legacy_pkcs1v15, verify_token_pss_sha512,
    SessionKeyPair,
};
pub use password::{
    aes_gcm_decrypt, aes_gcm_encrypt, bytes_to_upper_hex, generate_password, hex_to_bytes,
    PASSWORD_LENGTH,
};
pub use tls_psk::{Tls13PskClient, Tls13PskServer};
