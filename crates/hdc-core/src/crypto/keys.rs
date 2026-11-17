//! RSA-3072 session keypair, signing/verification (PSS-SHA512 & legacy PKCS#1 v1.5),
//! OAEP-SHA1 PSK wrapping, and legacy `hdc keygen` RSA-4096 `RSAPublicKey` export.

use crate::config::harmony_key_dir;
use crate::{HdcError, Result};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use hdc_proto::constants::{HDC_HOST_DAEMON_BUF_SEPARATOR, RSA_KEY_BITS, RSA_LEGACY_KEY_BITS};
use pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
use pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rand::rngs::OsRng;
use rsa::pss::{
    Signature as PssSignature, SigningKey as PssSigningKey, VerifyingKey as PssVerifyingKey,
};
use rsa::signature::{RandomizedSigner, SignatureEncoding, Verifier};
use rsa::traits::PublicKeyParts;
use rsa::{BigUint, Oaep, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct SessionKeyPair {
    pub private_key: RsaPrivateKey,
    pub public_key: RsaPublicKey,
    /// Standard X.509 SPKI PEM (`-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n`).
    pub public_key_pem: String,
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
}

impl SessionKeyPair {
    /// Builds `hostname\f<PEM_PUBKEY>` as sent by host in `AUTH_PUBLICKEY` step 3.
    pub fn host_pubkey_info(&self, hostname: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(hostname.len() + 1 + self.public_key_pem.len());
        out.extend_from_slice(hostname.as_bytes());
        out.push(HDC_HOST_DAEMON_BUF_SEPARATOR);
        out.extend_from_slice(self.public_key_pem.as_bytes());
        out
    }
}

pub fn get_hostname() -> String {
    if let Ok(h) = std::env::var("HOSTNAME") {
        if !h.is_empty() {
            return h;
        }
    }
    #[cfg(unix)]
    {
        let mut buf = [0u8; 256];
        // SAFETY: passing valid pointer and length to POSIX gethostname.
        let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
        if rc == 0 {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let s = String::from_utf8_lossy(&buf[..end]).into_owned();
            if !s.is_empty() {
                return s;
            }
        }
    }
    #[cfg(windows)]
    if let Ok(c) = std::env::var("COMPUTERNAME") {
        if !c.is_empty() {
            return c;
        }
    }
    "unknown".to_string()
}

pub fn get_username() -> String {
    for var in ["USER", "LOGNAME", "USERNAME"] {
        if let Ok(u) = std::env::var(var) {
            if !u.is_empty() {
                return u;
            }
        }
    }
    "unknown".to_string()
}

/// Loads `~/.harmony/hdckey` and `~/.harmony/hdckey.pub`, generating a fresh RSA-3072
/// PKCS#8 + SPKI pair if missing (`TryLoadPublicKey` in `src/common/auth.cpp:691`).
pub fn load_or_generate_session_keypair(custom_dir: Option<&Path>) -> Result<SessionKeyPair> {
    let dir = match custom_dir {
        Some(d) => d.to_path_buf(),
        None => harmony_key_dir()
            .ok_or_else(|| HdcError::AuthFailed("cannot locate home directory".to_string()))?,
    };
    if !dir.exists() {
        fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o750));
        }
    }
    let priv_path = dir.join("hdckey");
    let pub_path = dir.join("hdckey.pub");

    if !priv_path.exists() {
        let mut rng = OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, RSA_KEY_BITS)
            .map_err(|e| HdcError::Crypto(format!("RSA-3072 keygen: {e}")))?;
        let pub_key = priv_key.to_public_key();
        let priv_pem = priv_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| HdcError::Crypto(format!("encode pkcs8 pem: {e}")))?;
        let pub_pem = pub_key
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| HdcError::Crypto(format!("encode spki pem: {e}")))?;

        write_private_pem_file(&priv_path, priv_pem.as_bytes())?;
        fs::write(&pub_path, pub_pem.as_bytes())?;
        return Ok(SessionKeyPair {
            private_key: priv_key,
            public_key: pub_key,
            public_key_pem: pub_pem,
            private_key_path: priv_path,
            public_key_path: pub_path,
        });
    }

    let priv_pem_str = fs::read_to_string(&priv_path)?;
    let priv_key = parse_private_key_pem(&priv_pem_str)?;
    let pub_key = priv_key.to_public_key();
    let pub_pem = if pub_path.exists() {
        let raw_pub = fs::read_to_string(&pub_path)?;
        // Validate & canonicalize PEM just like `PEM_read_PUBKEY` + `PEM_write_bio_PUBKEY`
        let parsed = RsaPublicKey::from_public_key_pem(&raw_pub)
            .map_err(|e| HdcError::Crypto(format!("parse hdckey.pub: {e}")))?;
        parsed
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| HdcError::Crypto(format!("re-encode hdckey.pub: {e}")))?
    } else {
        let pem = pub_key
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| HdcError::Crypto(format!("encode spki pem: {e}")))?;
        fs::write(&pub_path, pem.as_bytes())?;
        pem
    };

    Ok(SessionKeyPair {
        private_key: priv_key,
        public_key: pub_key,
        public_key_pem: pub_pem,
        private_key_path: priv_path,
        public_key_path: pub_path,
    })
}

fn write_private_pem_file(path: &Path, bytes: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, bytes)?;
        Ok(())
    }
}

pub fn parse_private_key_pem(pem: &str) -> Result<RsaPrivateKey> {
    if let Ok(k) = RsaPrivateKey::from_pkcs8_pem(pem) {
        return Ok(k);
    }
    if let Ok(k) = RsaPrivateKey::from_pkcs1_pem(pem) {
        return Ok(k);
    }
    Err(HdcError::Crypto(
        "failed to parse private key PEM (PKCS#8 or PKCS#1)".to_string(),
    ))
}

pub fn parse_public_key_pem(pem: &str) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_pem(pem)
        .map_err(|e| HdcError::Crypto(format!("parse public key PEM: {e}")))
}

/// Computes uppercase colon-separated SHA-256 fingerprint of a PEM string (for UI prompt).
pub fn pubkey_sha256_fingerprint(pubkey_pem: &str) -> String {
    let digest = Sha256::digest(pubkey_pem.as_bytes());
    digest
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Modern `RSA_3072_SHA512` auth signing (`auth.cpp:886-919`):
/// Computes `SHA512(token)`, signs digest with RSA-PSS (`Sha512`, `salt_len = 64`),
/// returns single-line Base64 bytes (512 bytes for RSA-3072).
pub fn sign_token_pss_sha512(private_key: &RsaPrivateKey, token: &[u8]) -> Result<String> {
    let signing_key = PssSigningKey::<Sha512>::new(private_key.clone());
    let mut rng = OsRng;
    let sig = signing_key.sign_with_rng(&mut rng, token);
    Ok(BASE64.encode(sig.to_bytes()))
}

/// Daemon verification counterpart to `sign_token_pss_sha512`.
pub fn verify_token_pss_sha512(
    public_key: &RsaPublicKey,
    token: &[u8],
    sig_b64: &[u8],
) -> Result<()> {
    let sig_raw = BASE64
        .decode(sig_b64)
        .map_err(|e| HdcError::AuthFailed(format!("base64 decode sig: {e}")))?;
    let sig = PssSignature::try_from(sig_raw.as_slice())
        .map_err(|e| HdcError::AuthFailed(format!("invalid PSS signature: {e}")))?;
    let verifying_key = PssVerifyingKey::<Sha512>::new(public_key.clone());
    verifying_key
        .verify(token, &sig)
        .map_err(|e| HdcError::AuthFailed(format!("PSS verify failed: {e}")))
}

/// Legacy `RSA_ENCRYPT` auth signing (`auth.cpp:921-954`):
/// `RSA_private_encrypt(token, RSA_PKCS1_PADDING)` -> single-line Base64.
pub fn sign_token_legacy_pkcs1v15(private_key: &RsaPrivateKey, token: &[u8]) -> Result<String> {
    let scheme = Pkcs1v15Sign::new_unprefixed();
    let sig = private_key
        .sign(scheme, token)
        .map_err(|e| HdcError::Crypto(format!("legacy PKCS#1 v1.5 sign: {e}")))?;
    Ok(BASE64.encode(sig))
}

/// Legacy `RSA_ENCRYPT` verification (`RSA_public_decrypt` equivalent).
pub fn verify_token_legacy_pkcs1v15(
    public_key: &RsaPublicKey,
    token: &[u8],
    sig_b64: &[u8],
) -> Result<()> {
    let sig = BASE64
        .decode(sig_b64)
        .map_err(|e| HdcError::AuthFailed(format!("base64 decode sig: {e}")))?;
    let scheme = Pkcs1v15Sign::new_unprefixed();
    public_key
        .verify(scheme, token, &sig)
        .map_err(|e| HdcError::AuthFailed(format!("legacy PKCS#1 verify failed: {e}")))
}

/// Encrypts 32-byte PSK with Host RSA-3072 SPKI PEM using `RSA_PKCS1_OAEP_PADDING`
/// (OpenSSL default SHA-1 for OAEP hash and MGF1!), returning single-line Base64 (512 chars).
pub fn encrypt_psk_oaep_sha1(public_key: &RsaPublicKey, psk: &[u8]) -> Result<String> {
    let mut rng = OsRng;
    let padding = Oaep::new::<Sha1>();
    let ct = public_key
        .encrypt(&mut rng, padding, psk)
        .map_err(|e| HdcError::Crypto(format!("RSA-OAEP-SHA1 encrypt: {e}")))?;
    Ok(BASE64.encode(ct))
}

/// Decrypts Base64 OAEP-SHA1 ciphertext from Daemon `AUTH_SSL_TLS_PSK` step 4a.
pub fn decrypt_psk_oaep_sha1(private_key: &RsaPrivateKey, b64_ct: &[u8]) -> Result<Vec<u8>> {
    let ct = BASE64
        .decode(b64_ct)
        .map_err(|e| HdcError::Crypto(format!("base64 decode PSK: {e}")))?;
    let padding = Oaep::new::<Sha1>();
    private_key
        .decrypt(padding, &ct)
        .map_err(|e| HdcError::Crypto(format!("RSA-OAEP-SHA1 decrypt: {e}")))
}

/// Legacy `hdc keygen <FILE>` (`HdcAuth::GenerateKey` in `src/common/auth.cpp:54-225`):
/// Generates 4096-bit RSA private key (`<FILE>` PKCS#8 PEM) and `<FILE>.pub` containing
/// `Base64(RSAPublicKey_struct) + " <user>@<host>"`.
pub fn generate_legacy_keygen_pair(file_path: &Path) -> Result<()> {
    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, RSA_LEGACY_KEY_BITS)
        .map_err(|e| HdcError::Crypto(format!("RSA-4096 keygen: {e}")))?;
    let priv_pem = priv_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| HdcError::Crypto(format!("encode RSA-4096 pkcs8: {e}")))?;
    write_private_pem_file(file_path, priv_pem.as_bytes())?;

    let pub_key = priv_key.to_public_key();
    let rsa_pub_struct = encode_legacy_rsa_public_key_struct(&pub_key)?;
    let b64 = BASE64.encode(rsa_pub_struct);
    let user = get_username();
    let host = get_hostname();
    let pub_content = format!("{b64} {user}@{host}");

    let mut pub_path = file_path.as_os_str().to_os_string();
    pub_path.push(".pub");
    fs::write(PathBuf::from(pub_path), pub_content.as_bytes())?;
    Ok(())
}

/// Serializes `struct RSAPublicKey` (4096-bit, 128 little-endian u32 words + Montgomery `rr` + `n0inv`).
fn encode_legacy_rsa_public_key_struct(pub_key: &RsaPublicKey) -> Result<Vec<u8>> {
    const WORDS: usize = 128; // 512 bytes / 4
    let n_bytes_le = pub_key.n().to_bytes_le();
    let mut n_words = [0u32; WORDS];
    for (i, chunk) in n_bytes_le.chunks(4).take(WORDS).enumerate() {
        let mut word_bytes = [0u8; 4];
        word_bytes[..chunk.len()].copy_from_slice(chunk);
        n_words[i] = u32::from_le_bytes(word_bytes);
    }

    // rsaN0inv = -1 / n[0] mod 2^32
    let n0 = n_words[0] as u64;
    let inv = mod_inv_u32(n0 as u32)?;
    let rsa_n0inv = 0u32.wrapping_sub(inv);

    // rr = (2^(128 * 32))^2 mod n = 2^8192 mod n
    let n_big = BigUint::from_bytes_le(&n_bytes_le);
    let r_sq = BigUint::from(1u8) << (WORDS * 32 * 2);
    let rr_big = r_sq % n_big;
    let rr_bytes_le = rr_big.to_bytes_le();
    let mut rr_words = [0u32; WORDS];
    for (i, chunk) in rr_bytes_le.chunks(4).take(WORDS).enumerate() {
        let mut word_bytes = [0u8; 4];
        word_bytes[..chunk.len()].copy_from_slice(chunk);
        rr_words[i] = u32::from_le_bytes(word_bytes);
    }

    let e_val: u64 = pub_key
        .e()
        .to_bytes_le()
        .iter()
        .enumerate()
        .fold(0u64, |acc, (i, &b)| acc | (u64::from(b) << (i * 8)));

    // C struct layout on 64-bit LP64 matches 4 + 4 + 512 + 512 + [4 pad] + 8 = 1044 or 1040?
    // Actually: wordModulusSize (4B) + rsaN0inv (4B) = 8B (already 8-byte aligned!),
    // modulus[128] (512B), rr[128] (512B) -> offset 1032 (multiple of 8!), exponent (8B) -> 1040 bytes!
    let mut out = Vec::with_capacity(8 + WORDS * 4 * 2 + 8);
    out.extend_from_slice(&(WORDS as i32).to_le_bytes());
    out.extend_from_slice(&rsa_n0inv.to_le_bytes());
    for w in n_words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    for w in rr_words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    out.extend_from_slice(&e_val.to_le_bytes());
    Ok(out)
}

fn mod_inv_u32(a: u32) -> Result<u32> {
    if a.is_multiple_of(2) {
        return Err(HdcError::Crypto("RSA modulus is even".to_string()));
    }
    // Newton-Raphson mod 2^32: x = x * (2 - a * x)
    let mut x = 1u32;
    for _ in 0..5 {
        x = x.wrapping_mul(2u32.wrapping_sub(a.wrapping_mul(x)));
    }
    Ok(x)
}

/// Helper to also export PKCS#1 PEM if ever needed in tests.
pub fn private_key_to_pkcs1_pem(priv_key: &RsaPrivateKey) -> Result<String> {
    priv_key
        .to_pkcs1_pem(LineEnding::LF)
        .map(|z| z.to_string())
        .map_err(|e| HdcError::Crypto(format!("pkcs1 pem: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn session_keypair_pss_and_legacy_and_oaep_roundtrips() {
        let tmp = TempDir::new().unwrap();
        let kp = load_or_generate_session_keypair(Some(tmp.path())).unwrap();
        assert!(kp.public_key_pem.starts_with("-----BEGIN PUBLIC KEY-----"));
        // Reloading reuses the existing files
        let kp2 = load_or_generate_session_keypair(Some(tmp.path())).unwrap();
        assert_eq!(kp.public_key_pem, kp2.public_key_pem);

        let token = b"0123456789abcdef0123";
        let sig_pss = sign_token_pss_sha512(&kp.private_key, token).unwrap();
        verify_token_pss_sha512(&kp.public_key, token, sig_pss.as_bytes()).unwrap();
        assert!(verify_token_pss_sha512(&kp.public_key, b"wrong", sig_pss.as_bytes()).is_err());

        let sig_legacy = sign_token_legacy_pkcs1v15(&kp.private_key, token).unwrap();
        verify_token_legacy_pkcs1v15(&kp.public_key, token, sig_legacy.as_bytes()).unwrap();

        let psk = [0xABu8; 32];
        let enc_psk = encrypt_psk_oaep_sha1(&kp.public_key, &psk).unwrap();
        assert_eq!(enc_psk.len(), 512);
        let dec_psk = decrypt_psk_oaep_sha1(&kp.private_key, enc_psk.as_bytes()).unwrap();
        assert_eq!(dec_psk, psk);
    }
}
