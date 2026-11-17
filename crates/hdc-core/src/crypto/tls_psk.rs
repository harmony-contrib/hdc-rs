//! Pure-Rust RFC 8446 TLS 1.3 External PSK (`TLS_AES_128_GCM_SHA256`) memory-BIO engine.
//!
//! Designed for 100% OpenSSL 3.x interoperability over HDC's `AUTH_SSL_TLS_PSK`
//! (`CMD_KERNEL_HANDSHAKE` with `authType = 6`, PSK identity `"Client_identity"`):
//! - Client `perform_handshake(&[])` -> emits `ClientHello` (with `psk_dhe_ke` X25519 + `psk_ke`, and `ext binder`).
//! - Server `perform_handshake(ch)` -> emits `ServerHello + [ChangeCipherSpec] + EncryptedExtensions + ServerFinished`.
//! - Client `perform_handshake(sh_flight)` -> emits `[ChangeCipherSpec] + ClientFinished` (`is_finished() == true`).
//! - Server `perform_handshake(cfin)` -> emits encrypted `NewSessionTicket` (`is_finished() == true`, matching OpenSSL 3.x's 4th flight!).
//! - Client `perform_handshake(nst_flight)` -> absorbs `NewSessionTicket` and returns `Ok(None)` (`RET_SSL_HANDSHAKE_FINISHED`).
//! - Post-handshake `encrypt` / `decrypt_into` splits records at 16 KiB (`BUF_SIZE_DEFAULT16`) with 22B TLS 1.3 overhead.

use crate::{HdcError, Result};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use hdc_proto::constants::{BUF_SIZE_DEFAULT16, BUF_SIZE_PSK, STR_PSK_IDENTITY};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use x25519_dalek::{EphemeralSecret, PublicKey};
use zeroize::Zeroize;

type HmacSha256 = Hmac<Sha256>;

const CIPHER_TLS_AES_128_GCM_SHA256: [u8; 2] = [0x13, 0x01];
const RECORD_TYPE_CHANGE_CIPHER_SPEC: u8 = 20;
const RECORD_TYPE_ALERT: u8 = 21;
const RECORD_TYPE_HANDSHAKE: u8 = 22;
const RECORD_TYPE_APPLICATION_DATA: u8 = 23;

const HS_CLIENT_HELLO: u8 = 1;
const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_FINISHED: u8 = 20;

const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_PRE_SHARED_KEY: u16 = 0x0029;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;

const GROUP_X25519: u16 = 0x001d;
const PSK_KE: u8 = 0;
const PSK_DHE_KE: u8 = 1;

#[derive(Clone)]
struct TrafficKeys {
    key: [u8; 16],
    iv: [u8; 12],
    seq: u64,
}

impl Drop for TrafficKeys {
    fn drop(&mut self) {
        self.key.zeroize();
        self.iv.zeroize();
    }
}

impl TrafficKeys {
    fn from_secret(secret: &[u8; 32]) -> Result<Self> {
        let key_vec = hkdf_expand_label(secret, b"key", &[], 16)?;
        let iv_vec = hkdf_expand_label(secret, b"iv", &[], 12)?;
        let mut key = [0u8; 16];
        let mut iv = [0u8; 12];
        key.copy_from_slice(&key_vec);
        iv.copy_from_slice(&iv_vec);
        Ok(Self { key, iv, seq: 0 })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_be = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_be[i];
        }
        self.seq = self.seq.wrapping_add(1);
        nonce
    }

    fn seal_record(&mut self, inner_type: u8, plaintext: &[u8]) -> Result<Vec<u8>> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(inner_type);
        let encrypted_len = inner.len() + 16;
        let aad = [
            RECORD_TYPE_APPLICATION_DATA,
            0x03,
            0x03,
            ((encrypted_len >> 8) as u8),
            (encrypted_len as u8),
        ];
        let nonce_bytes = self.next_nonce();
        let cipher = Aes128Gcm::new_from_slice(&self.key)
            .map_err(|e| HdcError::TlsPsk(format!("aes-128-gcm init: {e}")))?;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: &inner,
                    aad: &aad,
                },
            )
            .map_err(|e| HdcError::TlsPsk(format!("aes-128-gcm seal: {e}")))?;

        let mut record = Vec::with_capacity(5 + ct.len());
        record.extend_from_slice(&aad);
        record.extend_from_slice(&ct);
        Ok(record)
    }

    fn open_record(&mut self, header: [u8; 5], ciphertext: &[u8]) -> Result<(u8, Vec<u8>)> {
        let nonce_bytes = self.next_nonce();
        let cipher = Aes128Gcm::new_from_slice(&self.key)
            .map_err(|e| HdcError::TlsPsk(format!("aes-128-gcm init: {e}")))?;
        let mut plain = cipher
            .decrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &header,
                },
            )
            .map_err(|e| HdcError::TlsPsk(format!("aes-128-gcm open: {e}")))?;

        while let Some(&last) = plain.last() {
            plain.pop();
            if last != 0 {
                return Ok((last, plain));
            }
        }
        Err(HdcError::TlsPsk(
            "TLSInnerPlaintext missing content type".to_string(),
        ))
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
    let mut out = [0u8; 32];
    out.copy_from_slice(&prk);
    out
}

fn hkdf_expand_label(
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    len: usize,
) -> Result<Vec<u8>> {
    let hk =
        Hkdf::<Sha256>::from_prk(secret).map_err(|e| HdcError::TlsPsk(format!("hkdf prk: {e}")))?;
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    let mut out = vec![0u8; len];
    hk.expand(&info, &mut out)
        .map_err(|e| HdcError::TlsPsk(format!("hkdf expand: {e}")))?;
    Ok(out)
}

fn derive_secret(secret: &[u8; 32], label: &[u8], transcript_msgs: &[u8]) -> Result<[u8; 32]> {
    let th = sha256(transcript_msgs);
    let v = hkdf_expand_label(secret, label, &th, 32)?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<[u8; 32]> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key)
        .map_err(|e| HdcError::TlsPsk(format!("hmac init: {e}")))?;
    mac.update(data);
    let res = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&res);
    Ok(out)
}

fn wrap_handshake(hs_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(hs_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn wrap_plaintext_record(record_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(record_type);
    out.extend_from_slice(&[0x03, 0x03]);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

type SplitRecord = (u8, [u8; 5], Vec<u8>);

fn split_one_record(buf: &mut Vec<u8>) -> Result<Option<SplitRecord>> {
    if buf.len() < 5 {
        return Ok(None);
    }
    let rec_type = buf[0];
    let header = [buf[0], buf[1], buf[2], buf[3], buf[4]];
    let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if len > 18432 {
        return Err(HdcError::TlsPsk(format!("TLS record too large: {len}")));
    }
    if buf.len() < 5 + len {
        return Ok(None);
    }
    let payload = buf[5..5 + len].to_vec();
    buf.drain(..5 + len);
    Ok(Some((rec_type, header, payload)))
}

fn push_ext(out: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientStage {
    NeedSendClientHello,
    NeedServerHello,
    NeedEncryptedFlight,
    Finished,
}

/// Pure-Rust RFC 8446 TLS 1.3 External PSK Client.
pub struct Tls13PskClient {
    early_secret: [u8; 32],
    handshake_secret: [u8; 32],
    client_hs_secret: [u8; 32],
    server_hs_secret: [u8; 32],
    stage: ClientStage,
    legacy_session_id: [u8; 32],
    x25519_secret: Option<EphemeralSecret>,
    transcript: Vec<u8>,
    client_hs_keys: Option<TrafficKeys>,
    server_hs_keys: Option<TrafficKeys>,
    client_app_keys: Option<TrafficKeys>,
    server_app_keys: Option<TrafficKeys>,
    in_buf: Vec<u8>,
    hs_frag_buf: Vec<u8>,
}

impl Drop for Tls13PskClient {
    fn drop(&mut self) {
        self.early_secret.zeroize();
        self.handshake_secret.zeroize();
        self.client_hs_secret.zeroize();
        self.server_hs_secret.zeroize();
    }
}

impl Tls13PskClient {
    pub fn new(psk_bytes: &[u8]) -> Result<Self> {
        if psk_bytes.len() != BUF_SIZE_PSK {
            return Err(HdcError::TlsPsk(format!(
                "invalid PSK length: {}",
                psk_bytes.len()
            )));
        }
        let early_secret = hkdf_extract(&[0u8; 32], psk_bytes);
        let mut sid = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sid);
        Ok(Self {
            early_secret,
            handshake_secret: [0u8; 32],
            client_hs_secret: [0u8; 32],
            server_hs_secret: [0u8; 32],
            stage: ClientStage::NeedSendClientHello,
            legacy_session_id: sid,
            x25519_secret: None,
            transcript: Vec::new(),
            client_hs_keys: None,
            server_hs_keys: None,
            client_app_keys: None,
            server_app_keys: None,
            in_buf: Vec::new(),
            hs_frag_buf: Vec::new(),
        })
    }

    pub fn is_finished(&self) -> bool {
        self.stage == ClientStage::Finished
    }

    pub fn feed_encrypted(&mut self, data: &[u8]) {
        self.in_buf.extend_from_slice(data);
    }

    /// Runs the next step of the TLS 1.3 handshake.
    /// Returns `Ok(None)` when the handshake is already complete (`RET_SSL_HANDSHAKE_FINISHED`).
    pub fn perform_handshake(&mut self, incoming: &[u8]) -> Result<Option<Vec<u8>>> {
        if !incoming.is_empty() {
            self.in_buf.extend_from_slice(incoming);
        }
        if self.stage == ClientStage::Finished {
            // Drain post-handshake NewSessionTicket records sent in the 4th HDC flight
            let _ = self.decrypt_into(&mut Vec::new())?;
            return Ok(None);
        }
        if self.stage == ClientStage::NeedSendClientHello {
            let ch_msg = self.build_client_hello()?;
            self.transcript.extend_from_slice(&ch_msg);
            self.stage = ClientStage::NeedServerHello;
            return Ok(Some(wrap_plaintext_record(RECORD_TYPE_HANDSHAKE, &ch_msg)));
        }

        while let Some((rec_type, hdr, payload)) = split_one_record(&mut self.in_buf)? {
            match rec_type {
                RECORD_TYPE_CHANGE_CIPHER_SPEC => continue,
                RECORD_TYPE_ALERT => {
                    return Err(HdcError::TlsPsk(format!("server sent alert: {payload:?}")));
                }
                RECORD_TYPE_HANDSHAKE => {
                    if self.stage != ClientStage::NeedServerHello {
                        return Err(HdcError::TlsPsk(
                            "unexpected plaintext handshake record".to_string(),
                        ));
                    }
                    self.hs_frag_buf.extend_from_slice(&payload);
                    self.process_server_hello()?;
                }
                RECORD_TYPE_APPLICATION_DATA => {
                    let s_hs = self.server_hs_keys.as_mut().ok_or_else(|| {
                        HdcError::TlsPsk("received encrypted record before ServerHello".to_string())
                    })?;
                    let (inner_type, inner_payload) = s_hs.open_record(hdr, &payload)?;
                    if inner_type == RECORD_TYPE_ALERT {
                        return Err(HdcError::TlsPsk(format!(
                            "encrypted server alert: {inner_payload:?}"
                        )));
                    }
                    if inner_type != RECORD_TYPE_HANDSHAKE {
                        return Err(HdcError::TlsPsk(format!(
                            "unexpected inner record type {inner_type}"
                        )));
                    }
                    self.hs_frag_buf.extend_from_slice(&inner_payload);
                    if let Some(flight) = self.process_encrypted_flight()? {
                        return Ok(Some(flight));
                    }
                }
                other => {
                    return Err(HdcError::TlsPsk(format!("unexpected record type {other}")));
                }
            }
        }

        Err(HdcError::TlsPsk(
            "incomplete TLS server handshake flight".to_string(),
        ))
    }

    fn build_client_hello(&mut self) -> Result<Vec<u8>> {
        let mut random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut random);
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let pubkey = PublicKey::from(&secret);
        self.x25519_secret = Some(secret);

        let mut exts = Vec::new();
        push_ext(&mut exts, EXT_SUPPORTED_VERSIONS, &[2, 0x03, 0x04]);
        push_ext(&mut exts, EXT_SUPPORTED_GROUPS, &[0, 2, 0x00, 0x1d]);

        let mut ks = Vec::with_capacity(2 + 4 + 32);
        ks.extend_from_slice(&36u16.to_be_bytes());
        ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
        ks.extend_from_slice(&32u16.to_be_bytes());
        ks.extend_from_slice(pubkey.as_bytes());
        push_ext(&mut exts, EXT_KEY_SHARE, &ks);

        push_ext(
            &mut exts,
            EXT_PSK_KEY_EXCHANGE_MODES,
            &[2, PSK_DHE_KE, PSK_KE],
        );

        let id_bytes = STR_PSK_IDENTITY.as_bytes();
        let identity_entry_len = 2 + id_bytes.len() + 4;
        let binders_total_len = 2 + 1 + 32;
        let mut psk_ext = Vec::with_capacity(2 + identity_entry_len + binders_total_len);
        psk_ext.extend_from_slice(&(identity_entry_len as u16).to_be_bytes());
        psk_ext.extend_from_slice(&(id_bytes.len() as u16).to_be_bytes());
        psk_ext.extend_from_slice(id_bytes);
        psk_ext.extend_from_slice(&0u32.to_be_bytes());
        psk_ext.extend_from_slice(&33u16.to_be_bytes());
        psk_ext.push(32u8);
        psk_ext.extend_from_slice(&[0u8; 32]);
        push_ext(&mut exts, EXT_PRE_SHARED_KEY, &psk_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&random);
        body.push(self.legacy_session_id.len() as u8);
        body.extend_from_slice(&self.legacy_session_id);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&CIPHER_TLS_AES_128_GCM_SHA256);
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut msg = wrap_handshake(HS_CLIENT_HELLO, &body);
        let truncate_at = msg.len() - binders_total_len;
        let binder_key = derive_secret(&self.early_secret, b"ext binder", &[])?;
        let finished_key = hkdf_expand_label(&binder_key, b"finished", &[], 32)?;
        let binder = hmac_sha256(&finished_key, &sha256(&msg[..truncate_at]))?;
        let msg_len = msg.len();
        msg[msg_len - 32..].copy_from_slice(&binder);
        Ok(msg)
    }

    fn process_server_hello(&mut self) -> Result<()> {
        if self.hs_frag_buf.len() < 4 {
            return Ok(());
        }
        let hs_type = self.hs_frag_buf[0];
        let len = ((self.hs_frag_buf[1] as usize) << 16)
            | ((self.hs_frag_buf[2] as usize) << 8)
            | (self.hs_frag_buf[3] as usize);
        if self.hs_frag_buf.len() < 4 + len {
            return Ok(());
        }
        if hs_type != HS_SERVER_HELLO {
            return Err(HdcError::TlsPsk(format!(
                "expected ServerHello, got {hs_type}"
            )));
        }
        let sh_msg: Vec<u8> = self.hs_frag_buf.drain(..4 + len).collect();
        let sh_body = &sh_msg[4..];
        if sh_body.len() < 35 {
            return Err(HdcError::TlsPsk("ServerHello too short".to_string()));
        }
        let mut pos = 34;
        let sid_len = sh_body[pos] as usize;
        pos += 1 + sid_len;
        if sh_body.len() < pos + 5 {
            return Err(HdcError::TlsPsk("ServerHello truncated".to_string()));
        }
        if sh_body[pos..pos + 2] != CIPHER_TLS_AES_128_GCM_SHA256 {
            return Err(HdcError::TlsPsk(
                "server chose unsupported cipher".to_string(),
            ));
        }
        pos += 3;
        let exts_len = u16::from_be_bytes([sh_body[pos], sh_body[pos + 1]]) as usize;
        pos += 2;
        if sh_body.len() < pos + exts_len {
            return Err(HdcError::TlsPsk(
                "ServerHello extensions truncated".to_string(),
            ));
        }
        let mut ext_pos = pos;
        let ext_end = pos + exts_len;
        let mut server_pub: Option<[u8; 32]> = None;
        let mut psk_selected: Option<u16> = None;
        let mut ver_ok = false;
        while ext_pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([sh_body[ext_pos], sh_body[ext_pos + 1]]);
            let elen = u16::from_be_bytes([sh_body[ext_pos + 2], sh_body[ext_pos + 3]]) as usize;
            ext_pos += 4;
            if ext_pos + elen > ext_end {
                return Err(HdcError::TlsPsk(
                    "ServerHello extension overflow".to_string(),
                ));
            }
            let edata = &sh_body[ext_pos..ext_pos + elen];
            match etype {
                EXT_SUPPORTED_VERSIONS if edata == [0x03, 0x04] => ver_ok = true,
                EXT_PRE_SHARED_KEY if edata.len() == 2 => {
                    psk_selected = Some(u16::from_be_bytes([edata[0], edata[1]]));
                }
                EXT_KEY_SHARE if edata.len() == 36 => {
                    let grp = u16::from_be_bytes([edata[0], edata[1]]);
                    if grp == GROUP_X25519 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&edata[4..36]);
                        server_pub = Some(k);
                    }
                }
                _ => {}
            }
            ext_pos += elen;
        }
        if !ver_ok || psk_selected != Some(0) {
            return Err(HdcError::TlsPsk(
                "server did not accept TLS 1.3 PSK".to_string(),
            ));
        }

        let shared_ikm = if let Some(spub) = server_pub {
            let sec = self
                .x25519_secret
                .take()
                .ok_or_else(|| HdcError::TlsPsk("missing client x25519 secret".to_string()))?;
            sec.diffie_hellman(&PublicKey::from(spub)).to_bytes()
        } else {
            [0u8; 32]
        };

        self.transcript.extend_from_slice(&sh_msg);
        let derived_early = derive_secret(&self.early_secret, b"derived", &[])?;
        self.handshake_secret = hkdf_extract(&derived_early, &shared_ikm);
        self.client_hs_secret =
            derive_secret(&self.handshake_secret, b"c hs traffic", &self.transcript)?;
        self.server_hs_secret =
            derive_secret(&self.handshake_secret, b"s hs traffic", &self.transcript)?;
        self.client_hs_keys = Some(TrafficKeys::from_secret(&self.client_hs_secret)?);
        self.server_hs_keys = Some(TrafficKeys::from_secret(&self.server_hs_secret)?);
        self.stage = ClientStage::NeedEncryptedFlight;
        Ok(())
    }

    fn process_encrypted_flight(&mut self) -> Result<Option<Vec<u8>>> {
        while self.hs_frag_buf.len() >= 4 {
            let hs_type = self.hs_frag_buf[0];
            let len = ((self.hs_frag_buf[1] as usize) << 16)
                | ((self.hs_frag_buf[2] as usize) << 8)
                | (self.hs_frag_buf[3] as usize);
            if self.hs_frag_buf.len() < 4 + len {
                break;
            }
            let msg: Vec<u8> = self.hs_frag_buf.drain(..4 + len).collect();
            match hs_type {
                HS_ENCRYPTED_EXTENSIONS => {
                    self.transcript.extend_from_slice(&msg);
                }
                HS_FINISHED => {
                    let fin_key = hkdf_expand_label(&self.server_hs_secret, b"finished", &[], 32)?;
                    let expected = hmac_sha256(&fin_key, &sha256(&self.transcript))?;
                    if msg.len() != 36 || msg[4..] != expected {
                        return Err(HdcError::TlsPsk("ServerFinished MAC mismatch".to_string()));
                    }
                    self.transcript.extend_from_slice(&msg);

                    let derived_hs = derive_secret(&self.handshake_secret, b"derived", &[])?;
                    let master_secret = hkdf_extract(&derived_hs, &[0u8; 32]);
                    let c_ap_sec =
                        derive_secret(&master_secret, b"c ap traffic", &self.transcript)?;
                    let s_ap_sec =
                        derive_secret(&master_secret, b"s ap traffic", &self.transcript)?;
                    self.client_app_keys = Some(TrafficKeys::from_secret(&c_ap_sec)?);
                    self.server_app_keys = Some(TrafficKeys::from_secret(&s_ap_sec)?);

                    let c_fin_key =
                        hkdf_expand_label(&self.client_hs_secret, b"finished", &[], 32)?;
                    let c_fin_mac = hmac_sha256(&c_fin_key, &sha256(&self.transcript))?;
                    let c_fin_msg = wrap_handshake(HS_FINISHED, &c_fin_mac);

                    let c_hs = self.client_hs_keys.as_mut().unwrap();
                    let mut out = wrap_plaintext_record(RECORD_TYPE_CHANGE_CIPHER_SPEC, &[1]);
                    out.extend_from_slice(&c_hs.seal_record(RECORD_TYPE_HANDSHAKE, &c_fin_msg)?);
                    self.stage = ClientStage::Finished;
                    return Ok(Some(out));
                }
                other => {
                    return Err(HdcError::TlsPsk(format!(
                        "unexpected encrypted handshake message {other}"
                    )));
                }
            }
        }
        Ok(None)
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let keys = self
            .client_app_keys
            .as_mut()
            .ok_or_else(|| HdcError::TlsPsk("TLS client handshake not finished".to_string()))?;
        let mut out = Vec::new();
        for chunk in plaintext.chunks(BUF_SIZE_DEFAULT16) {
            out.extend_from_slice(&keys.seal_record(RECORD_TYPE_APPLICATION_DATA, chunk)?);
        }
        Ok(out)
    }

    pub fn decrypt_into(&mut self, out_plain: &mut Vec<u8>) -> Result<usize> {
        let keys = self
            .server_app_keys
            .as_mut()
            .ok_or_else(|| HdcError::TlsPsk("TLS client handshake not finished".to_string()))?;
        let mut total = 0usize;
        while let Some((rec_type, hdr, payload)) = split_one_record(&mut self.in_buf)? {
            match rec_type {
                RECORD_TYPE_CHANGE_CIPHER_SPEC => continue,
                RECORD_TYPE_APPLICATION_DATA => {
                    let (inner_type, plain) = keys.open_record(hdr, &payload)?;
                    match inner_type {
                        RECORD_TYPE_APPLICATION_DATA => {
                            total += plain.len();
                            out_plain.extend_from_slice(&plain);
                        }
                        RECORD_TYPE_HANDSHAKE => {
                            // Absorb post-handshake NewSessionTicket
                            continue;
                        }
                        RECORD_TYPE_ALERT => {
                            if plain == [1, 0] {
                                break;
                            }
                            return Err(HdcError::TlsPsk(format!("TLS alert: {plain:?}")));
                        }
                        _ => {}
                    }
                }
                other => {
                    return Err(HdcError::TlsPsk(format!(
                        "unexpected record type {other} post-handshake"
                    )));
                }
            }
        }
        Ok(total)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServerStage {
    NeedClientHello,
    NeedClientFinished,
    Finished,
}

/// Pure-Rust RFC 8446 TLS 1.3 External PSK Server.
pub struct Tls13PskServer {
    early_secret: [u8; 32],
    client_hs_secret: [u8; 32],
    stage: ServerStage,
    transcript_at_sfin: Vec<u8>,
    client_hs_keys: Option<TrafficKeys>,
    client_app_keys: Option<TrafficKeys>,
    server_app_keys: Option<TrafficKeys>,
    in_buf: Vec<u8>,
    hs_frag_buf: Vec<u8>,
}

impl Drop for Tls13PskServer {
    fn drop(&mut self) {
        self.early_secret.zeroize();
        self.client_hs_secret.zeroize();
    }
}

impl Tls13PskServer {
    pub fn new(psk_bytes: &[u8]) -> Result<Self> {
        if psk_bytes.len() != BUF_SIZE_PSK {
            return Err(HdcError::TlsPsk(format!(
                "invalid PSK length: {}",
                psk_bytes.len()
            )));
        }
        let early_secret = hkdf_extract(&[0u8; 32], psk_bytes);
        Ok(Self {
            early_secret,
            client_hs_secret: [0u8; 32],
            stage: ServerStage::NeedClientHello,
            transcript_at_sfin: Vec::new(),
            client_hs_keys: None,
            client_app_keys: None,
            server_app_keys: None,
            in_buf: Vec::new(),
            hs_frag_buf: Vec::new(),
        })
    }

    pub fn is_finished(&self) -> bool {
        self.stage == ServerStage::Finished
    }

    pub fn feed_encrypted(&mut self, data: &[u8]) {
        self.in_buf.extend_from_slice(data);
    }

    pub fn perform_handshake(&mut self, incoming: &[u8]) -> Result<Option<Vec<u8>>> {
        if !incoming.is_empty() {
            self.in_buf.extend_from_slice(incoming);
        }
        if self.stage == ServerStage::Finished {
            return Ok(None);
        }
        while let Some((rec_type, hdr, payload)) = split_one_record(&mut self.in_buf)? {
            match rec_type {
                RECORD_TYPE_CHANGE_CIPHER_SPEC => continue,
                RECORD_TYPE_ALERT => {
                    return Err(HdcError::TlsPsk(format!("client sent alert: {payload:?}")));
                }
                RECORD_TYPE_HANDSHAKE => {
                    if self.stage != ServerStage::NeedClientHello {
                        return Err(HdcError::TlsPsk(
                            "unexpected plaintext handshake on server".to_string(),
                        ));
                    }
                    self.hs_frag_buf.extend_from_slice(&payload);
                    if let Some(flight) = self.process_client_hello()? {
                        return Ok(Some(flight));
                    }
                }
                RECORD_TYPE_APPLICATION_DATA => {
                    let c_hs = self.client_hs_keys.as_mut().ok_or_else(|| {
                        HdcError::TlsPsk("received ClientFinished before ClientHello".to_string())
                    })?;
                    let (inner_type, inner_payload) = c_hs.open_record(hdr, &payload)?;
                    if inner_type == RECORD_TYPE_ALERT {
                        return Err(HdcError::TlsPsk(format!(
                            "encrypted client alert: {inner_payload:?}"
                        )));
                    }
                    if inner_type != RECORD_TYPE_HANDSHAKE {
                        return Err(HdcError::TlsPsk(format!(
                            "unexpected inner record type {inner_type}"
                        )));
                    }
                    self.hs_frag_buf.extend_from_slice(&inner_payload);
                    if let Some(flight) = self.process_client_finished()? {
                        return Ok(Some(flight));
                    }
                }
                other => {
                    return Err(HdcError::TlsPsk(format!("unexpected record type {other}")));
                }
            }
        }
        Err(HdcError::TlsPsk("incomplete TLS client flight".to_string()))
    }

    fn process_client_hello(&mut self) -> Result<Option<Vec<u8>>> {
        if self.hs_frag_buf.len() < 4 {
            return Ok(None);
        }
        let hs_type = self.hs_frag_buf[0];
        let len = ((self.hs_frag_buf[1] as usize) << 16)
            | ((self.hs_frag_buf[2] as usize) << 8)
            | (self.hs_frag_buf[3] as usize);
        if self.hs_frag_buf.len() < 4 + len {
            return Ok(None);
        }
        if hs_type != HS_CLIENT_HELLO {
            return Err(HdcError::TlsPsk(format!(
                "expected ClientHello, got {hs_type}"
            )));
        }
        let ch_msg: Vec<u8> = self.hs_frag_buf.drain(..4 + len).collect();
        let ch_body = &ch_msg[4..];
        if ch_body.len() < 35 {
            return Err(HdcError::TlsPsk("ClientHello too short".to_string()));
        }
        let mut pos = 34;
        let sid_len = ch_body[pos] as usize;
        pos += 1;
        if ch_body.len() < pos + sid_len + 2 {
            return Err(HdcError::TlsPsk("ClientHello truncated".to_string()));
        }
        let client_sid = &ch_body[pos..pos + sid_len];
        pos += sid_len;
        let cs_len = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]) as usize;
        pos += 2;
        if ch_body.len() < pos + cs_len + 1 {
            return Err(HdcError::TlsPsk(
                "ClientHello ciphers truncated".to_string(),
            ));
        }
        let has_aes_128_gcm = ch_body[pos..pos + cs_len]
            .as_chunks::<2>()
            .0
            .iter()
            .any(|c| c == &CIPHER_TLS_AES_128_GCM_SHA256);
        if !has_aes_128_gcm {
            return Err(HdcError::TlsPsk(
                "client does not offer TLS_AES_128_GCM_SHA256".to_string(),
            ));
        }
        pos += cs_len;
        let comp_len = ch_body[pos] as usize;
        pos += 1 + comp_len;
        if ch_body.len() < pos + 2 {
            return Err(HdcError::TlsPsk(
                "ClientHello extensions missing".to_string(),
            ));
        }
        let exts_len = u16::from_be_bytes([ch_body[pos], ch_body[pos + 1]]) as usize;
        pos += 2;
        if ch_body.len() < pos + exts_len {
            return Err(HdcError::TlsPsk(
                "ClientHello extensions truncated".to_string(),
            ));
        }
        let ext_end = pos + exts_len;
        let mut ext_pos = pos;
        let mut supports_v13 = false;
        let mut allow_dhe = false;
        let mut allow_ke = false;
        let mut client_x25519: Option<[u8; 32]> = None;
        let mut psk_match_idx: Option<usize> = None;
        let mut psk_binder: Option<[u8; 32]> = None;
        let mut binders_total_len: usize = 0;

        while ext_pos + 4 <= ext_end {
            let etype = u16::from_be_bytes([ch_body[ext_pos], ch_body[ext_pos + 1]]);
            let elen = u16::from_be_bytes([ch_body[ext_pos + 2], ch_body[ext_pos + 3]]) as usize;
            ext_pos += 4;
            if ext_pos + elen > ext_end {
                return Err(HdcError::TlsPsk(
                    "ClientHello extension overflow".to_string(),
                ));
            }
            let edata = &ch_body[ext_pos..ext_pos + elen];
            match etype {
                EXT_SUPPORTED_VERSIONS if !edata.is_empty() => {
                    let vlen = edata[0] as usize;
                    if edata.len() > vlen {
                        supports_v13 = edata[1..1 + vlen]
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .any(|v| v == &[0x03, 0x04]);
                    }
                }
                EXT_PSK_KEY_EXCHANGE_MODES if !edata.is_empty() => {
                    let mlen = edata[0] as usize;
                    for &m in edata[1..].iter().take(mlen) {
                        if m == PSK_DHE_KE {
                            allow_dhe = true;
                        } else if m == PSK_KE {
                            allow_ke = true;
                        }
                    }
                }
                EXT_KEY_SHARE if edata.len() >= 2 => {
                    let ks_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    let mut kp = 2;
                    let ke = (2 + ks_len).min(edata.len());
                    while kp + 4 <= ke {
                        let grp = u16::from_be_bytes([edata[kp], edata[kp + 1]]);
                        let klen = u16::from_be_bytes([edata[kp + 2], edata[kp + 3]]) as usize;
                        kp += 4;
                        if kp + klen > ke {
                            break;
                        }
                        if grp == GROUP_X25519 && klen == 32 {
                            let mut pk = [0u8; 32];
                            pk.copy_from_slice(&edata[kp..kp + 32]);
                            client_x25519 = Some(pk);
                        }
                        kp += klen;
                    }
                }
                EXT_PRE_SHARED_KEY if edata.len() >= 4 => {
                    let ids_len = u16::from_be_bytes([edata[0], edata[1]]) as usize;
                    let mut ip = 2;
                    let ids_end = (2 + ids_len).min(edata.len());
                    let mut idx = 0usize;
                    while ip + 2 <= ids_end {
                        let id_len = u16::from_be_bytes([edata[ip], edata[ip + 1]]) as usize;
                        ip += 2;
                        if ip + id_len + 4 > ids_end {
                            break;
                        }
                        if &edata[ip..ip + id_len] == STR_PSK_IDENTITY.as_bytes()
                            && psk_match_idx.is_none()
                        {
                            psk_match_idx = Some(idx);
                        }
                        ip += id_len + 4;
                        idx += 1;
                    }
                    if ids_end + 2 <= edata.len() {
                        let b_list_len =
                            u16::from_be_bytes([edata[ids_end], edata[ids_end + 1]]) as usize;
                        binders_total_len = 2 + b_list_len;
                        let mut bp = ids_end + 2;
                        let mut b_idx = 0usize;
                        while bp < edata.len() {
                            let blen = edata[bp] as usize;
                            bp += 1;
                            if bp + blen > edata.len() {
                                break;
                            }
                            if Some(b_idx) == psk_match_idx && blen == 32 {
                                let mut b = [0u8; 32];
                                b.copy_from_slice(&edata[bp..bp + 32]);
                                psk_binder = Some(b);
                            }
                            bp += blen;
                            b_idx += 1;
                        }
                    }
                }
                _ => {}
            }
            ext_pos += elen;
        }

        if !supports_v13 {
            return Err(HdcError::TlsPsk(
                "client does not support TLS 1.3".to_string(),
            ));
        }
        let selected_idx = psk_match_idx
            .ok_or_else(|| HdcError::TlsPsk("missing matching Client_identity PSK".to_string()))?;
        let binder =
            psk_binder.ok_or_else(|| HdcError::TlsPsk("missing PSK binder".to_string()))?;
        if binders_total_len == 0 || binders_total_len >= ch_msg.len() {
            return Err(HdcError::TlsPsk("malformed PSK binder section".to_string()));
        }

        // Verify RFC 8446 external PSK binder
        let truncate_at = ch_msg.len() - binders_total_len;
        let binder_key = derive_secret(&self.early_secret, b"ext binder", &[])?;
        let finished_key = hkdf_expand_label(&binder_key, b"finished", &[], 32)?;
        let expected_binder = hmac_sha256(&finished_key, &sha256(&ch_msg[..truncate_at]))?;
        if binder != expected_binder {
            return Err(HdcError::TlsPsk(
                "ClientHello PSK binder mismatch".to_string(),
            ));
        }

        // Key exchange: prefer psk_dhe_ke when client supplied X25519 share, else psk_ke
        let (shared_ikm, server_key_share_pub) = match client_x25519 {
            Some(peer_raw) if allow_dhe => {
                let s_sec = EphemeralSecret::random_from_rng(OsRng);
                let s_pub = PublicKey::from(&s_sec);
                let dh = s_sec.diffie_hellman(&PublicKey::from(peer_raw)).to_bytes();
                (dh, Some(s_pub.to_bytes()))
            }
            _ if allow_ke => ([0u8; 32], None),
            _ => {
                return Err(HdcError::TlsPsk(
                    "no compatible psk_key_exchange_modes".to_string(),
                ));
            }
        };

        // Build ServerHello
        let mut sh_exts = Vec::new();
        push_ext(&mut sh_exts, EXT_SUPPORTED_VERSIONS, &[0x03, 0x04]);
        push_ext(
            &mut sh_exts,
            EXT_PRE_SHARED_KEY,
            &(selected_idx as u16).to_be_bytes(),
        );
        if let Some(spub) = server_key_share_pub {
            let mut ks = Vec::with_capacity(36);
            ks.extend_from_slice(&GROUP_X25519.to_be_bytes());
            ks.extend_from_slice(&32u16.to_be_bytes());
            ks.extend_from_slice(&spub);
            push_ext(&mut sh_exts, EXT_KEY_SHARE, &ks);
        }

        let mut sh_random = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut sh_random);
        let mut sh_body = Vec::new();
        sh_body.extend_from_slice(&[0x03, 0x03]);
        sh_body.extend_from_slice(&sh_random);
        sh_body.push(client_sid.len() as u8);
        sh_body.extend_from_slice(client_sid);
        sh_body.extend_from_slice(&CIPHER_TLS_AES_128_GCM_SHA256);
        sh_body.push(0x00);
        sh_body.extend_from_slice(&(sh_exts.len() as u16).to_be_bytes());
        sh_body.extend_from_slice(&sh_exts);
        let sh_msg = wrap_handshake(HS_SERVER_HELLO, &sh_body);

        let mut transcript = Vec::with_capacity(ch_msg.len() + sh_msg.len() + 128);
        transcript.extend_from_slice(&ch_msg);
        transcript.extend_from_slice(&sh_msg);

        let derived_early = derive_secret(&self.early_secret, b"derived", &[])?;
        let handshake_secret = hkdf_extract(&derived_early, &shared_ikm);
        self.client_hs_secret = derive_secret(&handshake_secret, b"c hs traffic", &transcript)?;
        let s_hs_sec = derive_secret(&handshake_secret, b"s hs traffic", &transcript)?;
        self.client_hs_keys = Some(TrafficKeys::from_secret(&self.client_hs_secret)?);
        let mut s_hs_keys = TrafficKeys::from_secret(&s_hs_sec)?;

        let ee_msg = wrap_handshake(HS_ENCRYPTED_EXTENSIONS, &[0x00, 0x00]);
        transcript.extend_from_slice(&ee_msg);

        let s_fin_key = hkdf_expand_label(&s_hs_sec, b"finished", &[], 32)?;
        let s_fin_mac = hmac_sha256(&s_fin_key, &sha256(&transcript))?;
        let s_fin_msg = wrap_handshake(HS_FINISHED, &s_fin_mac);
        transcript.extend_from_slice(&s_fin_msg);
        self.transcript_at_sfin = transcript;

        let derived_hs = derive_secret(&handshake_secret, b"derived", &[])?;
        let master_secret = hkdf_extract(&derived_hs, &[0u8; 32]);
        let c_ap_sec = derive_secret(&master_secret, b"c ap traffic", &self.transcript_at_sfin)?;
        let s_ap_sec = derive_secret(&master_secret, b"s ap traffic", &self.transcript_at_sfin)?;
        self.client_app_keys = Some(TrafficKeys::from_secret(&c_ap_sec)?);
        self.server_app_keys = Some(TrafficKeys::from_secret(&s_ap_sec)?);

        let mut out = wrap_plaintext_record(RECORD_TYPE_HANDSHAKE, &sh_msg);
        if !client_sid.is_empty() {
            out.extend_from_slice(&wrap_plaintext_record(RECORD_TYPE_CHANGE_CIPHER_SPEC, &[1]));
        }
        let mut hs_enc_payload = ee_msg;
        hs_enc_payload.extend_from_slice(&s_fin_msg);
        out.extend_from_slice(&s_hs_keys.seal_record(RECORD_TYPE_HANDSHAKE, &hs_enc_payload)?);
        self.stage = ServerStage::NeedClientFinished;
        Ok(Some(out))
    }

    fn process_client_finished(&mut self) -> Result<Option<Vec<u8>>> {
        if self.hs_frag_buf.len() >= 4 {
            let hs_type = self.hs_frag_buf[0];
            let len = ((self.hs_frag_buf[1] as usize) << 16)
                | ((self.hs_frag_buf[2] as usize) << 8)
                | (self.hs_frag_buf[3] as usize);
            if self.hs_frag_buf.len() < 4 + len {
                return Ok(None);
            }
            let msg: Vec<u8> = self.hs_frag_buf.drain(..4 + len).collect();
            if hs_type != HS_FINISHED {
                return Err(HdcError::TlsPsk(format!(
                    "expected ClientFinished, got {hs_type}"
                )));
            }
            let c_fin_key = hkdf_expand_label(&self.client_hs_secret, b"finished", &[], 32)?;
            let expected = hmac_sha256(&c_fin_key, &sha256(&self.transcript_at_sfin))?;
            if msg.len() != 36 || msg[4..] != expected {
                return Err(HdcError::TlsPsk("ClientFinished MAC mismatch".to_string()));
            }
            self.stage = ServerStage::Finished;

            // Emit an encrypted NewSessionTicket post-handshake record as the 4th HDC flight
            // so OpenSSL C++ host (`HdcHostSSL::PerformHandshake`) observes `IsHandshakeFinish()`
            // and flips `sslHandshake = true` cleanly before encrypted HDC traffic begins!
            let mut nst_body = Vec::new();
            nst_body.extend_from_slice(&3600u32.to_be_bytes()); // ticket_lifetime
            nst_body.extend_from_slice(&0u32.to_be_bytes()); // ticket_age_add
            nst_body.push(4);
            nst_body.extend_from_slice(&[1, 2, 3, 4]); // nonce
            let mut ticket = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut ticket);
            nst_body.extend_from_slice(&16u16.to_be_bytes());
            nst_body.extend_from_slice(&ticket);
            nst_body.extend_from_slice(&0u16.to_be_bytes()); // extensions len
            let nst_msg = wrap_handshake(HS_NEW_SESSION_TICKET, &nst_body);

            let s_ap = self.server_app_keys.as_mut().unwrap();
            let rec = s_ap.seal_record(RECORD_TYPE_HANDSHAKE, &nst_msg)?;
            return Ok(Some(rec));
        }
        Ok(None)
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let keys = self
            .server_app_keys
            .as_mut()
            .ok_or_else(|| HdcError::TlsPsk("TLS server handshake not finished".to_string()))?;
        let mut out = Vec::new();
        for chunk in plaintext.chunks(BUF_SIZE_DEFAULT16) {
            out.extend_from_slice(&keys.seal_record(RECORD_TYPE_APPLICATION_DATA, chunk)?);
        }
        Ok(out)
    }

    pub fn decrypt_into(&mut self, out_plain: &mut Vec<u8>) -> Result<usize> {
        let keys = self
            .client_app_keys
            .as_mut()
            .ok_or_else(|| HdcError::TlsPsk("TLS server handshake not finished".to_string()))?;
        let mut total = 0usize;
        while let Some((rec_type, hdr, payload)) = split_one_record(&mut self.in_buf)? {
            match rec_type {
                RECORD_TYPE_CHANGE_CIPHER_SPEC => continue,
                RECORD_TYPE_APPLICATION_DATA => {
                    let (inner_type, plain) = keys.open_record(hdr, &payload)?;
                    match inner_type {
                        RECORD_TYPE_APPLICATION_DATA => {
                            total += plain.len();
                            out_plain.extend_from_slice(&plain);
                        }
                        RECORD_TYPE_HANDSHAKE => continue,
                        RECORD_TYPE_ALERT => {
                            if plain == [1, 0] {
                                break;
                            }
                            return Err(HdcError::TlsPsk(format!("TLS alert: {plain:?}")));
                        }
                        _ => {}
                    }
                }
                other => {
                    return Err(HdcError::TlsPsk(format!(
                        "unexpected record type {other} post-handshake"
                    )));
                }
            }
        }
        Ok(total)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls13_psk_4_flight_handshake_and_multi_record_io() {
        let psk = [0x5Au8; BUF_SIZE_PSK];
        let mut cli = Tls13PskClient::new(&psk).unwrap();
        let mut srv = Tls13PskServer::new(&psk).unwrap();

        let ch = cli.perform_handshake(&[]).unwrap().unwrap();
        let sh = srv.perform_handshake(&ch).unwrap().unwrap();
        let cfin = cli.perform_handshake(&sh).unwrap().unwrap();
        assert!(cli.is_finished());

        let nst = srv.perform_handshake(&cfin).unwrap().unwrap();
        assert!(srv.is_finished());

        // Client's 4th flight call with NewSessionTicket returns None (finished)
        assert!(cli.perform_handshake(&nst).unwrap().is_none());

        // Large payload (> 64KB, spans multiple 16KB records)
        let msg: Vec<u8> = (0..70_000).map(|i| (i % 251) as u8).collect();
        let enc_s2c = srv.encrypt(&msg).unwrap();
        cli.feed_encrypted(&enc_s2c);
        let mut dec_c = Vec::new();
        cli.decrypt_into(&mut dec_c).unwrap();
        assert_eq!(dec_c, msg);

        let enc_c2s = cli.encrypt(b"hello daemon over tls 1.3 psk").unwrap();
        srv.feed_encrypted(&enc_c2s);
        let mut dec_s = Vec::new();
        srv.decrypt_into(&mut dec_s).unwrap();
        assert_eq!(dec_s, b"hello daemon over tls 1.3 psk");
    }
}
