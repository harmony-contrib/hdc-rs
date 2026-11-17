//! Daemon-side authentication state machine (`src/daemon/daemon.cpp`):
//! - `const.hdc.secure` / `persist.hdc.auth_bypass` evaluation
//! - `known_hosts` management (`hdc_keys`) & `persist.hdc.daemon.auth_cancel`
//! - `RSA_3072_SHA512` PSS-SHA512 & legacy `RSA_ENCRYPT` token challenge verification
//! - `AUTH_SSL_TLS_PSK` 32B PSK generation, RSA-OAEP-SHA1 wrapping, & 4-flight TLS 1.3 PSK upgrade

use crate::providers::{AuthConfirmProvider, SystemPropertyProvider, UserPermit};
use hdc_core::crypto::keys::get_hostname;
use hdc_core::crypto::{
    encrypt_psk_oaep_sha1, pubkey_sha256_fingerprint, verify_token_legacy_pkcs1v15,
    verify_token_pss_sha512, Tls13PskServer,
};
use hdc_core::tasks::encode_kernel_echo;
use hdc_proto::constants::*;
use hdc_proto::enums::{AuthType, AuthVerifyType, ConnType, HdcCommand, MessageLevel};
use hdc_proto::serial_struct::{SerialStruct, SessionHandShake};
use hdc_proto::tlv::StringTlvMap;
use hdc_proto::SessionFrame;
use pkcs8::DecodePublicKey;
use rand::RngCore;
use rsa::RsaPublicKey;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use zeroize::Zeroize;

pub enum AuthStepOutcome {
    /// Reply with one or more plaintext frames.
    Reply(Vec<SessionFrame>),
    /// Send the 4th TLS handshake flight (`NewSessionTicket`) in plaintext, then upgrade
    /// transport to `Tls13PskServer`, wait `SSL_HANDSHAKE_FINISHED_WAIT_MS` (300ms),
    /// and send the follow-up encrypted frames (`AUTH_OK` + `CMD_KERNEL_CHANNEL_CLOSE`).
    SendPlainThenEnableTls {
        plain_frame: SessionFrame,
        tls: Box<Tls13PskServer>,
        encrypted_frames: Vec<SessionFrame>,
    },
    /// Abort/close session immediately.
    Reject(String),
}

impl std::fmt::Debug for AuthStepOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reply(frames) => f.debug_tuple("Reply").field(&frames.len()).finish(),
            Self::SendPlainThenEnableTls {
                encrypted_frames, ..
            } => f
                .debug_struct("SendPlainThenEnableTls")
                .field("encrypted_frames", &encrypted_frames.len())
                .finish_non_exhaustive(),
            Self::Reject(msg) => f.debug_tuple("Reject").field(msg).finish(),
        }
    }
}

pub struct DaemonAuthState {
    pub session_id: u32,
    pub conn_type: ConnType,
    pub auth_enabled: bool,
    pub auth_status: AuthType,
    pub verify_type: AuthVerifyType,
    pub peer_supports_encrypt: bool,
    pub peer_supports_heartbeat: bool,
    pub handshake_ok: bool,
    pub token_rsa: String,
    pub peer_pubkey_pem: String,
    pub auth_msg: String,
    pub pending_tls: Option<Tls13PskServer>,
    pub dev_name: Option<String>,
}

impl DaemonAuthState {
    pub fn new(session_id: u32, conn_type: ConnType, auth_enabled: bool) -> Self {
        Self {
            session_id,
            conn_type,
            auth_enabled,
            auth_status: AuthType::None,
            verify_type: AuthVerifyType::RsaEncrypt,
            peer_supports_encrypt: false,
            peer_supports_heartbeat: false,
            handshake_ok: false,
            token_rsa: String::new(),
            peer_pubkey_pem: String::new(),
            auth_msg: String::new(),
            pending_tls: None,
            dev_name: None,
        }
    }
}

pub struct DaemonAuthManager {
    pub props: Arc<dyn SystemPropertyProvider>,
    pub confirm: Arc<dyn AuthConfirmProvider>,
    pub known_hosts_path: PathBuf,
    pub force_auth_enable: Option<bool>,
}

impl DaemonAuthManager {
    pub fn new(
        props: Arc<dyn SystemPropertyProvider>,
        confirm: Arc<dyn AuthConfirmProvider>,
        known_hosts_path: PathBuf,
    ) -> Self {
        Self {
            props,
            confirm,
            known_hosts_path,
            force_auth_enable: None,
        }
    }

    pub fn is_auth_enabled(&self) -> bool {
        if let Some(forced) = self.force_auth_enable {
            return forced;
        }
        let secure = self
            .props
            .get_prop("const.hdc.secure")
            .unwrap_or_default();
        if secure.trim() != "1" {
            return false;
        }
        let bypass = self
            .props
            .get_prop("persist.hdc.auth_bypass")
            .unwrap_or_default();
        bypass.trim() != "1"
    }

    pub fn clear_known_hosts_if_cancelled(&self) {
        if !self.is_auth_enabled() {
            return;
        }
        if self.props.get_prop("persist.hdc.daemon.auth_cancel").as_deref() == Some("true") {
            let _ = self.props.set_prop("persist.hdc.daemon.auth_cancel", "false");
            if let Ok(f) = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&self.known_hosts_path)
            {
                drop(f);
            }
        }
    }

    pub fn already_in_known_hosts(&self, pubkey_pem: &str) -> bool {
        let Ok(content) = fs::read_to_string(&self.known_hosts_path) else {
            return false;
        };
        let norm = pubkey_pem.trim();
        !norm.is_empty() && content.contains(norm)
    }

    pub fn append_known_host(&self, pubkey_pem: &str) {
        if let Some(parent) = self.known_hosts_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.known_hosts_path)
        {
            let _ = writeln!(f, "{}", pubkey_pem.trim());
        }
    }

    pub async fn handle_handshake(
        &self,
        state: &mut DaemonAuthState,
        channel_id: u32,
        payload: &[u8],
    ) -> AuthStepOutcome {
        let mut hs = match SessionHandShake::decode_from(payload) {
            Ok(h) => h,
            Err(e) => return AuthStepOutcome::Reject(format!("decode handshake: {e}")),
        };
        if hs.banner != HANDSHAKE_MESSAGE {
            return AuthStepOutcome::Reject("Recv server-hello failed".to_string());
        }

        if hs.auth_type == AuthType::None as u8 {
            if state.auth_status != AuthType::None {
                return AuthStepOutcome::Reject("duplicate AUTH_NONE".to_string());
            }
            if hs.session_id != 0 {
                state.session_id = hs.session_id;
            }
            self.parse_server_capability(state, &hs);
        }

        if !state.auth_enabled {
            state.auth_status = AuthType::Ok;
            state.handshake_ok = true;
            return AuthStepOutcome::Reply(self.build_auth_ok_frames(state, &mut hs, channel_id, "", DAEOMN_AUTH_SUCCESS));
        }

        if hs.version.as_str() < "Ver: 3.0.0b" {
            let msg = "[E000001]:The sdk hdc.exe version is too low, please upgrade to the latest version.";
            state.auth_status = AuthType::Fail;
            state.auth_msg = msg.to_string();
            return AuthStepOutcome::Reply(self.build_auth_failed_frames(state, &mut hs, channel_id, msg));
        }

        if state.auth_status == AuthType::Ok {
            return AuthStepOutcome::Reply(Vec::new());
        }

        match AuthType::try_from(hs.auth_type) {
            Ok(AuthType::None) => self.step_auth_init(state, &mut hs, channel_id),
            Ok(AuthType::PublicKey) if state.auth_status == AuthType::None && !state.token_rsa.is_empty() => {
                self.step_auth_pubkey(state, &mut hs, channel_id).await
            }
            Ok(AuthType::Signature) if state.auth_status == AuthType::PublicKey => {
                self.step_auth_signature(state, &mut hs, channel_id)
            }
            Ok(AuthType::SslTlsPsk) if state.auth_status == AuthType::PublicKey => {
                self.step_auth_tls_psk(state, &mut hs, channel_id)
            }
            other => AuthStepOutcome::Reject(format!("invalid auth state {other:?}")),
        }
    }

    fn parse_server_capability(&self, state: &mut DaemonAuthState, hs: &SessionHandShake) {
        state.verify_type = AuthVerifyType::RsaEncrypt;
        let Ok(tlv) = StringTlvMap::decode(&hs.buf) else {
            return;
        };
        if tlv
            .get(TAG_AUTH_TYPE)
            .is_some_and(|v| v == (AuthVerifyType::Rsa3072Sha512 as u8).to_string())
        {
            state.verify_type = AuthVerifyType::Rsa3072Sha512;
        }
        if let Some(feats) = tlv.get(TAG_SUPPORT_FEATURE) {
            for f in feats.split(',').map(str::trim) {
                match f {
                    FEATURE_ENCRYPT_TCP => state.peer_supports_encrypt = true,
                    FEATURE_HEARTBEAT => state.peer_supports_heartbeat = true,
                    _ => {}
                }
            }
        }
    }

    fn step_auth_init(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
    ) -> AuthStepOutcome {
        let mut token_bytes = [0u8; RSA_TOKEN_SIZE];
        rand::thread_rng().fill_bytes(&mut token_bytes);
        // Generate readable ASCII hex/random challenge string like Base::GetSecureRandomString(20)
        state.token_rsa = hex::encode(&token_bytes[..10]);

        hs.session_id = 0;
        hs.connect_key.clear();
        hs.auth_type = AuthType::PublicKey as u8;
        if state.verify_type == AuthVerifyType::Rsa3072Sha512 {
            let mut tlv = StringTlvMap::new();
            tlv.append(
                TAG_AUTH_TYPE,
                &(AuthVerifyType::Rsa3072Sha512 as u8).to_string(),
            );
            if state.conn_type == ConnType::Tcp && state.peer_supports_encrypt {
                tlv.append(TAG_ENCRYPT_TCP, "1");
            }
            hs.buf = tlv.encode();
        } else {
            hs.buf.clear();
        }

        AuthStepOutcome::Reply(vec![SessionFrame {
            channel_id,
            command: HdcCommand::KernelHandshake as u16,
            payload: hs.encode_to_vec(),
        }])
    }

    async fn step_auth_pubkey(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
    ) -> AuthStepOutcome {
        let Some((hostname, pubkey_pem)) = split_host_pubkey(&hs.buf) else {
            return AuthStepOutcome::Reject("get pubkey failed".to_string());
        };
        let sanitized = sanitize_hostname(&hostname);
        let _ = self.props.set_prop("persist.hdc.client.hostname", &sanitized);
        let fp = pubkey_sha256_fingerprint(&pubkey_pem);
        let _ = self.props.set_prop("persist.hdc.client.pubkey_sha256", &fp);

        self.clear_known_hosts_if_cancelled();
        let allowed = if self.already_in_known_hosts(&pubkey_pem) {
            true
        } else {
            match self.confirm.confirm(&sanitized, &pubkey_pem).await {
                UserPermit::AllowOnce => true,
                UserPermit::AllowForever => {
                    self.append_known_host(&pubkey_pem);
                    true
                }
                UserPermit::Refuse => false,
            }
        };

        if !allowed {
            let msg = "[E000003]:The device unauthorized.\r\n\
                       The user denied the access for the device.\r\n\
                       Please execute 'hdc kill' and redo your command,\r\n\
                       then check for a confirmation dialog on your device.";
            state.auth_status = AuthType::Fail;
            state.auth_msg = msg.to_string();
            return AuthStepOutcome::Reply(
                self.build_auth_failed_frames(state, hs, channel_id, msg),
            );
        }

        state.auth_status = AuthType::PublicKey;
        state.peer_pubkey_pem = pubkey_pem.clone();

        if state.conn_type == ConnType::Tcp && state.peer_supports_encrypt {
            let Ok(rsa_pub) = RsaPublicKey::from_public_key_pem(&pubkey_pem) else {
                return AuthStepOutcome::Reject("parse host SPKI pubkey PEM failed".to_string());
            };
            let mut psk = [0u8; BUF_SIZE_PSK];
            rand::thread_rng().fill_bytes(&mut psk);
            let enc_res = encrypt_psk_oaep_sha1(&rsa_pub, &psk);
            let tls_res = Tls13PskServer::new(&psk);
            psk.zeroize();
            let Ok(b64_ct) = enc_res else {
                return AuthStepOutcome::Reject("RSA-OAEP-SHA1 encrypt PSK failed".to_string());
            };
            let Ok(tls) = tls_res else {
                return AuthStepOutcome::Reject("init Tls13PskServer failed".to_string());
            };
            state.pending_tls = Some(tls);
            hs.auth_type = AuthType::SslTlsPsk as u8;
            hs.buf = b64_ct.into_bytes();
            return AuthStepOutcome::Reply(vec![SessionFrame {
                channel_id,
                command: HdcCommand::KernelHandshake as u16,
                payload: hs.encode_to_vec(),
            }]);
        }

        hs.auth_type = AuthType::Signature as u8;
        hs.buf = state.token_rsa.as_bytes().to_vec();
        AuthStepOutcome::Reply(vec![SessionFrame {
            channel_id,
            command: HdcCommand::KernelHandshake as u16,
            payload: hs.encode_to_vec(),
        }])
    }

    fn step_auth_signature(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
    ) -> AuthStepOutcome {
        let Ok(rsa_pub) = RsaPublicKey::from_public_key_pem(&state.peer_pubkey_pem) else {
            return AuthStepOutcome::Reject("missing peer public key".to_string());
        };
        let verified = match state.verify_type {
            AuthVerifyType::Rsa3072Sha512 => {
                verify_token_pss_sha512(&rsa_pub, state.token_rsa.as_bytes(), &hs.buf).is_ok()
            }
            _ => {
                verify_token_legacy_pkcs1v15(&rsa_pub, state.token_rsa.as_bytes(), &hs.buf).is_ok()
            }
        };
        if !verified {
            let msg = "[E000010]:Auth failed, cannt login the device.";
            state.auth_status = AuthType::Fail;
            state.auth_msg = msg.to_string();
            return AuthStepOutcome::Reply(
                self.build_auth_failed_frames(state, hs, channel_id, msg),
            );
        }

        state.auth_status = AuthType::Ok;
        state.handshake_ok = true;
        state.token_rsa.clear();
        AuthStepOutcome::Reply(self.build_auth_ok_frames(
            state,
            hs,
            channel_id,
            "",
            DAEOMN_AUTH_SUCCESS,
        ))
    }

    fn step_auth_tls_psk(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
    ) -> AuthStepOutcome {
        let Some(ref mut tls) = state.pending_tls else {
            return AuthStepOutcome::Reject("missing Tls13PskServer".to_string());
        };
        let flight = match tls.perform_handshake(&hs.buf) {
            Ok(Some(f)) => f,
            Ok(None) => return AuthStepOutcome::Reply(Vec::new()),
            Err(e) => return AuthStepOutcome::Reject(format!("TLS PSK server error: {e}")),
        };
        hs.auth_type = AuthType::SslTlsPsk as u8;
        hs.buf = flight;
        let reply = SessionFrame {
            channel_id,
            command: HdcCommand::KernelHandshake as u16,
            payload: hs.encode_to_vec(),
        };
        if tls.is_finished() {
            let finished_tls = state.pending_tls.take().unwrap();
            state.auth_status = AuthType::Ok;
            state.handshake_ok = true;
            let encrypted_frames = self.build_auth_ok_frames(
                state,
                hs,
                channel_id,
                "",
                DAEOMN_AUTH_SUCCESS,
            );
            return AuthStepOutcome::SendPlainThenEnableTls {
                plain_frame: reply,
                tls: Box::new(finished_tls),
                encrypted_frames,
            };
        }
        AuthStepOutcome::Reply(vec![reply])
    }

    fn build_auth_ok_frames(
        &self,
        state: &DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
        msg: &str,
        auth_status: &str,
    ) -> Vec<SessionFrame> {
        let devname = state
            .dev_name
            .clone()
            .or_else(|| self.props.get_prop("const.product.name"))
            .unwrap_or_else(get_hostname);
        if hs.version.as_str() < "Ver: 3.0.0b" {
            hs.buf = if msg.is_empty() {
                devname.into_bytes()
            } else {
                msg.as_bytes().to_vec()
            };
        } else {
            let mut tlv = StringTlvMap::new();
            tlv.append(TAG_EMGMSG, msg);
            tlv.append(TAG_DEVNAME, &devname);
            tlv.append(TAG_DAEOMN_AUTHSTATUS, auth_status);
            tlv.append(TAG_FEATURE_SHELL_OPT, STR_FEATURE_ENABLE);
            tlv.append(
                TAG_SUPPORT_FEATURE,
                &format!("{FEATURE_HEARTBEAT},{FEATURE_ENCRYPT_TCP}"),
            );
            hs.buf = tlv.encode();
        }
        hs.auth_type = AuthType::Ok as u8;
        hs.session_id = state.session_id;
        hs.version = get_version();

        vec![
            SessionFrame {
                channel_id,
                command: HdcCommand::KernelHandshake as u16,
                payload: hs.encode_to_vec(),
            },
            SessionFrame {
                channel_id,
                command: HdcCommand::KernelChannelClose as u16,
                payload: vec![1],
            },
        ]
    }

    fn build_auth_failed_frames(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
        msg: &str,
    ) -> Vec<SessionFrame> {
        state.handshake_ok = true; // matches SendAuthOkMsg unauth visibility in `list targets`
        let mut frames = self.build_auth_ok_frames(
            state,
            hs,
            channel_id,
            msg,
            DAEOMN_UNAUTHORIZED,
        );
        frames.insert(
            1,
            SessionFrame {
                channel_id,
                command: HdcCommand::KernelEcho as u16,
                payload: encode_kernel_echo(MessageLevel::Fail, msg),
            },
        );
        frames
    }
}

fn split_host_pubkey(buf: &[u8]) -> Option<(String, String)> {
    let sep = buf.iter().position(|&b| b == HDC_HOST_DAEMON_BUF_SEPARATOR)?;
    let host = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let pubkey = String::from_utf8_lossy(&buf[sep + 1..]).into_owned();
    if host.is_empty() || pubkey.is_empty() {
        return None;
    }
    Some((host, pubkey))
}

/// Sanitizes client hostname matching `SanitizeHostname` (`src/daemon/daemon.cpp:41-80`).
pub fn sanitize_hostname(hostname: &str) -> String {
    let replaced = hostname
        .replace(['\u{0085}', '\u{2028}', '\u{2029}'], " ");
    let mut out = String::with_capacity(replaced.len());
    for ch in replaced.chars() {
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    const MAX_LEN: usize = 95;
    if out.len() > MAX_LEN {
        let mut cut = MAX_LEN - 3;
        while cut > 0 && !out.is_char_boundary(cut) {
            cut -= 1;
        }
        out.truncate(cut);
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::{MemoryPropertyStore, StaticAuthConfirm};

    #[test]
    fn sanitize_hostname_caps_at_95_bytes_and_strips_controls() {
        let dirty = format!("dev\x07\u{2028}host-{}", "a".repeat(120));
        let clean = sanitize_hostname(&dirty);
        assert!(clean.len() <= 95);
        assert!(clean.ends_with("..."));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\u{2028}'));
    }

    #[test]
    fn known_hosts_append_and_lookup() {
        let tmp = tempfile::TempDir::new().unwrap();
        let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
        let confirm = Arc::new(StaticAuthConfirm::new(UserPermit::AllowForever));
        let mgr = DaemonAuthManager::new(props, confirm, tmp.path().join("hdc_keys"));
        let pem = "-----BEGIN PUBLIC KEY-----\nMIIBIjAN\n-----END PUBLIC KEY-----\n";
        assert!(!mgr.already_in_known_hosts(pem));
        mgr.append_known_host(pem);
        assert!(mgr.already_in_known_hosts(pem));
    }
}
