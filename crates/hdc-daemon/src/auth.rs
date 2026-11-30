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

/// `CONNECT_VALIDATION_STATUS` (`define_enum.h:237-242`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ConnectValidation {
    Close = 0,
    HdcHost = 1,
    HdcDaemon = 2,
    HostAndDaemon = 3,
}

impl ConnectValidation {
    pub fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::HdcHost,
            2 => Self::HdcDaemon,
            3 => Self::HostAndDaemon,
            _ => Self::Close,
        }
    }

    /// Whether the daemon must enforce authentication/validation.
    pub fn requires_auth(self) -> bool {
        matches!(self, Self::HdcDaemon | Self::HostAndDaemon)
    }
}

/// Enterprise connect-validation policy (`HdcValidation`).
///
/// Desktop/host profiles use the no-op default: validation is off and every
/// public key is accepted, preserving pre-existing behaviour.
pub trait ConnectValidationProvider: Send + Sync {
    fn status(&self) -> ConnectValidation {
        ConnectValidation::Close
    }

    fn is_valid_pubkey(&self, _pubkey_pem: &str) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct NoopConnectValidationProvider;

impl ConnectValidationProvider for NoopConnectValidationProvider {}

/// Property- and file-backed enterprise connect-validation provider (`HdcValidation`),
/// reading `persist.hdc.validation_status` (`0..=3`) and `/data/service/el1/public/hdc/hdc_enterprise_keys`
/// (or `HDC_ENTERPRISE_KEYS_PATH`).
pub struct DeviceConnectValidationProvider {
    props: Arc<dyn SystemPropertyProvider>,
    enterprise_keys_path: PathBuf,
}

impl DeviceConnectValidationProvider {
    pub const DEFAULT_ENTERPRISE_KEYS_PATH: &'static str =
        "/data/service/el1/public/hdc/hdc_enterprise_keys";

    pub fn new(props: Arc<dyn SystemPropertyProvider>) -> Self {
        let enterprise_keys_path = std::env::var("HDC_ENTERPRISE_KEYS_PATH")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(Self::DEFAULT_ENTERPRISE_KEYS_PATH));
        Self {
            props,
            enterprise_keys_path,
        }
    }

    pub fn with_keys_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.enterprise_keys_path = path.into();
        self
    }
}

impl ConnectValidationProvider for DeviceConnectValidationProvider {
    fn status(&self) -> ConnectValidation {
        let raw = self
            .props
            .get_prop("persist.hdc.validation_status")
            .and_then(|v| v.trim().parse::<u8>().ok())
            .unwrap_or(0);
        ConnectValidation::from_u8(raw)
    }

    fn is_valid_pubkey(&self, pubkey_pem: &str) -> bool {
        let norm = pubkey_pem.trim();
        if norm.is_empty() {
            return false;
        }
        let Ok(content) = fs::read_to_string(&self.enterprise_keys_path) else {
            return false;
        };
        content.contains(norm)
    }
}

/// Sink used to emit `[E000002]` before the blocking user-permit decision.
pub trait AuthNotifySink: Send + Sync {
    fn notify(&self, channel_id: u32, level: MessageLevel, msg: &str);
}

/// Ready-made sink that forwards auth notices to a session frame channel.
///
/// Wire it from the transport owner:
/// ```ignore
/// let (notify_tx, mut notify_rx) = tokio::sync::mpsc::unbounded_channel();
/// auth_state.notify = Some(Arc::new(ChannelAuthNotifySink { tx: notify_tx }));
/// // select! { Some(frame) = notify_rx.recv() => transport.send_frame(&frame).await, .. }
/// ```
pub struct ChannelAuthNotifySink {
    pub tx: tokio::sync::mpsc::UnboundedSender<SessionFrame>,
}

impl AuthNotifySink for ChannelAuthNotifySink {
    fn notify(&self, channel_id: u32, level: MessageLevel, msg: &str) {
        let _ = self.tx.send(SessionFrame {
            channel_id,
            command: HdcCommand::KernelEcho as u16,
            payload: encode_kernel_echo(level, msg),
        });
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
    pub peer_supports_conn_validation: bool,
    pub handshake_ok: bool,
    pub token_rsa: String,
    pub peer_pubkey_pem: String,
    pub auth_msg: String,
    pub pending_tls: Option<Tls13PskServer>,
    pub dev_name: Option<String>,
    /// Per-connection sink for `[E000002]` (set by the transport owner).
    pub notify: Option<Arc<dyn AuthNotifySink>>,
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
            peer_supports_conn_validation: false,
            handshake_ok: false,
            token_rsa: String::new(),
            peer_pubkey_pem: String::new(),
            auth_msg: String::new(),
            pending_tls: None,
            dev_name: None,
            notify: None,
        }
    }
}

pub struct DaemonAuthManager {
    pub props: Arc<dyn SystemPropertyProvider>,
    pub confirm: Arc<dyn AuthConfirmProvider>,
    pub known_hosts_path: PathBuf,
    pub force_auth_enable: Option<bool>,
    pub connect_validation: Arc<dyn ConnectValidationProvider>,
    pub notify: Option<Arc<dyn AuthNotifySink>>,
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
            connect_validation: Arc::new(NoopConnectValidationProvider),
            notify: None,
        }
    }

    /// Installs the enterprise connect-validation provider.
    pub fn with_connect_validation(mut self, provider: Arc<dyn ConnectValidationProvider>) -> Self {
        self.connect_validation = provider;
        self
    }

    /// Installs the sink used to publish `[E000002]` while the dialog awaits a decision.
    pub fn with_notify_sink(mut self, sink: Arc<dyn AuthNotifySink>) -> Self {
        self.notify = Some(sink);
        self
    }

    pub fn connect_validation_status(&self) -> ConnectValidation {
        self.connect_validation.status()
    }

    fn connect_validation_enabled(&self) -> bool {
        self.connect_validation_status().requires_auth()
    }

    /// `HdcDaemon::GetAuthByPassValue` (`daemon.cpp:172-218`).
    pub fn is_auth_enabled(&self) -> bool {
        if let Some(forced) = self.force_auth_enable {
            return forced;
        }
        if self.connect_validation_enabled() {
            log::info!("connect validation enabled; authentication is required");
            return true;
        }
        // A missing/unreadable secure parameter defaults to authentication on.
        let Some(secure) = self.props.get_prop("const.hdc.secure") else {
            return true;
        };
        if secure.trim() != "1" {
            return false;
        }
        let Some(oemmode) = self.props.get_prop("const.boot.oemmode") else {
            return true;
        };
        if oemmode.trim() != "rd" {
            return true;
        }
        match self.props.get_prop("persist.hdc.auth_bypass") {
            None => true,
            Some(v) => v.trim() != "1",
        }
    }

    pub fn clear_known_hosts_if_cancelled(&self) {
        if !self.is_auth_enabled() {
            return;
        }
        if self
            .props
            .get_prop("persist.hdc.daemon.auth_cancel")
            .as_deref()
            == Some("true")
        {
            let _ = self
                .props
                .set_prop("persist.hdc.daemon.auth_cancel", "false");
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
        // Upstream only accepts the canonical 625-byte RSA-3072 PEM blob
        // (including its trailing newline, `daemon.cpp:499-542`).
        const KEY_LENGTH: usize = 625;
        !norm.is_empty() && pubkey_pem.len() == KEY_LENGTH && content.contains(norm)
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
            // Upstream writes `key + "\n"` without normalizing the key.
            let _ = writeln!(f, "{pubkey_pem}");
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
            return AuthStepOutcome::Reply(self.build_auth_ok_frames(
                state,
                &mut hs,
                channel_id,
                "",
                DAEOMN_AUTH_SUCCESS,
            ));
        }

        if hs.version.as_str() < "Ver: 3.0.0b" {
            let msg = "[E000001]:The sdk hdc.exe version is too low, please upgrade to the latest version.";
            state.auth_status = AuthType::Fail;
            state.auth_msg = msg.to_string();
            return AuthStepOutcome::Reply(
                self.build_auth_failed_frames(state, &mut hs, channel_id, msg),
            );
        }

        // `AuthRejectNotSupportConnValidation` (`daemon.cpp:875,1583`).
        if self.connect_validation_enabled() && !state.peer_supports_conn_validation {
            let msg = "[E000006]:The current computer has not obtained the permission to debug the control device.";
            state.auth_status = AuthType::Fail;
            state.auth_msg = msg.to_string();
            return AuthStepOutcome::Reply(
                self.build_auth_failed_frames(state, &mut hs, channel_id, msg),
            );
        }

        if state.auth_status == AuthType::Ok {
            return AuthStepOutcome::Reply(Vec::new());
        }

        match AuthType::try_from(hs.auth_type) {
            Ok(AuthType::None) => self.step_auth_init(state, &mut hs, channel_id),
            Ok(AuthType::PublicKey)
                if state.auth_status == AuthType::None && !state.token_rsa.is_empty() =>
            {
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
                    FEATURE_CONN_VALIDATION => state.peer_supports_conn_validation = true,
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

        if self.connect_validation_enabled() {
            // `HandConnectValidationPubkey`: no dialog / known-hosts, validate directly.
            if !self.connect_validation.is_valid_pubkey(&pubkey_pem) {
                let msg = "[E000010]:Auth failed, cannt login the device.";
                self.notify(
                    state,
                    channel_id,
                    MessageLevel::Info,
                    "Please remove public key and private key, then try again",
                );
                state.auth_status = AuthType::Fail;
                state.auth_msg = msg.to_string();
                return AuthStepOutcome::Reply(
                    self.build_auth_failed_frames(state, hs, channel_id, msg),
                );
            }
            return self.send_auth_challenge(state, hs, channel_id, &pubkey_pem);
        }

        let sanitized = sanitize_hostname(&hostname);
        self.clear_known_hosts_if_cancelled();
        let allowed = if self.already_in_known_hosts(&pubkey_pem) {
            true
        } else {
            // `PostUIConfirm`: clear the previous result, then publish the prompt
            // parameters before showing the dialog.
            if !self
                .props
                .set_prop("persist.hdc.daemon.auth_result", "auth_result_none")
            {
                return self.refuse_pubkey(state, hs, channel_id);
            }
            let fp = pubkey_sha256_fingerprint(&pubkey_pem);
            if !self
                .props
                .set_prop("persist.hdc.client.hostname", &sanitized)
                || !self.props.set_prop("persist.hdc.client.pubkey_sha256", &fp)
            {
                return self.refuse_pubkey(state, hs, channel_id);
            }
            // Upstream notifies the host on a detached thread *before* blocking in
            // the confirmation dialog; do the same through the injected sink.
            self.notify(
                state,
                channel_id,
                MessageLevel::Fail,
                "[E000002]:The device unauthorized.\r\n\
                 This server's public key is not set.\r\n\
                 Please check for a confirmation dialog on your device.\r\n\
                 Otherwise try 'hdc kill' if that seems wrong.",
            );
            match self.confirm.confirm(&sanitized, &pubkey_pem).await {
                UserPermit::AllowOnce => {
                    let _ = self
                        .props
                        .set_prop("persist.hdc.daemon.auth_result", "auth_result:1");
                    true
                }
                UserPermit::AllowForever => {
                    let _ = self
                        .props
                        .set_prop("persist.hdc.daemon.auth_result", "auth_result:2");
                    self.append_known_host(&pubkey_pem);
                    true
                }
                UserPermit::Refuse => {
                    let _ = self
                        .props
                        .set_prop("persist.hdc.daemon.auth_result", "auth_result:0");
                    false
                }
            }
        };

        if !allowed {
            return self.refuse_pubkey(state, hs, channel_id);
        }
        self.send_auth_challenge(state, hs, channel_id, &pubkey_pem)
    }

    fn notify(&self, state: &DaemonAuthState, channel_id: u32, level: MessageLevel, msg: &str) {
        if let Some(ref sink) = state.notify {
            sink.notify(channel_id, level, msg);
        } else if let Some(ref sink) = self.notify {
            sink.notify(channel_id, level, msg);
        }
    }

    fn refuse_pubkey(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
    ) -> AuthStepOutcome {
        let msg = "[E000003]:The device unauthorized.\r\n\
                   The user denied the access for the device.\r\n\
                   Please execute 'hdc kill' and redo your command,\r\n\
                   then check for a confirmation dialog on your device.";
        state.auth_status = AuthType::Fail;
        state.auth_msg = msg.to_string();
        AuthStepOutcome::Reply(self.build_auth_failed_frames(state, hs, channel_id, msg))
    }

    /// `SendAuthMsg`: emit the PSK handshake for encrypted TCP, else the signature token.
    fn send_auth_challenge(
        &self,
        state: &mut DaemonAuthState,
        hs: &mut SessionHandShake,
        channel_id: u32,
        pubkey_pem: &str,
    ) -> AuthStepOutcome {
        state.auth_status = AuthType::PublicKey;
        state.peer_pubkey_pem = pubkey_pem.to_string();

        if state.conn_type == ConnType::Tcp && state.peer_supports_encrypt {
            let Ok(rsa_pub) = RsaPublicKey::from_public_key_pem(pubkey_pem) else {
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
            let encrypted_frames =
                self.build_auth_ok_frames(state, hs, channel_id, "", DAEOMN_AUTH_SUCCESS);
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
        state: &mut DaemonAuthState,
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
        let connectstatus = self.connect_validation_enabled();
        let feature_ok = !connectstatus || state.peer_supports_conn_validation;
        if hs.version.as_str() < "Ver: 3.0.0b" {
            hs.buf = if msg.is_empty() {
                devname.into_bytes()
            } else {
                msg.as_bytes().to_vec()
            };
            if feature_ok {
                state.handshake_ok = true;
            }
        } else {
            let mut tlv = StringTlvMap::new();
            tlv.append(TAG_EMGMSG, msg);
            tlv.append(TAG_DEVNAME, &devname);
            tlv.append(TAG_DAEOMN_AUTHSTATUS, auth_status);
            if feature_ok {
                tlv.append(TAG_FEATURE_SHELL_OPT, STR_FEATURE_ENABLE);
                let mut features = format!("{FEATURE_HEARTBEAT},{FEATURE_ENCRYPT_TCP}");
                if connectstatus {
                    features.push(',');
                    features.push_str(FEATURE_CONN_VALIDATION);
                }
                tlv.append(TAG_SUPPORT_FEATURE, &features);
                state.handshake_ok = true;
            }
            hs.buf = tlv.encode();
        }
        hs.auth_type = AuthType::Ok as u8;
        hs.session_id = state.session_id;
        // Upstream keeps the client-provided handshake version untouched
        // (`daemon.cpp:1462-1494`); only fill it if the peer omitted it.
        if hs.version.is_empty() {
            hs.version = get_version();
        }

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
        let mut frames = self.build_auth_ok_frames(state, hs, channel_id, msg, DAEOMN_UNAUTHORIZED);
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
    let sep = buf
        .iter()
        .position(|&b| b == HDC_HOST_DAEMON_BUF_SEPARATOR)?;
    let host = String::from_utf8_lossy(&buf[..sep]).into_owned();
    let pubkey = String::from_utf8_lossy(&buf[sep + 1..]).into_owned();
    if host.is_empty() || pubkey.is_empty() {
        return None;
    }
    Some((host, pubkey))
}

/// Sanitizes client hostname matching `SanitizeHostname` (`src/daemon/daemon.cpp:41-80`).
pub fn sanitize_hostname(hostname: &str) -> String {
    let replaced = hostname.replace(['\u{0085}', '\u{2028}', '\u{2029}'], " ");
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
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[test]
    fn sanitize_hostname_caps_at_95_bytes_and_strips_controls() {
        let dirty = format!("dev\x07\u{2028}host-{}", "a".repeat(120));
        let clean = sanitize_hostname(&dirty);
        assert!(clean.len() <= 95);
        assert!(clean.ends_with("..."));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\u{2028}'));
    }

    /// Property store that can represent genuinely missing parameters.
    struct RemovableProps(Mutex<HashMap<String, String>>);

    impl RemovableProps {
        fn new() -> Self {
            Self(Mutex::new(HashMap::new()))
        }

        fn set(&self, key: &str, value: &str) {
            self.0
                .lock()
                .unwrap()
                .insert(key.to_string(), value.to_string());
        }
    }

    impl SystemPropertyProvider for RemovableProps {
        fn get_prop(&self, key: &str) -> Option<String> {
            self.0.lock().unwrap().get(key).cloned()
        }

        fn set_prop(&self, key: &str, value: &str) -> bool {
            self.set(key, value);
            true
        }
    }

    struct FixedValidation {
        status: ConnectValidation,
        valid: bool,
    }

    impl ConnectValidationProvider for FixedValidation {
        fn status(&self) -> ConnectValidation {
            self.status
        }

        fn is_valid_pubkey(&self, _pubkey_pem: &str) -> bool {
            self.valid
        }
    }

    fn manager(props: Arc<dyn SystemPropertyProvider>) -> DaemonAuthManager {
        let tmp = tempfile::TempDir::new().unwrap();
        // Leak the directory for the test process lifetime so known_hosts stays valid.
        let path = tmp.keep();
        DaemonAuthManager::new(
            props,
            Arc::new(StaticAuthConfirm::new(UserPermit::AllowOnce)),
            path.join("hdc_keys"),
        )
    }

    #[test]
    fn is_auth_enabled_property_matrix_matches_upstream() {
        let props = Arc::new(RemovableProps::new());
        let mgr = manager(props.clone());

        // Missing secure parameter => authentication required.
        assert!(mgr.is_auth_enabled());

        props.set("const.hdc.secure", "0");
        assert!(!mgr.is_auth_enabled());

        props.set("const.hdc.secure", "1");
        // Missing oemmode => authentication required.
        assert!(mgr.is_auth_enabled());

        props.set("const.boot.oemmode", "user");
        assert!(mgr.is_auth_enabled());

        props.set("const.boot.oemmode", "rd");
        // Missing bypass => authentication required.
        assert!(mgr.is_auth_enabled());

        props.set("persist.hdc.auth_bypass", "0");
        assert!(mgr.is_auth_enabled());

        props.set("persist.hdc.auth_bypass", "1");
        assert!(!mgr.is_auth_enabled());

        // Explicit test override wins over every property combination.
        let mut forced = manager(props);
        forced.force_auth_enable = Some(true);
        assert!(forced.is_auth_enabled());
        forced.force_auth_enable = Some(false);
        assert!(!forced.is_auth_enabled());
    }

    #[test]
    fn connect_validation_forces_auth_and_reports_feature() {
        let props = Arc::new(MemoryPropertyStore::new());
        let mut mgr = manager(props);
        mgr.connect_validation = Arc::new(FixedValidation {
            status: ConnectValidation::HdcDaemon,
            valid: true,
        });
        assert!(mgr.is_auth_enabled());
        assert_eq!(
            mgr.connect_validation_status(),
            ConnectValidation::HdcDaemon
        );

        let mut state = DaemonAuthState::new(0, ConnType::Tcp, true);
        state.peer_supports_conn_validation = true;
        let mut hs = SessionHandShake {
            version: "Ver: 3.2.0g".to_string(),
            ..Default::default()
        };
        mgr.build_auth_ok_frames(&mut state, &mut hs, 1, "", DAEOMN_AUTH_SUCCESS);
        let tlv = StringTlvMap::decode(&hs.buf).unwrap();
        assert_eq!(
            tlv.get(TAG_SUPPORT_FEATURE),
            Some("heartbeat,encrypt_tcp,conn_validation")
        );
        assert!(state.handshake_ok);
    }

    #[test]
    fn auth_ok_preserves_client_handshake_version() {
        let mgr = manager(Arc::new(MemoryPropertyStore::new()));
        let mut state = DaemonAuthState::new(0, ConnType::Tcp, false);
        let mut hs = SessionHandShake {
            version: "Ver: 3.0.0b".to_string(),
            ..Default::default()
        };
        let frames = mgr.build_auth_ok_frames(&mut state, &mut hs, 7, "", DAEOMN_AUTH_SUCCESS);
        let decoded = SessionHandShake::decode_from(&frames[0].payload).unwrap();
        assert_eq!(decoded.version, "Ver: 3.0.0b");

        // Empty peer version is filled with the local version.
        let mut empty = SessionHandShake::default();
        mgr.build_auth_ok_frames(&mut state, &mut empty, 7, "", DAEOMN_AUTH_SUCCESS);
        assert_eq!(empty.version, get_version());
    }

    #[test]
    fn known_hosts_requires_canonical_625_byte_key() {
        let tmp = tempfile::TempDir::new().unwrap();
        let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
        let confirm = Arc::new(StaticAuthConfirm::new(UserPermit::AllowForever));
        let mgr = DaemonAuthManager::new(props, confirm, tmp.path().join("hdc_keys"));
        let key = "k".repeat(625);
        assert!(!mgr.already_in_known_hosts(&key));
        mgr.append_known_host(&key);
        assert!(mgr.already_in_known_hosts(&key));
        assert!(!mgr.already_in_known_hosts(&"k".repeat(624)));
        assert!(!mgr.already_in_known_hosts(&"k".repeat(626)));
    }

    struct OrderNotify {
        fired: Arc<Mutex<bool>>,
        messages: Arc<Mutex<Vec<String>>>,
    }

    impl AuthNotifySink for OrderNotify {
        fn notify(&self, _channel_id: u32, _level: MessageLevel, msg: &str) {
            *self.fired.lock().unwrap() = true;
            self.messages.lock().unwrap().push(msg.to_string());
        }
    }

    struct OrderConfirm {
        notified: Arc<Mutex<bool>>,
        saw_notify: Arc<Mutex<bool>>,
    }

    impl AuthConfirmProvider for OrderConfirm {
        fn confirm<'a>(
            &'a self,
            _hostname: &'a str,
            _pubkey_pem: &'a str,
        ) -> crate::providers::BoxFuture<'a, UserPermit> {
            let notified = Arc::clone(&self.notified);
            let saw = Arc::clone(&self.saw_notify);
            Box::pin(async move {
                *saw.lock().unwrap() = *notified.lock().unwrap();
                UserPermit::AllowOnce
            })
        }
    }

    #[tokio::test]
    async fn e000002_is_emitted_before_awaiting_user_decision() {
        let tmp = tempfile::TempDir::new().unwrap();
        let props = Arc::new(MemoryPropertyStore::new().with_secure(true));
        let fired = Arc::new(Mutex::new(false));
        let messages = Arc::new(Mutex::new(Vec::new()));
        let saw = Arc::new(Mutex::new(false));
        let mgr = DaemonAuthManager::new(
            props.clone(),
            Arc::new(OrderConfirm {
                notified: Arc::clone(&fired),
                saw_notify: Arc::clone(&saw),
            }),
            tmp.path().join("hdc_keys"),
        )
        .with_notify_sink(Arc::new(OrderNotify {
            fired: Arc::clone(&fired),
            messages: Arc::clone(&messages),
        }));

        let fake_pubkey = "p".repeat(625);
        let mut state = DaemonAuthState::new(0, ConnType::Tcp, true);
        let mut hs = SessionHandShake {
            version: "Ver: 3.2.0g".to_string(),
            buf: format!("host\x0C{fake_pubkey}").into_bytes(),
            ..Default::default()
        };
        let outcome = mgr.step_auth_pubkey(&mut state, &mut hs, 3).await;
        assert!(matches!(outcome, AuthStepOutcome::Reply(_)));
        assert!(*saw.lock().unwrap(), "notify must precede confirm");
        let messages = messages.lock().unwrap();
        assert!(messages[0].starts_with("[E000002]"), "{messages:?}");
        assert_eq!(state.auth_status, AuthType::PublicKey);
        assert_eq!(
            props.get_prop("persist.hdc.daemon.auth_result").as_deref(),
            Some("auth_result:1")
        );
        assert_eq!(
            props.get_prop("persist.hdc.client.hostname").as_deref(),
            Some("host")
        );
        assert!(props
            .get_prop("persist.hdc.client.pubkey_sha256")
            .is_some_and(|v| !v.is_empty()));
    }

    #[tokio::test]
    async fn connect_validation_rejects_invalid_pubkey_with_e000010() {
        let mgr = manager(Arc::new(MemoryPropertyStore::new().with_secure(true)))
            .with_connect_validation(Arc::new(FixedValidation {
                status: ConnectValidation::HdcDaemon,
                valid: false,
            }));
        let mut state = DaemonAuthState::new(0, ConnType::Tcp, true);
        let mut hs = SessionHandShake {
            version: "Ver: 3.2.0g".to_string(),
            buf: b"host\x0Ckey".to_vec(),
            ..Default::default()
        };
        let outcome = mgr.step_auth_pubkey(&mut state, &mut hs, 4).await;
        let AuthStepOutcome::Reply(frames) = outcome else {
            panic!("expected failure reply");
        };
        assert!(frames.iter().any(|f| {
            f.command == HdcCommand::KernelEcho as u16
                && String::from_utf8_lossy(&f.payload).contains("[E000010]")
        }));
        assert_eq!(state.auth_status, AuthType::Fail);
    }
}
