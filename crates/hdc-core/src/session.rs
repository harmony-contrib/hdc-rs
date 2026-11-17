//! Host-side HDC session state machine: handshake, RSA-3072 / legacy auth, TLS 1.3 PSK
//! 4-flight upgrade, heartbeat keepalive, task dispatching, and multiplexed channels.

use crate::config::{EnvConfig, RuntimeConfig};
use crate::crypto::{
    decrypt_psk_oaep_sha1, keys::get_hostname, load_or_generate_session_keypair,
    sign_token_legacy_pkcs1v15, sign_token_pss_sha512, SessionKeyPair, Tls13PskClient,
};
use crate::tasks::app::AppTask;
use crate::tasks::bugreport::BugreportTask;
use crate::tasks::forward::ForwardTask;
use crate::tasks::transfer::TransferTask;
use crate::tasks::updater::UpdaterTask;
use crate::tasks::{decode_kernel_echo, format_echo_line, TaskContext, TaskEvent};
use crate::transport::SessionTransport;
use crate::{HdcError, Result};
use hdc_proto::constants::*;
use hdc_proto::enums::{AuthType, AuthVerifyType, ConnStatus, ConnType, HdcCommand};
use hdc_proto::serial_struct::{HeartbeatMsg, SerialStruct, SessionHandShake};
use hdc_proto::tlv::StringTlvMap;
use hdc_proto::SessionFrame;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

/// Metadata tracked for each connected/known daemon target in `HdcServer`.
#[derive(Debug, Clone)]
pub struct DaemonMeta {
    pub session_id: u32,
    pub connect_key: String,
    pub conn_type: ConnType,
    pub conn_status: ConnStatus,
    pub dev_name: String,
    pub version: String,
    pub emgmsg: String,
    pub daemon_auth_status: String,
    pub fault_info: String,
    pub usb_mount_point: String,
    pub shell_opt_supported: bool,
    pub support_features: Vec<String>,
    pub tls_active: bool,
}

impl DaemonMeta {
    pub fn new(session_id: u32, connect_key: String, conn_type: ConnType) -> Self {
        Self {
            session_id,
            connect_key,
            conn_type,
            conn_status: ConnStatus::Ready,
            dev_name: String::new(),
            version: String::new(),
            emgmsg: String::new(),
            daemon_auth_status: String::new(),
            fault_info: String::new(),
            usb_mount_point: String::new(),
            shell_opt_supported: false,
            support_features: Vec::new(),
            tls_active: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeOutcome {
    Pending,
    Connected,
    Unauthorized(String),
    Failed(String),
}

/// Frames routed from an `HdcSession` to an attached channel consumer (`HdcServer` or `DirectSession`).
#[derive(Debug, Clone)]
pub enum ChannelPacket {
    /// Formatted text or raw stdout bytes to forward to client.
    Raw(Vec<u8>),
    /// Remote-task command packet `[command: u16][payload]`.
    Cmd { command: u16, payload: Vec<u8> },
    /// Notifies `HdcServer` that a forward/reverse listener succeeded.
    ForwardSuccess {
        channel_id: u32,
        forward_direction: bool,
        task_cmd: String,
    },
    /// Channel closed by remote or task completion.
    Closed,
}

/// Optional security callback verifying daemon-initiated host receive/forward frames
/// (`HdcServer::CheckHostCommandPermission` in `src/host/server.cpp:891-919`).
pub trait HostPermitChecker: Send + Sync {
    fn check_permission(
        &self,
        channel_id: u32,
        session_id: u32,
        command: u16,
        payload: &[u8],
    ) -> bool;
}

enum SessionCtrl {
    SendFrame(SessionFrame),
    RegisterChannel {
        channel_id: u32,
        tx: mpsc::UnboundedSender<ChannelPacket>,
        passthrough_remote: bool,
        is_stable_buf: bool,
        forward_listen_ip: String,
    },
    UnregisterChannel {
        channel_id: u32,
        close_remote: bool,
    },
    StartHostTask {
        channel_id: u32,
        command: u16,
        payload: Vec<u8>,
        is_stable_buf: bool,
        forward_listen_ip: String,
    },
    ForwardClientTaskFrame {
        channel_id: u32,
        command: u16,
        payload: Vec<u8>,
    },
    DetachClientFromForward {
        channel_id: u32,
    },
    StopTask {
        channel_id: u32,
    },
    Shutdown,
}

/// Cheap cloneable handle for controlling a running `HdcSession`.
#[derive(Clone)]
pub struct HdcSessionHandle {
    pub session_id: u32,
    pub connect_key: String,
    pub conn_type: ConnType,
    ctrl_tx: mpsc::UnboundedSender<SessionCtrl>,
    meta: Arc<RwLock<DaemonMeta>>,
    hs_rx: watch::Receiver<HandshakeOutcome>,
    alive: Arc<AtomicBool>,
}

impl HdcSessionHandle {
    pub fn meta(&self) -> DaemonMeta {
        self.meta.read().unwrap().clone()
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    pub fn is_handshake_ok(&self) -> bool {
        matches!(
            *self.hs_rx.borrow(),
            HandshakeOutcome::Connected | HandshakeOutcome::Unauthorized(_)
        )
    }

    pub fn handshake_outcome(&self) -> HandshakeOutcome {
        self.hs_rx.borrow().clone()
    }

    /// Waits until handshake reaches `Connected`, `Unauthorized`, or `Failed`.
    pub async fn wait_handshake(&self, timeout: Duration) -> HandshakeOutcome {
        let mut rx = self.hs_rx.clone();
        let fut = async {
            loop {
                let cur = rx.borrow().clone();
                if cur != HandshakeOutcome::Pending {
                    return cur;
                }
                if rx.changed().await.is_err() {
                    return HandshakeOutcome::Failed("session ended".to_string());
                }
            }
        };
        tokio::time::timeout(timeout, fut)
            .await
            .unwrap_or_else(|_| HandshakeOutcome::Failed("handshake timeout".to_string()))
    }

    pub fn register_channel(
        &self,
        channel_id: u32,
        passthrough_remote: bool,
        is_stable_buf: bool,
        forward_listen_ip: String,
    ) -> Result<mpsc::UnboundedReceiver<ChannelPacket>> {
        let (tx, rx) = mpsc::unbounded_channel();
        self.ctrl_tx
            .send(SessionCtrl::RegisterChannel {
                channel_id,
                tx,
                passthrough_remote,
                is_stable_buf,
                forward_listen_ip,
            })
            .map_err(|_| HdcError::ChannelClosed)?;
        Ok(rx)
    }

    pub fn unregister_channel(&self, channel_id: u32, close_remote: bool) {
        let _ = self.ctrl_tx.send(SessionCtrl::UnregisterChannel {
            channel_id,
            close_remote,
        });
    }

    pub fn send_frame(&self, channel_id: u32, command: u16, payload: Vec<u8>) -> Result<()> {
        self.ctrl_tx
            .send(SessionCtrl::SendFrame(SessionFrame {
                channel_id,
                command,
                payload,
            }))
            .map_err(|_| HdcError::ChannelClosed)
    }

    pub fn start_host_task(
        &self,
        channel_id: u32,
        command: u16,
        payload: Vec<u8>,
        is_stable_buf: bool,
        forward_listen_ip: String,
    ) -> Result<()> {
        self.ctrl_tx
            .send(SessionCtrl::StartHostTask {
                channel_id,
                command,
                payload,
                is_stable_buf,
                forward_listen_ip,
            })
            .map_err(|_| HdcError::ChannelClosed)
    }

    pub fn forward_client_task_frame(
        &self,
        channel_id: u32,
        command: u16,
        payload: Vec<u8>,
    ) -> Result<()> {
        self.ctrl_tx
            .send(SessionCtrl::ForwardClientTaskFrame {
                channel_id,
                command,
                payload,
            })
            .map_err(|_| HdcError::ChannelClosed)
    }

    pub fn detach_client_from_forward(&self, channel_id: u32) {
        let _ = self
            .ctrl_tx
            .send(SessionCtrl::DetachClientFromForward { channel_id });
    }

    pub fn stop_task(&self, channel_id: u32) {
        let _ = self.ctrl_tx.send(SessionCtrl::StopTask { channel_id });
    }

    pub fn shutdown(&self) {
        let _ = self.ctrl_tx.send(SessionCtrl::Shutdown);
    }
}

struct HostTaskHandle {
    cmd_tx: mpsc::UnboundedSender<(u16, Vec<u8>)>,
    cancel_tx: watch::Sender<bool>,
}

impl HostTaskHandle {
    fn dispatch(&self, cmd: u16, payload: Vec<u8>) {
        let _ = self.cmd_tx.send((cmd, payload));
    }

    fn cancel(&self) {
        let _ = self.cancel_tx.send(true);
    }
}

struct ChannelEntry {
    tx: Option<mpsc::UnboundedSender<ChannelPacket>>,
    passthrough_remote: bool,
    is_stable_buf: bool,
    forward_listen_ip: String,
}

#[derive(Clone)]
pub struct SessionConfig {
    pub env: EnvConfig,
    pub runtime: RuntimeConfig,
    pub keypair: Option<SessionKeyPair>,
    pub permit_checker: Option<Arc<dyn HostPermitChecker>>,
    pub on_disconnect: Option<Arc<dyn Fn(u32, String) + Send + Sync>>,
    /// `check device` mode: suppress the handshake version field (`session.cpp:1317-1325`).
    pub is_check: bool,
    /// Receives daemon key-load / auth setup failures so the server can surface `[E000005]`
    /// through `hdc start` (`server.cpp:590-595`).
    pub handshake_error_sink: Option<Arc<dyn Fn(String) + Send + Sync>>,
}

impl SessionConfig {
    pub fn from_env() -> Result<Self> {
        let env = EnvConfig::from_env();
        let keypair = load_or_generate_session_keypair(None).ok();
        Ok(Self {
            env,
            runtime: RuntimeConfig::default(),
            keypair,
            permit_checker: None,
            on_disconnect: None,
            is_check: false,
            handshake_error_sink: None,
        })
    }
}

/// Tracks session ids currently owned by a live host session so random allocation cannot
/// collide (`HdcSessionBase::GetSessionPseudoUid` in `session.cpp:449-457`).
fn live_session_ids() -> &'static Mutex<HashSet<u32>> {
    static LIVE_IDS: OnceLock<Mutex<HashSet<u32>>> = OnceLock::new();
    LIVE_IDS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Allocates a random session id not used by any live session and reserves it.
pub fn allocate_session_id() -> u32 {
    let mut ids = live_session_ids().lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let id: u32 = rand::thread_rng().gen_range(1..u32::MAX);
        if ids.insert(id) {
            return id;
        }
    }
}

pub(crate) fn release_session_id(id: u32) {
    if let Ok(mut ids) = live_session_ids().lock() {
        ids.remove(&id);
    }
}

/// True when a handshake failure came from loading/decrypting the host key material.
pub(crate) fn is_key_or_auth_failure(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.contains("keypair unavailable")
        || lower.contains("load public key")
        || lower.contains("decrypt psk")
        || lower.contains("host keypair")
}

fn report_handshake_failure(cfg: &SessionConfig, msg: &str) {
    if is_key_or_auth_failure(msg) {
        if let Some(ref sink) = cfg.handshake_error_sink {
            sink(msg.to_string());
        }
    }
}

/// Spawns a background host session driver over `transport` and returns its handle.
pub fn spawn_host_session(
    connect_key: String,
    transport: Box<dyn SessionTransport>,
    cfg: SessionConfig,
) -> HdcSessionHandle {
    let session_id = allocate_session_id();
    spawn_host_session_with_id(connect_key, transport, cfg, session_id)
}

/// Spawns a host session with a caller-selected id (allocated via [`allocate_session_id`]).
/// The id is released automatically when the session ends.
pub fn spawn_host_session_with_id(
    connect_key: String,
    transport: Box<dyn SessionTransport>,
    cfg: SessionConfig,
    session_id: u32,
) -> HdcSessionHandle {
    let conn_type = transport.conn_type();
    let (ctrl_tx, ctrl_rx) = mpsc::unbounded_channel();
    let meta = Arc::new(RwLock::new(DaemonMeta::new(
        session_id,
        connect_key.clone(),
        conn_type,
    )));
    let (hs_tx, hs_rx) = watch::channel(HandshakeOutcome::Pending);
    let alive = Arc::new(AtomicBool::new(true));

    let handle = HdcSessionHandle {
        session_id,
        connect_key: connect_key.clone(),
        conn_type,
        ctrl_tx: ctrl_tx.clone(),
        meta: Arc::clone(&meta),
        hs_rx,
        alive: Arc::clone(&alive),
    };

    tokio::spawn(run_host_session_loop(
        session_id,
        connect_key,
        transport,
        cfg,
        meta,
        hs_tx,
        alive,
        ctrl_tx,
        ctrl_rx,
    ));
    handle
}

struct HandshakeState {
    session_id: u32,
    connect_key: String,
    conn_type: ConnType,
    encrypt_tcp: bool,
    heartbeat_enabled: bool,
    is_check: bool,
    verify_type: AuthVerifyType,
    peer_supports_encrypt: bool,
    pending_tls: Option<Tls13PskClient>,
    keypair: Option<SessionKeyPair>,
}

impl HandshakeState {
    fn initial_hello(&self) -> SessionFrame {
        let mut tlv = StringTlvMap::new();
        tlv.append(
            TAG_AUTH_TYPE,
            &(AuthVerifyType::Rsa3072Sha512 as u8).to_string(),
        );
        let mut features = vec![
            get_version(),
            self.conn_type.as_str().to_string(),
            os_name().to_string(),
        ];
        if self.heartbeat_enabled {
            features.push(FEATURE_HEARTBEAT.to_string());
        }
        if self.encrypt_tcp && self.conn_type == ConnType::Tcp {
            features.push(FEATURE_ENCRYPT_TCP.to_string());
        }
        tlv.append(TAG_SUPPORT_FEATURE, &features.join(","));

        let hs = SessionHandShake {
            banner: HANDSHAKE_MESSAGE.to_string(),
            auth_type: AuthType::None as u8,
            session_id: self.session_id,
            connect_key: self.connect_key.clone(),
            buf: tlv.encode(),
            // `check device` handshakes omit the version (`session.cpp:1317-1325`).
            version: if self.is_check {
                String::new()
            } else {
                get_version_with_hash()
            },
        };
        SessionFrame {
            channel_id: 0,
            command: HdcCommand::KernelHandshake as u16,
            payload: hs.encode_to_vec(),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_host_session_loop(
    session_id: u32,
    connect_key: String,
    mut transport: Box<dyn SessionTransport>,
    cfg: SessionConfig,
    meta: Arc<RwLock<DaemonMeta>>,
    hs_tx: watch::Sender<HandshakeOutcome>,
    alive: Arc<AtomicBool>,
    _ctrl_tx: mpsc::UnboundedSender<SessionCtrl>,
    mut ctrl_rx: mpsc::UnboundedReceiver<SessionCtrl>,
) {
    let keypair = cfg
        .keypair
        .clone()
        .or_else(|| load_or_generate_session_keypair(None).ok());
    let mut hs_state = HandshakeState {
        session_id,
        connect_key: connect_key.clone(),
        conn_type: transport.conn_type(),
        encrypt_tcp: cfg.env.encrypt_tcp,
        heartbeat_enabled: cfg.env.heartbeat_enabled,
        is_check: cfg.is_check,
        verify_type: AuthVerifyType::RsaEncrypt,
        peer_supports_encrypt: false,
        pending_tls: None,
        keypair,
    };

    if let Err(e) = transport.send_frame(&hs_state.initial_hello()).await {
        let msg = e.to_string();
        if let Ok(mut m) = meta.write() {
            m.conn_status = ConnStatus::Offline;
            m.fault_info = msg.clone();
        }
        let _ = hs_tx.send(HandshakeOutcome::Failed(msg.clone()));
        report_handshake_failure(&cfg, &msg);
        alive.store(false, Ordering::Relaxed);
        release_session_id(session_id);
        return;
    }

    let (task_ev_tx, mut task_ev_rx) = mpsc::unbounded_channel::<(u32, TaskEvent)>();
    let mut channels: HashMap<u32, ChannelEntry> = HashMap::new();
    let mut tasks: HashMap<u32, HostTaskHandle> = HashMap::new();
    let mut heartbeat_count: u64 = 0;
    let mut peer_heartbeat_ok = false;
    let mut hb_interval = tokio::time::interval(Duration::from_millis(HEARTBEAT_INTERVAL_MS));
    hb_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            frame_res = transport.recv_frame() => {
                match frame_res {
                    Ok(Some(frame)) => {
                        if frame.channel_id == 0 && frame.command == HdcCommand::KernelHandshake as u16 {
                            match handle_host_handshake(
                                &mut hs_state,
                                &mut transport,
                                &frame.payload,
                                &meta,
                                &hs_tx,
                                &mut peer_heartbeat_ok,
                            ).await {
                                Ok(Some(reply)) => {
                                    if transport.send_frame(&reply).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(None) => {}
                                Err(err_msg) => {
                                    if let Ok(mut m) = meta.write() {
                                        m.conn_status = ConnStatus::Offline;
                                        m.fault_info = err_msg.clone();
                                    }
                                    report_handshake_failure(&cfg, &err_msg);
                                    let _ = hs_tx.send(HandshakeOutcome::Failed(err_msg));
                                    break;
                                }
                            }
                            continue;
                        }
                        if frame.command == HdcCommand::HeartbeatMsg as u16 {
                            heartbeat_count = heartbeat_count.saturating_add(1);
                            continue;
                        }
                        dispatch_inbound_session_frame(
                            session_id,
                            frame,
                            &cfg.permit_checker,
                            &mut channels,
                            &mut tasks,
                            &mut transport,
                            &task_ev_tx,
                        ).await;
                    }
                    Ok(None) => {
                        if *hs_tx.borrow() == HandshakeOutcome::Pending {
                            let _ = hs_tx.send(HandshakeOutcome::Failed("peer closed during handshake".to_string()));
                        }
                        break;
                    }
                    Err(HdcError::TlsRecordPending) => {
                        // The daemon skipped the plaintext NewSessionTicket flight and sent
                        // encrypted bytes directly after ClientFinished. Activate the pending
                        // TLS record layer over the already-buffered bytes.
                        let finished = hs_state
                            .pending_tls
                            .as_ref()
                            .is_some_and(Tls13PskClient::is_finished);
                        if let (true, Some(cli)) = (finished, hs_state.pending_tls.take()) {
                            transport.enable_tls_client(cli);
                            if let Ok(mut m) = meta.write() {
                                m.tls_active = true;
                            }
                            continue;
                        }
                        let msg = "TLS record received before handshake completion".to_string();
                        if let Ok(mut m) = meta.write() {
                            m.fault_info = msg.clone();
                        }
                        if *hs_tx.borrow() == HandshakeOutcome::Pending {
                            let _ = hs_tx.send(HandshakeOutcome::Failed(msg));
                        }
                        break;
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        if let Ok(mut m) = meta.write() {
                            m.fault_info = msg.clone();
                        }
                        if *hs_tx.borrow() == HandshakeOutcome::Pending {
                            report_handshake_failure(&cfg, &msg);
                            let _ = hs_tx.send(HandshakeOutcome::Failed(msg));
                        }
                        break;
                    }
                }
            }
            Some(ctrl) = ctrl_rx.recv() => {
                match ctrl {
                    SessionCtrl::SendFrame(frame) => {
                        if transport.send_frame(&frame).await.is_err() {
                            break;
                        }
                    }
                    SessionCtrl::RegisterChannel {
                        channel_id,
                        tx,
                        passthrough_remote,
                        is_stable_buf,
                        forward_listen_ip,
                    } => {
                        channels.insert(
                            channel_id,
                            ChannelEntry {
                                tx: Some(tx),
                                passthrough_remote,
                                is_stable_buf,
                                forward_listen_ip,
                            },
                        );
                    }
                    SessionCtrl::UnregisterChannel { channel_id, close_remote } => {
                        channels.remove(&channel_id);
                        if let Some(t) = tasks.remove(&channel_id) {
                            t.cancel();
                        }
                        if close_remote {
                            let _ = transport
                                .send_frame(&SessionFrame {
                                    channel_id,
                                    command: HdcCommand::KernelChannelClose as u16,
                                    payload: vec![1],
                                })
                                .await;
                        }
                    }
                    SessionCtrl::StartHostTask {
                        channel_id,
                        command,
                        payload,
                        is_stable_buf,
                        forward_listen_ip,
                    } => {
                        let task = spawn_host_task(
                            channel_id,
                            session_id,
                            command,
                            is_stable_buf,
                            forward_listen_ip,
                            &task_ev_tx,
                        );
                        if let Some(t) = task {
                            t.dispatch(command, payload);
                            tasks.insert(channel_id, t);
                        }
                    }
                    SessionCtrl::ForwardClientTaskFrame { channel_id, command, payload } => {
                        if let Some(t) = tasks.get(&channel_id) {
                            t.dispatch(command, payload);
                        } else if channels.get(&channel_id).is_some_and(|c| c.passthrough_remote) {
                            let _ = transport
                                .send_frame(&SessionFrame {
                                    channel_id,
                                    command,
                                    payload,
                                })
                                .await;
                        }
                    }
                    SessionCtrl::DetachClientFromForward { channel_id } => {
                        if let Some(entry) = channels.get_mut(&channel_id) {
                            entry.tx = None;
                        }
                    }
                    SessionCtrl::StopTask { channel_id } => {
                        if let Some(t) = tasks.remove(&channel_id) {
                            t.cancel();
                        }
                        channels.remove(&channel_id);
                        let _ = transport
                            .send_frame(&SessionFrame {
                                channel_id,
                                command: HdcCommand::KernelChannelClose as u16,
                                payload: vec![1],
                            })
                            .await;
                    }
                    SessionCtrl::Shutdown => break,
                }
            }
            Some((cid, ev)) = task_ev_rx.recv() => {
                match ev {
                    TaskEvent::SendPeer { command, payload } => {
                        let frame = SessionFrame {
                            channel_id: cid,
                            command,
                            payload,
                        };
                        if transport.send_frame(&frame).await.is_err() {
                            break;
                        }
                    }
                    TaskEvent::Echo { level, msg } => {
                        if let Some(ch) = channels.get(&cid).and_then(|c| c.tx.as_ref()) {
                            let formatted = format_echo_line(level, &msg);
                            let _ = ch.send(ChannelPacket::Raw(formatted.into_bytes()));
                        }
                    }
                    TaskEvent::EchoRaw(bytes) => {
                        if let Some(ch) = channels.get(&cid).and_then(|c| c.tx.as_ref()) {
                            let _ = ch.send(ChannelPacket::Raw(bytes));
                        }
                    }
                    TaskEvent::ServerCommand { command, payload } => {
                        if command == HdcCommand::ForwardSuccess as u16 {
                            let raw = String::from_utf8_lossy(&payload);
                            let s = raw.trim_end_matches('\0');
                            let dir = s.starts_with("1|");
                            let task_cmd = s.split_once('|').map(|x| x.1).unwrap_or("").to_string();
                            if let Some(ch) = channels.get(&cid).and_then(|c| c.tx.as_ref()) {
                                let _ = ch.send(ChannelPacket::ForwardSuccess {
                                    channel_id: cid,
                                    forward_direction: dir,
                                    task_cmd,
                                });
                            }
                        }
                    }
                    TaskEvent::Finished => {
                        tasks.remove(&cid);
                        let close_frame = SessionFrame {
                            channel_id: cid,
                            command: HdcCommand::KernelChannelClose as u16,
                            payload: vec![1],
                        };
                        let _ = transport.send_frame(&close_frame).await;
                        if let Some(ch) = channels.remove(&cid).and_then(|c| c.tx) {
                            let _ = ch.send(ChannelPacket::Closed);
                        }
                    }
                }
            }
            _ = hb_interval.tick(), if peer_heartbeat_ok && hs_state.heartbeat_enabled => {
                heartbeat_count = heartbeat_count.saturating_add(1);
                let hb = HeartbeatMsg {
                    heartbeat_count,
                    reserved: String::new(),
                };
                let frame = SessionFrame {
                    channel_id: 0,
                    command: HdcCommand::HeartbeatMsg as u16,
                    payload: hb.encode_to_vec(),
                };
                if transport.send_frame(&frame).await.is_err() {
                    break;
                }
            }
        }
    }

    alive.store(false, Ordering::Relaxed);
    release_session_id(session_id);
    for (_, t) in tasks.drain() {
        t.cancel();
    }
    for (_, ch) in channels.drain() {
        if let Some(tx) = ch.tx {
            let _ = tx.send(ChannelPacket::Closed);
        }
    }
    if let Ok(mut m) = meta.write() {
        m.conn_status = ConnStatus::Offline;
    }
    if let Some(ref cb) = cfg.on_disconnect {
        cb(session_id, connect_key);
    }
}

async fn handle_host_handshake(
    state: &mut HandshakeState,
    transport: &mut Box<dyn SessionTransport>,
    payload: &[u8],
    meta: &Arc<RwLock<DaemonMeta>>,
    hs_tx: &watch::Sender<HandshakeOutcome>,
    peer_heartbeat_ok: &mut bool,
) -> std::result::Result<Option<SessionFrame>, String> {
    let mut hs = SessionHandShake::decode_from(payload)
        .map_err(|e| format!("invalid handshake payload: {e}"))?;
    if hs.banner == HANDSHAKE_FAILED {
        return Err("handshake failed banner from daemon".to_string());
    }
    if hs.banner != HANDSHAKE_MESSAGE {
        return Err("handshake banner mismatch".to_string());
    }
    let auth_type =
        AuthType::try_from(hs.auth_type).map_err(|v| format!("invalid authType {v}"))?;

    if state.conn_type == ConnType::Tcp && state.encrypt_tcp && auth_type == AuthType::Signature {
        return Err("reject plaintext auth-signature (downgrade), encryption required".to_string());
    }

    match auth_type {
        AuthType::PublicKey => {
            if let Ok(tlv) = StringTlvMap::decode(&hs.buf) {
                if tlv
                    .get(TAG_AUTH_TYPE)
                    .is_some_and(|v| v == (AuthVerifyType::Rsa3072Sha512 as u8).to_string())
                {
                    state.verify_type = AuthVerifyType::Rsa3072Sha512;
                }
                if tlv.get(TAG_ENCRYPT_TCP).is_some_and(|v| v == "1") {
                    state.peer_supports_encrypt = true;
                }
            }
            let kp = state
                .keypair
                .as_ref()
                .ok_or_else(|| "host keypair unavailable".to_string())?;
            hs.buf = kp.host_pubkey_info(&get_hostname());
            hs.auth_type = AuthType::PublicKey as u8;
            Ok(Some(SessionFrame {
                channel_id: 0,
                command: HdcCommand::KernelHandshake as u16,
                payload: hs.encode_to_vec(),
            }))
        }
        AuthType::Signature => {
            let kp = state
                .keypair
                .as_ref()
                .ok_or_else(|| "host keypair unavailable".to_string())?;
            let sig_b64 = match state.verify_type {
                AuthVerifyType::Rsa3072Sha512 => {
                    sign_token_pss_sha512(&kp.private_key, &hs.buf).map_err(|e| e.to_string())?
                }
                _ => sign_token_legacy_pkcs1v15(&kp.private_key, &hs.buf)
                    .map_err(|e| e.to_string())?,
            };
            hs.buf = sig_b64.into_bytes();
            hs.auth_type = AuthType::Signature as u8;
            Ok(Some(SessionFrame {
                channel_id: 0,
                command: HdcCommand::KernelHandshake as u16,
                payload: hs.encode_to_vec(),
            }))
        }
        AuthType::SslTlsPsk => {
            if state.pending_tls.is_none() {
                let kp = state
                    .keypair
                    .as_ref()
                    .ok_or_else(|| "host keypair unavailable".to_string())?;
                let psk = decrypt_psk_oaep_sha1(&kp.private_key, &hs.buf)
                    .map_err(|e| format!("decrypt PSK failed: {e}"))?;
                let mut cli = Tls13PskClient::new(&psk).map_err(|e| e.to_string())?;
                let flight1 = cli
                    .perform_handshake(&[])
                    .map_err(|e| e.to_string())?
                    .ok_or_else(|| "missing ClientHello flight".to_string())?;
                state.pending_tls = Some(cli);
                hs.buf = flight1;
                hs.auth_type = AuthType::SslTlsPsk as u8;
                return Ok(Some(SessionFrame {
                    channel_id: 0,
                    command: HdcCommand::KernelHandshake as u16,
                    payload: hs.encode_to_vec(),
                }));
            }
            let Some(ref mut cli) = state.pending_tls else {
                return Err("missing TLS state".to_string());
            };
            match cli.perform_handshake(&hs.buf).map_err(|e| e.to_string())? {
                Some(flight) => {
                    hs.buf = flight;
                    hs.auth_type = AuthType::SslTlsPsk as u8;
                    Ok(Some(SessionFrame {
                        channel_id: 0,
                        command: HdcCommand::KernelHandshake as u16,
                        payload: hs.encode_to_vec(),
                    }))
                }
                None => {
                    // 4th flight (NewSessionTicket) absorbed cleanly: enable TLS record layer before encrypted AUTH_OK.
                    if let Some(finished_tls) = state.pending_tls.take() {
                        transport.enable_tls_client(finished_tls);
                        if let Ok(mut m) = meta.write() {
                            m.tls_active = true;
                        }
                    }
                    Ok(None)
                }
            }
        }
        AuthType::Ok => {
            if state.conn_type == ConnType::Tcp && state.encrypt_tcp && !transport.is_tls_active() {
                return Err("reject auth-ok without TLS handshake (downgrade)".to_string());
            }
            let mut dev_name = String::new();
            let mut emgmsg = String::new();
            let mut auth_status = String::new();
            let mut shell_opt = false;
            let mut support_features = Vec::new();
            if hs.version.as_str() < "Ver: 3.0.0b" {
                dev_name = String::from_utf8_lossy(&hs.buf).into_owned();
            } else if let Ok(tlv) = StringTlvMap::decode(&hs.buf) {
                if let Some(v) = tlv.get(TAG_DEVNAME) {
                    dev_name = v.to_string();
                }
                if let Some(v) = tlv.get(TAG_EMGMSG) {
                    emgmsg = v.to_string();
                }
                if let Some(v) = tlv.get(TAG_DAEOMN_AUTHSTATUS) {
                    auth_status = v.to_string();
                }
                if let Some(v) = tlv.get(TAG_FEATURE_SHELL_OPT) {
                    shell_opt = v == STR_FEATURE_ENABLE;
                }
                if let Some(v) = tlv.get(TAG_SUPPORT_FEATURE) {
                    support_features = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if support_features.iter().any(|f| f == FEATURE_HEARTBEAT) {
                        *peer_heartbeat_ok = true;
                    }
                }
            }

            let is_unauth = auth_status == DAEOMN_UNAUTHORIZED;
            if let Ok(mut m) = meta.write() {
                m.conn_status = ConnStatus::Connected;
                m.dev_name = dev_name;
                m.emgmsg = emgmsg.clone();
                m.daemon_auth_status = auth_status;
                m.version = hs.version;
                m.shell_opt_supported = shell_opt;
                m.support_features = support_features;
                m.tls_active = transport.is_tls_active();
                m.fault_info.clear();
            }
            if is_unauth {
                let _ = hs_tx.send(HandshakeOutcome::Unauthorized(emgmsg));
            } else {
                let _ = hs_tx.send(HandshakeOutcome::Connected);
            }
            Ok(None)
        }
        other => Err(format!("unexpected authType from daemon: {other:?}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_inbound_session_frame(
    session_id: u32,
    frame: SessionFrame,
    permit_checker: &Option<Arc<dyn HostPermitChecker>>,
    channels: &mut HashMap<u32, ChannelEntry>,
    tasks: &mut HashMap<u32, HostTaskHandle>,
    transport: &mut Box<dyn SessionTransport>,
    task_ev_tx: &mpsc::UnboundedSender<(u32, TaskEvent)>,
) {
    let cid = frame.channel_id;
    let cmd = frame.command;
    let payload = frame.payload;

    if cmd == HdcCommand::KernelWakeupSlavetask as u16 {
        return;
    }

    if let Some(ref checker) = permit_checker {
        if !checker.check_permission(cid, session_id, cmd, &payload) {
            return;
        }
    }

    if cmd == HdcCommand::KernelChannelClose as u16 {
        tasks.remove(&cid);
        if let Some(ch) = channels.remove(&cid).and_then(|c| c.tx) {
            let _ = ch.send(ChannelPacket::Closed);
        }
        if let Some(&cnt) = payload.first() {
            if cnt > 0 {
                let _ = transport
                    .send_frame(&SessionFrame {
                        channel_id: cid,
                        command: HdcCommand::KernelChannelClose as u16,
                        payload: vec![cnt - 1],
                    })
                    .await;
            }
        }
        return;
    }

    if !channels.contains_key(&cid) {
        if let Some(t) = tasks.get(&cid) {
            t.dispatch(cmd, payload);
            return;
        }
        let _ = transport
            .send_frame(&SessionFrame {
                channel_id: cid,
                command: HdcCommand::KernelChannelClose as u16,
                payload: vec![0],
            })
            .await;
        return;
    }

    if cmd == HdcCommand::KernelEcho as u16 {
        if let Some((lvl, msg)) = decode_kernel_echo(&payload) {
            if let Some(ch) = channels.get(&cid).and_then(|c| c.tx.as_ref()) {
                let formatted = format_echo_line(lvl, &msg);
                let _ = ch.send(ChannelPacket::Raw(formatted.into_bytes()));
            }
        }
        return;
    }

    if cmd == HdcCommand::KernelEchoRaw as u16 {
        if let Some(ch) = channels.get(&cid).and_then(|c| c.tx.as_ref()) {
            let _ = ch.send(ChannelPacket::Raw(payload));
        }
        return;
    }

    if cmd == HdcCommand::ForwardSuccess as u16 {
        let raw = String::from_utf8_lossy(&payload);
        let s = raw.trim_end_matches('\0');
        let dir = s.starts_with("1|");
        let task_cmd = s.split_once('|').map(|x| x.1).unwrap_or("").to_string();
        if let Some(ch) = channels.get(&cid).and_then(|c| c.tx.as_ref()) {
            let _ = ch.send(ChannelPacket::ForwardSuccess {
                channel_id: cid,
                forward_direction: dir,
                task_cmd,
            });
        }
        return;
    }

    // Active host task on this channel consumes protocol task frames first
    if let Some(t) = tasks.get(&cid) {
        t.dispatch(cmd, payload);
        return;
    }

    // If the channel belongs to a remote-task client (`file recv` / `remote`), passthrough!
    if let Some(entry) = channels.get(&cid) {
        if entry.passthrough_remote {
            if let Some(ref ch) = entry.tx {
                let _ = ch.send(ChannelPacket::Cmd {
                    command: cmd,
                    payload,
                });
            }
            return;
        }
        // Otherwise lazily spawn local host task (e.g. ForwardCheck for rport, FileCheck for DirectSession)
        if let Some(t) = spawn_host_task(
            cid,
            session_id,
            cmd,
            entry.is_stable_buf,
            entry.forward_listen_ip.clone(),
            task_ev_tx,
        ) {
            t.dispatch(cmd, payload);
            tasks.insert(cid, t);
        }
    }
}

fn spawn_host_task(
    channel_id: u32,
    session_id: u32,
    first_cmd: u16,
    is_stable_buf: bool,
    forward_listen_ip: String,
    task_ev_tx: &mpsc::UnboundedSender<(u32, TaskEvent)>,
) -> Option<HostTaskHandle> {
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<TaskEvent>();
    let fwd_tx = task_ev_tx.clone();
    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if fwd_tx.send((channel_id, ev)).is_err() {
                break;
            }
        }
    });

    let mut ctx = TaskContext::host_default(channel_id, session_id, is_stable_buf, ev_tx);
    ctx.forward_listen_ip = forward_listen_ip;
    // Bound-channel backpressure slot plus cooperative cancellation for client disconnect.
    ctx.queued_packages = Some(Arc::new(std::sync::atomic::AtomicUsize::new(0)));
    let (cancel_tx, cancel_rx) = watch::channel(false);
    ctx.cancel_rx = Some(cancel_rx);

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<(u16, Vec<u8>)>();
    let kind = HdcCommand::try_from_u16(first_cmd)?;
    match kind {
        HdcCommand::FileInit
        | HdcCommand::FileCheck
        | HdcCommand::FileBegin
        | HdcCommand::FileData
        | HdcCommand::FileFinish
        | HdcCommand::FileMode
        | HdcCommand::DirMode => {
            let mut task = TransferTask::new(ctx);
            tokio::spawn(async move {
                while let Some((c, p)) = cmd_rx.recv().await {
                    if !task.command_dispatch(c, &p).await {
                        break;
                    }
                }
                task.stop();
            });
        }
        HdcCommand::AppInit
        | HdcCommand::AppCheck
        | HdcCommand::AppBegin
        | HdcCommand::AppData
        | HdcCommand::AppFinish
        | HdcCommand::AppUninstall
        | HdcCommand::AppSideload => {
            let mut task = AppTask::new(ctx);
            tokio::spawn(async move {
                while let Some((c, p)) = cmd_rx.recv().await {
                    if !task.command_dispatch(c, &p).await {
                        break;
                    }
                }
                task.stop();
            });
        }
        HdcCommand::ForwardInit
        | HdcCommand::ForwardCheck
        | HdcCommand::ForwardCheckResult
        | HdcCommand::ForwardActiveSlave
        | HdcCommand::ForwardActiveMaster
        | HdcCommand::ForwardData
        | HdcCommand::ForwardFreeContext => {
            let mut task = ForwardTask::new(ctx);
            tokio::spawn(async move {
                while let Some((c, p)) = cmd_rx.recv().await {
                    if !task.command_dispatch(c, &p).await {
                        break;
                    }
                }
                task.stop();
            });
        }
        HdcCommand::UnityBugreportInit | HdcCommand::UnityBugreportData => {
            let mut task = BugreportTask::new(ctx);
            tokio::spawn(async move {
                while let Some((c, p)) = cmd_rx.recv().await {
                    if !task.command_dispatch(c, &p) {
                        break;
                    }
                }
                task.stop();
            });
        }
        HdcCommand::FlashdUpdateInit
        | HdcCommand::FlashdFlashInit
        | HdcCommand::FlashdCheck
        | HdcCommand::FlashdBegin
        | HdcCommand::FlashdData
        | HdcCommand::FlashdFinish
        | HdcCommand::FlashdErase
        | HdcCommand::FlashdFormat
        | HdcCommand::FlashdProgress => {
            let mut task = UpdaterTask::new(ctx);
            tokio::spawn(async move {
                while let Some((c, p)) = cmd_rx.recv().await {
                    if !task.command_dispatch(c, &p) {
                        break;
                    }
                }
            });
        }
        _ => return None,
    };
    Some(HostTaskHandle { cmd_tx, cancel_tx })
}

/// Mirrors `HdcSessionBase::GetOs()` (`session.cpp:1773-1786`): `win` / `mac` / `oh` / `linux`.
fn os_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "win"
    } else if cfg!(feature = "ohos") {
        "oh"
    } else if cfg!(target_os = "macos") {
        "mac"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_are_unique_and_released() {
        let a = allocate_session_id();
        let b = allocate_session_id();
        assert_ne!(a, b);
        release_session_id(a);
        // Id `a` is free again; allocation may or may not pick it, but must stay unique.
        let c = allocate_session_id();
        assert_ne!(c, b);
        release_session_id(b);
        release_session_id(c);
    }

    #[test]
    fn os_feature_matches_upstream_get_os() {
        let expected = if cfg!(target_os = "windows") {
            "win"
        } else if cfg!(feature = "ohos") {
            "oh"
        } else if cfg!(target_os = "macos") {
            "mac"
        } else if cfg!(target_os = "linux") {
            "linux"
        } else {
            ""
        };
        assert_eq!(os_name(), expected);
        assert_ne!(os_name(), "windows");
    }

    #[test]
    fn check_mode_suppresses_handshake_version() {
        let state = HandshakeState {
            session_id: 7,
            connect_key: "key".to_string(),
            conn_type: ConnType::Tcp,
            encrypt_tcp: false,
            heartbeat_enabled: false,
            is_check: true,
            verify_type: AuthVerifyType::RsaEncrypt,
            peer_supports_encrypt: false,
            pending_tls: None,
            keypair: None,
        };
        let frame = state.initial_hello();
        let hs = SessionHandShake::decode_from(&frame.payload).unwrap();
        assert!(hs.version.is_empty());

        let normal = HandshakeState {
            is_check: false,
            ..state
        };
        let hs = SessionHandShake::decode_from(&normal.initial_hello().payload).unwrap();
        assert!(!hs.version.is_empty());
    }

    #[tokio::test]
    async fn task_handle_cancel_signals_cooperative_token() {
        let (cmd_tx, _cmd_rx) = mpsc::unbounded_channel();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let handle = HostTaskHandle { cmd_tx, cancel_tx };
        assert!(!*cancel_rx.borrow());
        handle.cancel();
        assert!(*cancel_rx.borrow());
    }
}
