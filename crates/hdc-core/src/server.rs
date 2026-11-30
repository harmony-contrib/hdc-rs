//! HDC host background/foreground server engine (`HdcServer`), managing client channels,
//! daemon target registry, port-forward registry, `HostReceivePermit` validation, and
//! USB/UART/TCP session lifecycles.

use crate::config::{
    hdc_tmp_dir, log_level_from_env, parse_listen_host_port, uds_socket_path, EnvConfig, LogLevel,
    RuntimeConfig,
};
use crate::crypto::{load_or_generate_session_keypair, SessionKeyPair};
use crate::instance::clear_server_instance_files;
use crate::logging::{GlobalHdcLogger, ServerCmdLogger, ServerLogConfig, ServerLogWriter};
use crate::session::{
    allocate_session_id, is_key_or_auth_failure, release_session_id, spawn_host_session_with_id,
    ChannelPacket, DaemonMeta, HandshakeOutcome, HdcSessionHandle, HostPermitChecker,
    SessionConfig,
};
use crate::subserver::{parse_command_param, SubserverRegistry, SubserverStatus};
use crate::tasks::format_echo_line;
use crate::tasks::split_command_to_args;
use crate::tasks::transfer::resolve_relative;
use crate::translate::string_to_format_command;
use crate::transport::tcp::{discover_lan_daemons, TcpSessionTransport};
use crate::transport::uart::{
    is_uart_connect_key, open_os_serial, parse_uart_connect_key, UartLinkTransport,
};
use crate::transport::usb::NusbSessionTransport;
use crate::transport::SessionTransport;
use crate::{HdcError, Result};
use hdc_proto::constants::*;
use hdc_proto::enums::{ConnStatus, ConnType, HdcCommand, MessageLevel};
use hdc_proto::headers::{
    decode_channel_cmd_payload, encode_channel_cmd_payload, encode_channel_frame, ChannelHandShake,
};
use hdc_proto::serial_struct::{SerialStruct, TransferConfig};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

enum ServerListener {
    Tcp(TcpListener),
    #[cfg(unix)]
    Uds {
        listener: tokio::net::UnixListener,
    },
}

#[derive(Debug, Clone)]
struct HostReceivePermit {
    session_id: u32,
    target: String,
}

/// `ErrorStringEnglish[0x000005]` (`server_for_client.h:105-115`).
const E000005_PREFIX: &str = "[E000005]";
const E000005_BODY: &str = "Failed to load the authorization pub key!\r\n\
Please check the public key directory:[~/.harmony]\r\n\
Alternatively, delete the public key directory and re-run the command.\r\n\
Delete command: \"rm -r ~/.harmony\"";

/// Key forms accepted by `HdcServer::CreateConnect` (`server.cpp:1274-1289`).
fn supports_connect_key(key: &str) -> bool {
    key.contains(':') || is_uart_connect_key(key)
}

/// Commands handled on the server main thread regardless of the bound target
/// (`DoCommandLocal` / `DoCommand`, `server_for_client.cpp:871-988, 1320-1355`).
fn is_local_command(cmd_flag: u16) -> bool {
    matches!(
        HdcCommand::try_from_u16(cmd_flag),
        Some(
            HdcCommand::KernelTargetDiscover
                | HdcCommand::KernelTargetList
                | HdcCommand::KernelTargetAny
                | HdcCommand::KernelTargetConnect
                | HdcCommand::KernelTargetDisconnect
                | HdcCommand::KernelTargetReconnect
                | HdcCommand::CheckServer
                | HdcCommand::CheckDevice
                | HdcCommand::WaitFor
                | HdcCommand::ForwardList
                | HdcCommand::ForwardRemove
                | HdcCommand::KernelEnableKeepalive
                | HdcCommand::SpawnSub
                | HdcCommand::ServiceStart
                | HdcCommand::ServerKill
        )
    )
}

#[derive(Debug, Clone)]
pub struct ForwardRule {
    pub channel_id: u32,
    pub session_id: u32,
    pub connect_key: String,
    pub forward_direction: bool,
    pub task_cmd: String,
    pub task_string: String,
}

#[derive(Clone)]
struct DaemonEntry {
    meta: DaemonMeta,
    session: Option<HdcSessionHandle>,
}

struct ServerPermitChecker {
    permits: Arc<Mutex<HashMap<u32, HostReceivePermit>>>,
    channel_targets: Arc<Mutex<HashMap<u32, u32>>>,
}

impl HostPermitChecker for ServerPermitChecker {
    fn check_permission(
        &self,
        channel_id: u32,
        session_id: u32,
        command: u16,
        payload: &[u8],
    ) -> bool {
        if command == HdcCommand::FileInit as u16
            || command == HdcCommand::UnityBugreportInit as u16
        {
            return false;
        }
        let channel_matches = self
            .channel_targets
            .lock()
            .map(|m| m.get(&channel_id) == Some(&session_id))
            .unwrap_or(false);
        if command == HdcCommand::FileCheck as u16 {
            if !channel_matches {
                return false;
            }
            let Ok(permits) = self.permits.lock() else {
                return false;
            };
            let Some(permit) = permits.get(&channel_id) else {
                return false;
            };
            if permit.session_id != session_id {
                return false;
            }
            let Ok(cfg) = TransferConfig::decode_from(payload) else {
                return false;
            };
            if !is_host_receive_child_path(&cfg.optional_name) {
                return false;
            }
            let resolved = resolve_relative(&cfg.client_cwd, &cfg.path);
            return !resolved.is_empty() && resolved == permit.target;
        }
        if command == HdcCommand::ForwardActiveSlave as u16 {
            if payload.len() <= 4 + 8 {
                return false;
            }
            let raw = &payload[4 + 8..];
            let Some(nul) = raw.iter().position(|&b| b == 0) else {
                return false;
            };
            let endpoint = String::from_utf8_lossy(&raw[..nul]);
            if !channel_matches {
                return false;
            }
            let Ok(permits) = self.permits.lock() else {
                return false;
            };
            let Some(permit) = permits.get(&channel_id) else {
                return false;
            };
            return permit.session_id == session_id && permit.target == endpoint;
        }
        true
    }
}

pub struct HdcServer {
    listener: Mutex<Option<ServerListener>>,
    bound_addr: SocketAddr,
    uds_path: Option<PathBuf>,
    runtime: RuntimeConfig,
    env: EnvConfig,
    keypair: SessionKeyPair,
    cmd_logger: Arc<ServerCmdLogger>,
    server_log_writer: Option<Arc<ServerLogWriter>>,
    daemons: Arc<RwLock<BTreeMap<String, DaemonEntry>>>,
    forwards: Arc<RwLock<BTreeMap<String, ForwardRule>>>,
    permits: Arc<Mutex<HashMap<u32, HostReceivePermit>>>,
    channel_targets: Arc<Mutex<HashMap<u32, u32>>>,
    subservers: Arc<SubserverRegistry>,
    next_channel_id: AtomicU32,
    usb_rescan_blocked: Mutex<Vec<String>>,
    last_error: Arc<Mutex<Option<String>>>,
    version_check: AtomicBool,
    usb_autoscan: AtomicBool,
    cleaned: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
}

impl HdcServer {
    /// Binds a TCP or Unix Domain Socket (`"uds"`) server listener matching `listen_str`.
    pub async fn bind(
        listen_str: &str,
        runtime: RuntimeConfig,
        env: EnvConfig,
    ) -> Result<Arc<Self>> {
        if runtime.is_subserver {
            crate::subserver::check_parent_process();
        }
        let (listener, bound_addr, uds_path) = if listen_str == UDS_STR {
            #[cfg(unix)]
            {
                let path = uds_socket_path();
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let _ = std::fs::remove_file(&path);
                let uds = tokio::net::UnixListener::bind(&path)?;
                (
                    ServerListener::Uds { listener: uds },
                    SocketAddr::from(([127, 0, 0, 1], 0)),
                    Some(path),
                )
            }
            #[cfg(not(unix))]
            {
                return Err(HdcError::InvalidArgument(
                    "UDS server mode is only supported on Unix targets".to_string(),
                ));
            }
        } else {
            let (host, port) = parse_listen_host_port(listen_str).ok_or_else(|| {
                HdcError::InvalidArgument(format!("invalid server listen address: {listen_str}"))
            })?;
            let tcp = bind_server_listener(&host, port).await?;
            let addr = tcp.local_addr()?;
            (ServerListener::Tcp(tcp), addr, None)
        };

        let keypair = load_or_generate_session_keypair(None)?;
        let tmp_dir = hdc_tmp_dir();
        let cmd_logger = Arc::new(ServerCmdLogger::new(env.cmd_record, &tmp_dir));

        let server_log_writer = if runtime.is_server_mode || runtime.is_subserver {
            let should_open = if runtime.is_subserver {
                !runtime.subserver_log_file_name.is_empty()
            } else {
                true
            };
            if should_open {
                let log_name = if runtime.is_subserver {
                    runtime.subserver_log_file_name.clone()
                } else {
                    LOG_FILE_NAME.to_string()
                };
                let log_cfg = ServerLogConfig {
                    tmp_dir: tmp_dir.clone(),
                    log_file_name: log_name,
                    is_subserver: runtime.is_subserver,
                    max_file_size: MAX_LOG_FILE_SIZE,
                    max_file_count: usize::from(env.log_file_limit),
                    max_dir_size: MAX_LOG_DIR_SIZE,
                    subserver_file_limit: env.subserver_log_file_limit as usize,
                };
                let writer = ServerLogWriter::open_and_roll_startup(log_cfg);
                let file_lvl = effective_server_file_log_level(&runtime);
                GlobalHdcLogger::attach_writer(Some(Arc::clone(&writer)), file_lvl);
                if file_lvl != LogLevel::Off {
                    writer.log_line(
                        'I',
                        "server",
                        &format!(
                            "Program running. {} Pid:{} Listen:{listen_str}",
                            get_version(),
                            std::process::id()
                        ),
                    );
                }
                Some(writer)
            } else {
                None
            }
        } else {
            None
        };

        let (shutdown_tx, _) = watch::channel(false);

        Ok(Arc::new(Self {
            listener: Mutex::new(Some(listener)),
            bound_addr,
            uds_path,
            runtime,
            env,
            keypair,
            cmd_logger,
            server_log_writer,
            daemons: Arc::new(RwLock::new(BTreeMap::new())),
            forwards: Arc::new(RwLock::new(BTreeMap::new())),
            permits: Arc::new(Mutex::new(HashMap::new())),
            channel_targets: Arc::new(Mutex::new(HashMap::new())),
            subservers: Arc::new(SubserverRegistry::new()),
            next_channel_id: AtomicU32::new(1),
            usb_rescan_blocked: Mutex::new(Vec::new()),
            last_error: Arc::new(Mutex::new(None)),
            version_check: AtomicBool::new(false),
            usb_autoscan: AtomicBool::new(true),
            cleaned: AtomicBool::new(false),
            shutdown_tx,
        }))
    }

    pub fn set_version_check(&self, enabled: bool) {
        self.version_check.store(enabled, Ordering::Relaxed);
    }

    pub fn version_check(&self) -> bool {
        self.version_check.load(Ordering::Relaxed)
    }

    pub fn set_usb_autoscan(&self, enabled: bool) {
        self.usb_autoscan.store(enabled, Ordering::Relaxed);
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub fn server_log_path(&self) -> Option<PathBuf> {
        self.server_log_writer.as_ref().map(|w| w.log_path())
    }

    pub fn listen_connect_string(&self) -> String {
        if self.uds_path.is_some() {
            UDS_STR.to_string()
        } else {
            format!("{}:{}", self.bound_addr.ip(), self.bound_addr.port())
        }
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
        let sessions: Vec<_> = self
            .daemons
            .read()
            .unwrap()
            .values()
            .filter_map(|d| d.session.clone())
            .collect();
        for s in sessions {
            s.shutdown();
        }
        if self.cleaned.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(ref p) = self.uds_path {
            let _ = std::fs::remove_file(p);
        }
        let tmp_dir = hdc_tmp_dir();
        if !self.runtime.is_subserver {
            clear_server_instance_files(&tmp_dir);
        }
        crate::subserver::unregister_subserver_pid(&tmp_dir);
    }

    pub async fn serve(self: &Arc<Self>) -> Result<()> {
        let listener = self
            .listener
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| HdcError::CommandFailed("server already serving".to_string()))?;
        let mut shut_rx = self.shutdown_tx.subscribe();

        let mut sup_rx = self.shutdown_tx.subscribe();
        let sup_srv = Arc::clone(self);
        let supervisor = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(2));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = sup_rx.changed() => break,
                    _ = ticker.tick() => {
                        if sup_srv.usb_autoscan.load(Ordering::Relaxed) {
                            let _ = sup_srv.scan_and_attach_usb_targets().await;
                        }
                    }
                }
            }
        });

        match listener {
            ServerListener::Tcp(tcp) => loop {
                tokio::select! {
                    _ = shut_rx.changed() => break,
                    res = tcp.accept() => {
                        match res {
                            Ok((stream, _peer)) => {
                                let _ = stream.set_nodelay(true);
                                let srv = Arc::clone(self);
                                tokio::spawn(async move {
                                    let _ = srv.handle_client_stream(stream).await;
                                });
                            }
                            Err(e) => {
                                *self.last_error.lock().unwrap() = Some(e.to_string());
                                break;
                            }
                        }
                    }
                }
            },
            #[cfg(unix)]
            ServerListener::Uds { listener: uds } => loop {
                tokio::select! {
                    _ = shut_rx.changed() => break,
                    res = uds.accept() => {
                        match res {
                            Ok((stream, _peer)) => {
                                let srv = Arc::clone(self);
                                tokio::spawn(async move {
                                    let _ = srv.handle_client_stream(stream).await;
                                });
                            }
                            Err(e) => {
                                *self.last_error.lock().unwrap() = Some(e.to_string());
                                break;
                            }
                        }
                    }
                }
            },
        }
        supervisor.abort();
        Ok(())
    }

    pub fn attach_transport(
        self: &Arc<Self>,
        connect_key: String,
        usb_mount_point: Option<String>,
        transport: Box<dyn SessionTransport>,
    ) -> HdcSessionHandle {
        let session_id = allocate_session_id();
        self.attach_transport_with_id(connect_key, usb_mount_point, transport, session_id, false)
    }

    fn attach_transport_with_id(
        self: &Arc<Self>,
        connect_key: String,
        usb_mount_point: Option<String>,
        transport: Box<dyn SessionTransport>,
        session_id: u32,
        is_check: bool,
    ) -> HdcSessionHandle {
        let conn_type = transport.conn_type();
        let daemons_cb = Arc::clone(&self.daemons);
        let forwards_cb = Arc::clone(&self.forwards);
        let permits_cb = Arc::clone(&self.permits);
        let on_disconnect = Arc::new(move |sid: u32, key: String| {
            if let Ok(mut map) = daemons_cb.write() {
                if let Some(entry) = map.get_mut(&key) {
                    if entry.session.as_ref().is_some_and(|s| s.session_id == sid) {
                        entry.meta.conn_status = ConnStatus::Offline;
                        entry.session = None;
                    }
                }
            }
            if let Ok(mut fmap) = forwards_cb.write() {
                fmap.retain(|_, r| r.session_id != sid);
            }
            if let Ok(mut pmap) = permits_cb.lock() {
                pmap.retain(|_, p| p.session_id != sid);
            }
        });

        let last_error_sink = Arc::clone(&self.last_error);
        let handshake_error_sink = Arc::new(move |reason: String| {
            if is_key_or_auth_failure(&reason) {
                if let Ok(mut slot) = last_error_sink.lock() {
                    *slot = Some(format!("{E000005_PREFIX}{E000005_BODY}"));
                }
            }
        });

        let session_cfg = SessionConfig {
            env: self.env.clone(),
            runtime: self.runtime.clone(),
            keypair: Some(self.keypair.clone()),
            permit_checker: Some(Arc::new(ServerPermitChecker {
                permits: Arc::clone(&self.permits),
                channel_targets: Arc::clone(&self.channel_targets),
            })),
            on_disconnect: Some(on_disconnect),
            is_check,
            handshake_error_sink: Some(handshake_error_sink),
        };

        let handle =
            spawn_host_session_with_id(connect_key.clone(), transport, session_cfg, session_id);
        let mut meta = DaemonMeta::new(handle.session_id, connect_key.clone(), conn_type);
        if let Some(mp) = usb_mount_point {
            meta.usb_mount_point = mp;
        }
        self.daemons.write().unwrap().insert(
            connect_key,
            DaemonEntry {
                meta,
                session: Some(handle.clone()),
            },
        );
        handle
    }

    pub async fn connect_tcp_target(self: &Arc<Self>, key: &str) -> Result<HdcSessionHandle> {
        self.connect_tcp_target_mode(key, false).await
    }

    async fn connect_tcp_target_mode(
        self: &Arc<Self>,
        key: &str,
        is_check: bool,
    ) -> Result<HdcSessionHandle> {
        let transport = TcpSessionTransport::connect(key).await?;
        let session_id = allocate_session_id();
        Ok(self.attach_transport_with_id(
            key.to_string(),
            None,
            Box::new(transport),
            session_id,
            is_check,
        ))
    }

    pub async fn scan_and_attach_usb_targets(self: &Arc<Self>) -> usize {
        let Ok(list) = crate::transport::usb::enumerate_hdc_usb_devices() else {
            return 0;
        };
        let mut attached = 0usize;
        for (dev_info, summary) in list {
            let key = summary.serial_number.clone();
            let blocked = self
                .usb_rescan_blocked
                .lock()
                .unwrap()
                .contains(&summary.usb_mount_point);
            if blocked {
                continue;
            }
            let already = self
                .daemons
                .read()
                .unwrap()
                .get(&key)
                .is_some_and(|e| e.session.as_ref().is_some_and(|s| s.is_alive()));
            if already {
                continue;
            }
            let session_id = allocate_session_id();
            match NusbSessionTransport::open_and_reset(&dev_info, &summary, session_id).await {
                Ok(tp) => {
                    self.attach_transport_with_id(
                        key,
                        Some(summary.usb_mount_point),
                        Box::new(tp),
                        session_id,
                        false,
                    );
                    attached += 1;
                }
                Err(_) => release_session_id(session_id),
            }
        }
        attached
    }

    pub fn list_daemons(&self) -> Vec<DaemonMeta> {
        self.daemons
            .read()
            .unwrap()
            .values()
            .map(|e| {
                if let Some(ref s) = e.session {
                    let mut m = s.meta();
                    if m.usb_mount_point.is_empty() {
                        m.usb_mount_point = e.meta.usb_mount_point.clone();
                    }
                    m
                } else {
                    e.meta.clone()
                }
            })
            .collect()
    }

    pub fn list_forwards(&self) -> Vec<ForwardRule> {
        self.forwards.read().unwrap().values().cloned().collect()
    }

    fn alloc_channel_id(&self) -> u32 {
        loop {
            let cid = self.next_channel_id.fetch_add(1, Ordering::Relaxed);
            if cid != 0 {
                return cid;
            }
        }
    }

    async fn handle_client_stream<S>(self: &Arc<Self>, mut stream: S) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let channel_id = self.alloc_channel_id();

        let service_kill = cfg!(feature = "ohos");
        let srv_hs = ChannelHandShake::from_server_with_version_check(
            channel_id,
            true,
            service_kill,
            self.version_check(),
        )
        .encode_checked()?;
        stream.write_all(&encode_channel_frame(&srv_hs)).await?;
        stream.flush().await?;

        let Some(cli_hs_bytes) = read_channel_frame(&mut stream).await? else {
            return Ok(());
        };
        let cli_hs = ChannelHandShake::decode(&cli_hs_bytes)?;
        if !cli_hs.is_valid_banner() {
            return Ok(());
        }
        let initial_key = cli_hs.connect_key();
        let mut keep_alive = false;

        loop {
            let Some(cmd_bytes) = read_channel_frame(&mut stream).await? else {
                return Ok(());
            };
            let cmd_str = String::from_utf8_lossy(&cmd_bytes)
                .trim_end_matches('\0')
                .to_string();
            let (mut fmt_cmd, immediate_err) = string_to_format_command(&cmd_bytes);
            if fmt_cmd.b_jump_do {
                if !immediate_err.is_empty() {
                    let is_ok = cmd_str.starts_with(CMDSTR_SOFTWARE_HELP)
                        || cmd_str == CMDSTR_SOFTWARE_VERSION
                        || cmd_str == "flash";
                    let msg = if is_ok {
                        immediate_err.clone()
                    } else {
                        format!("{MESSAGE_FAIL}{immediate_err}")
                    };
                    let _ = stream
                        .write_all(&encode_channel_frame(msg.as_bytes()))
                        .await;
                    let _ = stream.flush().await;
                }
                if !keep_alive {
                    return Ok(());
                }
                continue;
            }

            let is_unbound = initial_key.is_empty()
                || (initial_key == CMDSTR_CONNECT_ANY && !self.has_exactly_one_alive_session());
            let is_local_only = is_unbound || is_local_command(fmt_cmd.cmd_flag);

            if is_local_only {
                self.cmd_logger.record(0, &cmd_str);
                self.execute_local_command(channel_id, &initial_key, &fmt_cmd, &mut stream)
                    .await?;
                if fmt_cmd.cmd_flag == HdcCommand::ServerKill as u16 {
                    return Ok(());
                }
                if fmt_cmd.cmd_flag == HdcCommand::KernelEnableKeepalive as u16 {
                    keep_alive = true;
                }
                if !keep_alive {
                    return Ok(());
                }
                continue;
            }

            let session = match self.find_alive_session(&initial_key) {
                Ok(s) => s,
                Err(err_msg) => {
                    let line = format_echo_line(MessageLevel::Fail, &err_msg);
                    let _ = stream
                        .write_all(&encode_channel_frame(line.as_bytes()))
                        .await;
                    return Ok(());
                }
            };

            let emgmsg = session.meta().emgmsg;
            if !emgmsg.is_empty() {
                let line = format_echo_line(MessageLevel::Fail, &emgmsg);
                let _ = stream
                    .write_all(&encode_channel_frame(line.as_bytes()))
                    .await;
                let _ = stream.flush().await;
                return Ok(());
            }

            self.cmd_logger.record(session.session_id, &cmd_str);

            if !self.command_matches_daemon_feature(fmt_cmd.cmd_flag, &session) {
                let line = format_echo_line(MessageLevel::Fail, "[E002105] Unsupport command");
                let _ = stream
                    .write_all(&encode_channel_frame(line.as_bytes()))
                    .await;
                return Ok(());
            }

            let is_remote_file_or_app = (fmt_cmd.cmd_flag == HdcCommand::FileInit as u16
                || fmt_cmd.cmd_flag == HdcCommand::AppInit as u16)
                && strip_remote_token(&mut fmt_cmd.parameters);

            if fmt_cmd.cmd_flag == HdcCommand::FileInit as u16
                || fmt_cmd.cmd_flag == HdcCommand::ForwardInit as u16
            {
                self.register_host_permit(
                    channel_id,
                    session.session_id,
                    fmt_cmd.cmd_flag,
                    &fmt_cmd.parameters,
                );
            }

            let is_passthrough = is_remote_file_or_app;
            let is_stable = false;
            self.channel_targets
                .lock()
                .unwrap()
                .insert(channel_id, session.session_id);
            let mut sess_rx = match session.register_channel(
                channel_id,
                is_passthrough,
                is_stable,
                self.runtime.forward_listen_ip.clone(),
            ) {
                Ok(rx) => rx,
                Err(e) => {
                    self.channel_targets.lock().unwrap().remove(&channel_id);
                    return Err(e);
                }
            };

            let interactive_shell = fmt_cmd.cmd_flag == HdcCommand::ShellInit as u16;
            let mut detached_forward = false;

            match HdcCommand::try_from_u16(fmt_cmd.cmd_flag) {
                Some(
                    HdcCommand::ShellInit
                    | HdcCommand::ShellData
                    | HdcCommand::UnityExecute
                    | HdcCommand::UnityExecuteEx
                    | HdcCommand::UnityRemount
                    | HdcCommand::UnityReboot
                    | HdcCommand::UnityRunmode
                    | HdcCommand::UnityHilog
                    | HdcCommand::UnityRootrun
                    | HdcCommand::JdwpList
                    | HdcCommand::JdwpTrack,
                ) => {
                    let mut payload = fmt_cmd.parameters.clone();
                    if matches!(
                        HdcCommand::try_from_u16(fmt_cmd.cmd_flag),
                        Some(
                            HdcCommand::UnityExecute
                                | HdcCommand::UnityReboot
                                | HdcCommand::UnityRunmode
                        )
                    ) && !payload.ends_with(&[0])
                    {
                        payload.push(0);
                    }
                    let _ = session.send_frame(channel_id, fmt_cmd.cmd_flag, payload);
                }
                Some(HdcCommand::FileInit | HdcCommand::AppInit) => {
                    let params_str = String::from_utf8_lossy(&fmt_cmd.parameters).into_owned();
                    let prefix = if fmt_cmd.cmd_flag == HdcCommand::FileInit as u16 {
                        "send "
                    } else {
                        "install "
                    };
                    if let Some(rest) = params_str.strip_prefix(prefix) {
                        if is_remote_file_or_app {
                            let pkt = encode_channel_cmd_payload(fmt_cmd.cmd_flag, rest.as_bytes());
                            let _ = stream.write_all(&encode_channel_frame(&pkt)).await;
                            let _ = stream.flush().await;
                        } else {
                            let _ = session.start_host_task(
                                channel_id,
                                fmt_cmd.cmd_flag,
                                rest.as_bytes().to_vec(),
                                is_stable,
                                self.runtime.forward_listen_ip.clone(),
                            );
                        }
                    } else {
                        let rest = if fmt_cmd.cmd_flag == HdcCommand::FileInit as u16
                            && params_str.starts_with("recv ")
                        {
                            &params_str[5..]
                        } else {
                            params_str.as_str()
                        };
                        let mut p = rest.as_bytes().to_vec();
                        p.push(0);
                        let _ = session.send_frame(channel_id, fmt_cmd.cmd_flag, p);
                    }
                }
                Some(HdcCommand::ForwardInit) => {
                    let params_str = String::from_utf8_lossy(&fmt_cmd.parameters).into_owned();
                    if let Some(rest) = params_str.strip_prefix("fport ") {
                        let _ = session.start_host_task(
                            channel_id,
                            HdcCommand::ForwardInit as u16,
                            rest.as_bytes().to_vec(),
                            is_stable,
                            self.runtime.forward_listen_ip.clone(),
                        );
                    } else if let Some(rest) = params_str.strip_prefix("rport ") {
                        let mut p = rest.as_bytes().to_vec();
                        p.push(0);
                        let _ = session.send_frame(channel_id, HdcCommand::ForwardInit as u16, p);
                    }
                }
                Some(
                    HdcCommand::AppUninstall
                    | HdcCommand::AppSideload
                    | HdcCommand::UnityBugreportInit
                    | HdcCommand::FlashdUpdateInit
                    | HdcCommand::FlashdFlashInit
                    | HdcCommand::FlashdErase
                    | HdcCommand::FlashdFormat,
                ) => {
                    let strip_len = match HdcCommand::try_from_u16(fmt_cmd.cmd_flag) {
                        Some(HdcCommand::AppUninstall) => 10,
                        Some(HdcCommand::AppSideload) => 9,
                        Some(HdcCommand::UnityBugreportInit) => 10,
                        Some(HdcCommand::FlashdUpdateInit) => 7,
                        Some(HdcCommand::FlashdFlashInit) => 6,
                        _ => 0,
                    };
                    if fmt_cmd.cmd_flag == HdcCommand::UnityBugreportInit as u16 {
                        let params = String::from_utf8_lossy(&fmt_cmd.parameters).into_owned();
                        let file = params
                            .strip_prefix(CMDSTR_BUGREPORT)
                            .map(str::trim_start)
                            .unwrap_or("");
                        let _ = session.start_host_task(
                            channel_id,
                            HdcCommand::UnityBugreportInit as u16,
                            file.as_bytes().to_vec(),
                            is_stable,
                            self.runtime.forward_listen_ip.clone(),
                        );
                    } else {
                        let slice = fmt_cmd
                            .parameters
                            .get(strip_len..)
                            .unwrap_or(&fmt_cmd.parameters);
                        let mut p = slice.to_vec();
                        if matches!(
                            HdcCommand::try_from_u16(fmt_cmd.cmd_flag),
                            Some(
                                HdcCommand::FlashdUpdateInit
                                    | HdcCommand::FlashdFlashInit
                                    | HdcCommand::FlashdErase
                                    | HdcCommand::FlashdFormat
                            )
                        ) && !p.ends_with(&[0])
                        {
                            p.push(0);
                        }
                        let _ = session.start_host_task(
                            channel_id,
                            fmt_cmd.cmd_flag,
                            p,
                            is_stable,
                            self.runtime.forward_listen_ip.clone(),
                        );
                    }
                }
                _ => {
                    let line = format_echo_line(
                        MessageLevel::Fail,
                        "[E002106] Failed to communicate with daemon",
                    );
                    let _ = stream
                        .write_all(&encode_channel_frame(line.as_bytes()))
                        .await;
                    session.unregister_channel(channel_id, false);
                    self.channel_targets.lock().unwrap().remove(&channel_id);
                    return Ok(());
                }
            }

            loop {
                tokio::select! {
                    cli_res = read_channel_frame(&mut stream) => {
                        match cli_res {
                            Ok(Some(bytes)) => {
                                if interactive_shell {
                                    if session.send_frame(channel_id, HdcCommand::ShellData as u16, bytes).is_err() {
                                        break;
                                    }
                                } else if is_passthrough {
                                    if let Ok((sub_cmd, sub_payload)) = decode_channel_cmd_payload(&bytes) {
                                        if session.forward_client_task_frame(channel_id, sub_cmd, sub_payload.to_vec()).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Ok(None) | Err(_) => break,
                        }
                    }
                    pkt_opt = sess_rx.recv() => {
                        let Some(pkt) = pkt_opt else { break; };
                        match pkt {
                            ChannelPacket::Raw(bytes) => {
                                if stream.write_all(&encode_channel_frame(&bytes)).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                            }
                            ChannelPacket::Cmd { command, payload } => {
                                let encoded = encode_channel_cmd_payload(command, &payload);
                                if stream.write_all(&encode_channel_frame(&encoded)).await.is_err() {
                                    break;
                                }
                                let _ = stream.flush().await;
                            }
                            ChannelPacket::ForwardSuccess {
                                channel_id: fwd_cid,
                                forward_direction,
                                task_cmd,
                            } => {
                                let dir_char = if forward_direction { '1' } else { '0' };
                                let task_string = format!("{}|{dir_char}|{task_cmd}", session.connect_key);
                                let rule = ForwardRule {
                                    channel_id: fwd_cid,
                                    session_id: session.session_id,
                                    connect_key: session.connect_key.clone(),
                                    forward_direction,
                                    task_cmd,
                                    task_string: task_string.clone(),
                                };
                                self.forwards.write().unwrap().insert(task_string, rule);
                                session.detach_client_from_forward(channel_id);
                                detached_forward = true;
                                break;
                            }
                            ChannelPacket::Closed => break,
                        }
                    }
                }
            }

            if !detached_forward {
                self.permits.lock().unwrap().remove(&channel_id);
                session.unregister_channel(channel_id, true);
                self.channel_targets.lock().unwrap().remove(&channel_id);
            }
            let _ = stream.shutdown().await;
            return Ok(());
        }
    }

    async fn execute_local_command<S>(
        self: &Arc<Self>,
        _channel_id: u32,
        connect_key: &str,
        fmt_cmd: &crate::translate::FormatCommand,
        stream: &mut S,
    ) -> Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        match HdcCommand::try_from_u16(fmt_cmd.cmd_flag) {
            Some(HdcCommand::CheckServer) => {
                let ver = get_version();
                let payload =
                    encode_channel_cmd_payload(HdcCommand::CheckServer as u16, ver.as_bytes());
                let _ = stream.write_all(&encode_channel_frame(&payload)).await;
                let _ = stream.flush().await;
            }
            Some(HdcCommand::KernelTargetList) => {
                let full = fmt_cmd.parameters == b"v";
                let daemons = self.list_daemons();
                let mut body = String::new();
                for d in daemons {
                    if full {
                        let status = if d.conn_status == ConnStatus::Connected
                            && d.daemon_auth_status == DAEOMN_UNAUTHORIZED
                        {
                            ConnStatus::Unauthorized
                        } else {
                            d.conn_status
                        };
                        let name = if d.dev_name.is_empty() {
                            "unknown..."
                        } else {
                            d.dev_name.as_str()
                        };
                        body.push_str(&format!(
                            "{}\t\t{}\t{}\t{}\n",
                            d.connect_key,
                            d.conn_type.as_str(),
                            status.as_str(),
                            name
                        ));
                    } else if d.conn_status == ConnStatus::Connected {
                        body.push_str(&d.connect_key);
                        if d.daemon_auth_status == DAEOMN_UNAUTHORIZED {
                            body.push_str("\tUnauthorized");
                        }
                        body.push('\n');
                    }
                }
                if body.is_empty() {
                    body = EMPTY_ECHO.to_string();
                }
                send_echo(stream, MessageLevel::Ok, &body).await;
            }
            Some(HdcCommand::KernelTargetDiscover) => {
                send_echo(
                    stream,
                    MessageLevel::Info,
                    &format!(
                        "Please add HDC server's firewall ruler to allow udp incoming, udpport:{DEFAULT_PORT}"
                    ),
                )
                .await;
                let ifaces = crate::transport::tcp::discovery_interface_count().clamp(1, 8);
                let found = discover_lan_daemons(Duration::from_secs(ifaces as u64))
                    .await
                    .unwrap_or_default();
                let cnt = found.len();
                {
                    let mut map = self.daemons.write().unwrap();
                    for key in found {
                        map.entry(key.clone()).or_insert_with(|| DaemonEntry {
                            meta: DaemonMeta::new(0, key, ConnType::Tcp),
                            session: None,
                        });
                    }
                }
                send_echo(
                    stream,
                    MessageLevel::Info,
                    &format!("Broadcast find daemon, total:{cnt}"),
                )
                .await;
            }
            Some(HdcCommand::KernelTargetConnect) => {
                let key = fmt_cmd.parameters_str().trim_end_matches('\0').to_string();
                if key.split_whitespace().count() > 1 {
                    send_echo(stream, MessageLevel::Fail, "No target available").await;
                } else if key.is_empty() || !supports_connect_key(&key) {
                    send_echo(stream, MessageLevel::Fail, "CreateConnect failed").await;
                } else {
                    let already_connected = self
                        .daemons
                        .read()
                        .unwrap()
                        .get(&key)
                        .is_some_and(|d| d.meta.conn_status == ConnStatus::Connected);
                    if already_connected {
                        send_echo(
                            stream,
                            MessageLevel::Info,
                            "Target is connected, repeat operation",
                        )
                        .await;
                    } else {
                        match self.connect_and_wait_target(&key, false).await {
                            Ok(_) => send_echo(stream, MessageLevel::Ok, "Connect OK").await,
                            Err(_) => {
                                let fault = self.daemon_fault(&key);
                                send_echo(
                                    stream,
                                    MessageLevel::Fail,
                                    &format!("Connect failed\r\n{fault}"),
                                )
                                .await;
                            }
                        }
                    }
                }
            }
            Some(HdcCommand::CheckDevice) => {
                let key = fmt_cmd.parameters_str().trim_end_matches('\0').to_string();
                if key.is_empty() || !supports_connect_key(&key) {
                    send_echo(stream, MessageLevel::Fail, "CreateConnect failed").await;
                    return Ok(());
                }
                match self.connect_and_wait_target(&key, true).await {
                    Ok(meta) => {
                        let ver = if meta.version.is_empty() {
                            get_version()
                        } else {
                            meta.version
                        };
                        self.remove_daemon_session(&key);
                        send_echo(stream, MessageLevel::Ok, &ver).await;
                    }
                    Err(_) => {
                        let fault = self.daemon_fault(&key);
                        send_echo(
                            stream,
                            MessageLevel::Fail,
                            &format!("Connect failed\r\n{fault}"),
                        )
                        .await;
                    }
                }
            }
            Some(HdcCommand::KernelTargetDisconnect) => {
                let key = fmt_cmd.parameters_str().trim_end_matches('\0').to_string();
                if !self.remove_daemon_session(&key) {
                    send_echo(stream, MessageLevel::Fail, "No target available").await;
                }
            }
            Some(HdcCommand::KernelTargetReconnect) => {
                let key = fmt_cmd.parameters_str().trim_end_matches('\0').to_string();
                if key.is_empty() {
                    send_echo(stream, MessageLevel::Fail, "Usage: reconnect <target-key>").await;
                } else {
                    let daemons = self.list_daemons();
                    let found = daemons.into_iter().find(|d| d.connect_key == key);
                    match found {
                        None => {
                            send_echo(
                                stream,
                                MessageLevel::Fail,
                                &format!("Target device {key} not available"),
                            )
                            .await;
                        }
                        Some(d) if d.conn_status != ConnStatus::Connected => {
                            send_echo(
                                stream,
                                MessageLevel::Fail,
                                &format!("Target device {key} not available"),
                            )
                            .await;
                        }
                        Some(d) if d.conn_type != ConnType::Usb => {
                            send_echo(
                                stream,
                                MessageLevel::Fail,
                                "Reconnect only supports USB devices",
                            )
                            .await;
                        }
                        Some(d) => {
                            if !d.usb_mount_point.is_empty() {
                                self.usb_rescan_blocked
                                    .lock()
                                    .unwrap()
                                    .retain(|m| m != &d.usb_mount_point);
                            }
                            self.remove_daemon_session(&key);
                            send_echo(stream, MessageLevel::Ok, &format!("Reconnecting {key} ..."))
                                .await;
                        }
                    }
                }
            }
            Some(HdcCommand::KernelTargetAny) => {
                let any_key = self
                    .list_daemons()
                    .into_iter()
                    .find(|d| {
                        d.conn_status == ConnStatus::Ready || d.conn_status == ConnStatus::Connected
                    })
                    .map(|d| d.connect_key);
                match any_key {
                    None => send_echo(stream, MessageLevel::Fail, "No target available").await,
                    Some(k) => match self.connect_and_wait_target(&k, false).await {
                        Ok(_) => send_echo(stream, MessageLevel::Ok, "Connect OK").await,
                        Err(e) => {
                            send_echo(
                                stream,
                                MessageLevel::Fail,
                                &format!("Connect failed\r\n{e}"),
                            )
                            .await;
                        }
                    },
                }
            }
            Some(HdcCommand::WaitFor) => {
                let matched = self.list_daemons().into_iter().find(|d| {
                    d.conn_status == ConnStatus::Connected
                        && (connect_key.is_empty() || d.connect_key == connect_key)
                });
                if let Some(d) = matched {
                    send_echo(
                        stream,
                        MessageLevel::Ok,
                        &format!("Wait for connected target is {}", d.connect_key),
                    )
                    .await;
                } else {
                    send_echo(stream, MessageLevel::Fail, "No any connected target").await;
                }
            }
            Some(HdcCommand::ForwardList) => {
                let rules = self.list_forwards();
                if rules.is_empty() {
                    send_echo(stream, MessageLevel::Ok, EMPTY_ECHO).await;
                } else {
                    let mut out = String::new();
                    for r in rules {
                        let dir = if r.forward_direction {
                            "[Forward]"
                        } else {
                            "[Reverse]"
                        };
                        out.push_str(&format!("{}    {}    {dir}\n", r.connect_key, r.task_cmd));
                    }
                    send_echo(stream, MessageLevel::Ok, &out).await;
                }
            }
            Some(HdcCommand::ForwardRemove) => {
                let param = fmt_cmd.parameters_str().trim_end_matches('\0').to_string();
                let removed = self.remove_forward_rules(connect_key, &param);
                if removed {
                    send_echo(
                        stream,
                        MessageLevel::Ok,
                        &format!("Remove forward ruler success, ruler:{param}"),
                    )
                    .await;
                } else {
                    send_echo(
                        stream,
                        MessageLevel::Fail,
                        &format!("Remove forward ruler failed, ruler is not exist {param}"),
                    )
                    .await;
                }
            }
            Some(HdcCommand::KernelEnableKeepalive) => {}
            Some(HdcCommand::ServiceStart) => {
                let err_opt = self.last_error.lock().unwrap().take();
                if let Some(err) = err_opt {
                    send_echo(stream, MessageLevel::Fail, &err).await;
                }
            }
            Some(HdcCommand::ServerKill) => {
                send_echo(stream, MessageLevel::Ok, "Kill server finish").await;
                self.shutdown();
            }
            Some(HdcCommand::SpawnSub) => {
                let status = if self.runtime.is_subserver {
                    SubserverStatus::SubserverAbandon
                } else if let Some((serial, listen)) =
                    parse_command_param(&fmt_cmd.parameters_str())
                {
                    if let Some(existing) = self.subservers.check_existing(&serial) {
                        existing
                    } else if let Ok(formatted) = crate::subserver::format_subserver_port(&listen) {
                        self.subservers.spawn_subserver(&serial, &formatted)
                    } else {
                        SubserverStatus::ParamError
                    }
                } else {
                    SubserverStatus::ParamError
                };
                send_echo(stream, MessageLevel::Ok, status.message()).await;
            }
            _ => {
                send_echo(
                    stream,
                    MessageLevel::Fail,
                    "ExecuteCommand need connect-key? please confirm a device by help info",
                )
                .await;
            }
        }
        Ok(())
    }

    async fn connect_and_wait_target(
        self: &Arc<Self>,
        key: &str,
        is_check: bool,
    ) -> Result<DaemonMeta> {
        let already = self
            .daemons
            .read()
            .unwrap()
            .get(key)
            .and_then(|e| e.session.clone());
        let handle = if let Some(h) = already {
            h
        } else if key.starts_with("uart:") || is_uart_connect_key(key) || key.starts_with("/dev/") {
            let raw_spec = key.strip_prefix("uart:").unwrap_or(key);
            let (port_path, baud) = parse_uart_connect_key(raw_spec, UART_DEFAULT_BAUD)?;
            let serial = open_os_serial(&port_path, baud)?;
            let sid = allocate_session_id();
            let tp = UartLinkTransport::new(serial, sid);
            self.attach_transport_with_id(key.to_string(), None, Box::new(tp), sid, is_check)
        } else {
            self.connect_tcp_target_mode(key, is_check).await?
        };

        match handle.wait_handshake(Duration::from_secs(6)).await {
            HandshakeOutcome::Connected | HandshakeOutcome::Unauthorized(_) => Ok(handle.meta()),
            HandshakeOutcome::Failed(reason) => {
                if is_key_or_auth_failure(&reason) {
                    *self.last_error.lock().unwrap() =
                        Some(format!("{E000005_PREFIX}{E000005_BODY}"));
                }
                Err(HdcError::ConnectionFailed(reason))
            }
            HandshakeOutcome::Pending => Err(HdcError::Timeout("handshake timeout".to_string())),
        }
    }

    fn remove_daemon_session(&self, key: &str) -> bool {
        let entry = self.daemons.write().unwrap().remove(key);
        if let Some(e) = entry {
            if let Some(s) = e.session {
                s.shutdown();
            }
            true
        } else {
            false
        }
    }

    fn remove_forward_rules(&self, connect_key: &str, target_spec: &str) -> bool {
        let mut to_stop = Vec::new();
        {
            let mut map = self.forwards.write().unwrap();
            let keys: Vec<String> = map
                .iter()
                .filter(|(_, r)| {
                    (connect_key.is_empty() || r.connect_key == connect_key)
                        && r.task_cmd == target_spec
                })
                .map(|(k, _)| k.clone())
                .collect();
            for k in keys {
                if let Some(r) = map.remove(&k) {
                    to_stop.push((r.session_id, r.channel_id));
                }
            }
        }
        if to_stop.is_empty() {
            return false;
        }
        let sessions: Vec<_> = self
            .daemons
            .read()
            .unwrap()
            .values()
            .filter_map(|e| e.session.clone())
            .collect();
        for (sid, cid) in to_stop {
            if let Some(sess) = sessions.iter().find(|s| s.session_id == sid) {
                sess.stop_task(cid);
            }
        }
        true
    }

    fn has_exactly_one_alive_session(&self) -> bool {
        self.daemons
            .read()
            .unwrap()
            .values()
            .filter(|e| {
                e.meta.conn_status == ConnStatus::Connected
                    && e.session
                        .as_ref()
                        .is_some_and(|s| s.is_alive() && s.is_handshake_ok())
            })
            .count()
            == 1
    }

    fn daemon_fault(&self, key: &str) -> String {
        let map = self.daemons.read().unwrap();
        let Some(entry) = map.get(key) else {
            return String::new();
        };
        entry
            .session
            .as_ref()
            .map(|s| s.meta().fault_info)
            .unwrap_or_else(|| entry.meta.fault_info.clone())
    }

    fn find_alive_session(
        &self,
        connect_key: &str,
    ) -> std::result::Result<HdcSessionHandle, String> {
        let map = self.daemons.read().unwrap();
        let entry = if connect_key == CMDSTR_CONNECT_ANY {
            let connected: Vec<_> = map
                .values()
                .filter(|e| {
                    e.session
                        .as_ref()
                        .is_some_and(|s| s.is_alive() && s.is_handshake_ok())
                })
                .collect();
            if connected.len() != 1 {
                return Err("Not match target founded, check connect-key please".to_string());
            }
            connected[0]
        } else {
            map.get(connect_key)
                .ok_or_else(|| "Not match target founded, check connect-key please".to_string())?
        };
        let meta = entry
            .session
            .as_ref()
            .map(HdcSessionHandle::meta)
            .unwrap_or_else(|| entry.meta.clone());
        if meta.conn_status != ConnStatus::Connected {
            let mut info = "[E001005] Device not found or connected".to_string();
            if !meta.fault_info.is_empty() {
                info.push_str("\r\n[E002106] Failed to communicate with daemon: ");
                info.push_str(&meta.fault_info);
            }
            return Err(info);
        }
        let sess = entry
            .session
            .as_ref()
            .filter(|s| s.is_alive())
            .ok_or_else(|| "Bind tartget session is dead".to_string())?;
        if !sess.is_handshake_ok() {
            return Err(
                "[E000004]:The communication channel is being established.\r\nPlease wait for several seconds and try again."
                    .to_string(),
            );
        }
        Ok(sess.clone())
    }

    fn command_matches_daemon_feature(&self, cmd_flag: u16, session: &HdcSessionHandle) -> bool {
        let meta = session.meta();
        if cmd_flag == HdcCommand::UnityExecuteEx as u16 {
            return meta.shell_opt_supported;
        }
        true
    }

    fn register_host_permit(
        &self,
        channel_id: u32,
        session_id: u32,
        cmd_flag: u16,
        parameters: &[u8],
    ) {
        let s = String::from_utf8_lossy(parameters);
        let args = split_command_to_args(&s);
        let target = if cmd_flag == HdcCommand::FileInit as u16 {
            if args.first().is_some_and(|a| a == "recv") {
                parse_recv_permit_target(&args)
            } else {
                None
            }
        } else if cmd_flag == HdcCommand::ForwardInit as u16
            && args.first().is_some_and(|a| a == "fport" || a == "rport")
            && args.len() >= 3
        {
            Some(args[2].clone())
        } else {
            None
        };

        let mut permits = self.permits.lock().unwrap();
        match target {
            Some(target) => {
                permits
                    .entry(channel_id)
                    .or_insert(HostReceivePermit { session_id, target });
            }
            None => {
                permits.remove(&channel_id);
            }
        }
    }
}

fn effective_server_file_log_level(runtime: &RuntimeConfig) -> LogLevel {
    let is_bg = std::env::var(ENV_BACKGROUND_SERVER)
        .map(|v| v == "1")
        .unwrap_or(false);
    if is_bg {
        if let Some(env_lvl) = log_level_from_env() {
            env_lvl
        } else if runtime.is_custom_loglevel {
            runtime.log_level
        } else {
            LogLevel::Info
        }
    } else if runtime.is_custom_loglevel {
        runtime.log_level
    } else {
        log_level_from_env().unwrap_or(LogLevel::Debug)
    }
}

/// Spawns a detached background server process (`<exe> -l <lvl> -s <listen_str> -m`).
pub fn pullup_server(listen_str: &str, log_level: u8) -> Result<()> {
    pullup_server_with_options(listen_str, log_level, None)
}

/// Spawns a detached background server process preserving `-e <forward_listen_ip>` and
/// enforcing `OHOS_HDC_LOG_LEVEL` > `-l` > `LOG_INFO` priority (`main.cpp` / `hdc.md`).
pub fn pullup_server_with_options(
    listen_str: &str,
    log_level: u8,
    forward_listen_ip: Option<&str>,
) -> Result<()> {
    let effective_lvl = log_level_from_env()
        .map(|l| l as u8)
        .unwrap_or(log_level);
    let exe = std::env::current_exe()?;
    let mut cmd = Command::new(exe);
    cmd.env(ENV_BACKGROUND_SERVER, "1")
        .args(["-l", &effective_lvl.to_string(), "-s", listen_str]);
    if let Some(ip) = forward_listen_ip {
        let clean = ip.strip_prefix(IPV4_MAPPING_PREFIX).unwrap_or(ip);
        if !clean.is_empty() && clean != "127.0.0.1" {
            cmd.args(["-e", clean]);
        }
    }
    cmd.arg("-m")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::sleep(Duration::from_millis(300));
    Ok(())
}

async fn send_echo<S: AsyncWrite + Unpin>(s: &mut S, level: MessageLevel, msg: &str) {
    let line = format_echo_line(level, msg);
    let _ = s.write_all(&encode_channel_frame(line.as_bytes())).await;
    let _ = s.flush().await;
}

/// Reads one 4-byte BE length-prefixed channel frame from a client stream.
pub async fn read_channel_frame<S: AsyncRead + Unpin>(stream: &mut S) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; 4];
    match stream.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 {
        return Ok(Some(Vec::new()));
    }
    if len > HDC_BUF_MAX_BYTES as usize {
        return Err(HdcError::Proto(hdc_proto::ProtoError::SizeLimitExceeded));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

async fn bind_server_listener(host: &str, port: u16) -> Result<TcpListener> {
    let clean = host.strip_prefix(IPV4_MAPPING_PREFIX).unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
        if let Ok(l) = TcpListener::bind(SocketAddr::new(ip, port)).await {
            return Ok(l);
        }
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if let Ok(l) = TcpListener::bind(SocketAddr::new(ip, port)).await {
            return Ok(l);
        }
    }
    Ok(TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?)
}

fn strip_remote_token(params: &mut Vec<u8>) -> bool {
    let orig = String::from_utf8_lossy(params).into_owned();
    let args = split_command_to_args(&orig);
    if !args.iter().any(|a| a == CMDSTR_REMOTE_PARAMETER) {
        return false;
    }
    let needle = format!("{CMDSTR_REMOTE_PARAMETER} ");
    let replaced = if orig.contains(&needle) {
        orig.replacen(&needle, "", 1)
    } else {
        orig
    };
    *params = replaced.into_bytes();
    true
}

fn is_host_receive_child_path(path: &str) -> bool {
    !path.contains('\0') && path.split(['/', '\\']).all(|seg| seg != "..")
}

fn parse_recv_permit_target(args: &[String]) -> Option<String> {
    let mut cwd = String::new();
    let mut last_path = String::new();
    let mut path_count = 0usize;
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-cwd" => {
                cwd = args.get(i + 1)?.clone();
                i += 2;
            }
            "-z" | "-sync" | "-a" | "-m" => i += 1,
            "-b" => {
                let _ = args.get(i + 1)?;
                i += 2;
            }
            s if s.starts_with('-') => return None,
            s => {
                last_path = s.to_string();
                path_count += 1;
                i += 1;
            }
        }
    }
    if path_count == 0 {
        return None;
    }
    let local = if path_count == 1 { "." } else { &last_path };
    let resolved = resolve_relative(&cwd, local);
    (!resolved.is_empty()).then_some(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hdc_proto::enums::AuthType;
    use hdc_proto::serial_struct::SessionHandShake;
    use hdc_proto::tlv::StringTlvMap;
    use hdc_proto::SessionFrame;
    use std::sync::OnceLock;
    use tempfile::TempDir;
    use tokio::net::TcpStream;

    static TEST_HOME: OnceLock<TempDir> = OnceLock::new();

    fn ensure_isolated_home() {
        let dir = TEST_HOME.get_or_init(|| {
            #[cfg(target_os = "macos")]
            let dir = TempDir::new_in("/tmp").unwrap();
            #[cfg(not(target_os = "macos"))]
            let dir = TempDir::new().unwrap();
            std::env::set_var("HOME", dir.path());
            std::env::set_var("TMPDIR", dir.path());
            dir
        });
        std::env::set_var("HOME", dir.path());
        std::env::set_var("TMPDIR", dir.path());
    }

    fn clean_env() -> EnvConfig {
        let mut env = EnvConfig::from_env();
        env.encrypt_tcp = false;
        env.heartbeat_enabled = false;
        env.cmd_record = false;
        env
    }

    async fn test_server() -> Arc<HdcServer> {
        ensure_isolated_home();
        let srv = HdcServer::bind("127.0.0.1:0", RuntimeConfig::default(), clean_env())
            .await
            .unwrap();
        srv.set_usb_autoscan(false);
        srv
    }

    async fn read_session_frame(stream: &mut TcpStream) -> Option<SessionFrame> {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            if let Ok(Some((frame, consumed))) = SessionFrame::try_decode(&buf) {
                buf.drain(..consumed);
                return Some(frame);
            }
            match stream.read(&mut tmp).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
    }

    async fn start_mock_daemon(emgmsg: &str) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let emgmsg = emgmsg.to_string();
        let task = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            loop {
                let Some(frame) = read_session_frame(&mut sock).await else {
                    break;
                };
                if frame.channel_id == 0 && frame.command == HdcCommand::KernelHandshake as u16 {
                    let mut tlv = StringTlvMap::new();
                    tlv.append(TAG_DEVNAME, "mock-dev");
                    if !emgmsg.is_empty() {
                        tlv.append(TAG_EMGMSG, &emgmsg);
                    }
                    let hs = SessionHandShake {
                        banner: HANDSHAKE_MESSAGE.to_string(),
                        auth_type: AuthType::Ok as u8,
                        session_id: 1,
                        connect_key: String::new(),
                        buf: tlv.encode(),
                        version: "Ver: 3.0.0b".to_string(),
                    };
                    let reply = SessionFrame {
                        channel_id: 0,
                        command: HdcCommand::KernelHandshake as u16,
                        payload: hs.encode_to_vec(),
                    };
                    if sock.write_all(&reply.encode()).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            }
        });
        (addr, task)
    }

    async fn open_channel(addr: &str, key: &str) -> TcpStream {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let banner = read_channel_frame(&mut stream).await.unwrap().unwrap();
        let srv_hs = ChannelHandShake::decode(&banner).unwrap();
        let mut hs = ChannelHandShake::from_client_checked(srv_hs.banner, key, false).unwrap();
        hs.version = srv_hs.version;
        stream
            .write_all(&encode_channel_frame(&hs.encode_checked().unwrap()))
            .await
            .unwrap();
        stream.flush().await.unwrap();
        stream
    }

    async fn send_command(stream: &mut TcpStream, command: &str) {
        let mut bytes = command.as_bytes().to_vec();
        bytes.push(0);
        stream
            .write_all(&encode_channel_frame(&bytes))
            .await
            .unwrap();
        stream.flush().await.unwrap();
    }

    async fn read_until_eof(stream: &mut TcpStream) -> String {
        let mut out = Vec::new();
        while let Ok(Some(bytes)) = read_channel_frame(stream).await {
            out.extend_from_slice(&bytes);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    async fn channel_command(addr: &str, key: &str, command: &str) -> String {
        let mut stream = open_channel(addr, key).await;
        send_command(&mut stream, command).await;
        read_until_eof(&mut stream).await
    }

    async fn one_frame(stream: &mut TcpStream) -> Option<String> {
        match tokio::time::timeout(Duration::from_secs(2), read_channel_frame(stream)).await {
            Ok(Ok(Some(bytes))) => Some(String::from_utf8_lossy(&bytes).into_owned()),
            _ => None,
        }
    }

    async fn start_serving(srv: &Arc<HdcServer>) -> (String, tokio::task::JoinHandle<()>) {
        let addr = srv.listen_connect_string();
        let run = Arc::clone(srv);
        let task = tokio::spawn(async move {
            let _ = run.serve().await;
        });
        (addr, task)
    }

    #[tokio::test]
    async fn emgmsg_blocks_forwarding_and_closes_channel() {
        let (d_key, d_task) = start_mock_daemon("device unauthorized").await;
        let srv = test_server().await;
        let handle = srv.connect_tcp_target(&d_key).await.unwrap();
        let outcome = handle.wait_handshake(Duration::from_secs(5)).await;
        assert!(
            matches!(
                outcome,
                HandshakeOutcome::Connected | HandshakeOutcome::Unauthorized(_)
            ),
            "outcome={outcome:?}"
        );
        let (addr, serve_task) = start_serving(&srv).await;

        let out = channel_command(&addr, &d_key, "shell").await;
        assert!(out.contains("[Fail]device unauthorized"), "out={out:?}");

        srv.shutdown();
        serve_task.abort();
        d_task.abort();
    }

    #[tokio::test]
    async fn unbound_channel_uses_local_default_and_explicit_bogus_key_fails() {
        let srv = test_server().await;
        let (addr, serve_task) = start_serving(&srv).await;
        let need_key = "ExecuteCommand need connect-key? please confirm a device by help info";
        for cmd in [
            "file send /tmp/a /data/local/tmp/b",
            "install /tmp/x.hap",
            "shell",
            "target boot",
        ] {
            let out = channel_command(&addr, "", cmd).await;
            assert!(out.contains(need_key), "cmd={cmd} out={out:?}");
        }
        let out = channel_command(&addr, CMDSTR_CONNECT_ANY, "install /tmp/x.hap").await;
        assert!(out.contains(need_key), "out={out:?}");

        let out = channel_command(&addr, "bogus-key", "shell").await;
        assert!(
            out.contains("Not match target founded, check connect-key please"),
            "out={out:?}"
        );

        let out = channel_command(&addr, "", "list targets -v").await;
        assert_eq!(out, "[Empty]\r\n");

        srv.shutdown();
        serve_task.abort();
    }

    #[tokio::test]
    async fn keepalive_channel_survives_parse_errors_and_multiple_commands() {
        let srv = test_server().await;
        let (addr, serve_task) = start_serving(&srv).await;
        let mut stream = open_channel(&addr, "").await;

        send_command(&mut stream, "alive").await;
        send_command(&mut stream, "definitely-not-a-command").await;
        let first = one_frame(&mut stream).await.expect("parse error echo");
        assert!(first.contains("[Fail]"), "first={first:?}");

        send_command(&mut stream, "list targets").await;
        let second = one_frame(&mut stream).await.expect("second command echo");
        assert_eq!(second, "[Empty]\r\n");

        srv.shutdown();
        serve_task.abort();
    }

    #[tokio::test]
    async fn duplicate_host_permit_is_rejected_and_invalid_removes_stale() {
        let srv = test_server().await;
        srv.register_host_permit(
            1,
            10,
            HdcCommand::FileInit as u16,
            b"recv -cwd /tmp remote /tmp/first",
        );
        let first = srv.permits.lock().unwrap().get(&1).cloned().unwrap();
        assert_eq!(first.session_id, 10);

        srv.register_host_permit(
            1,
            20,
            HdcCommand::FileInit as u16,
            b"recv -cwd /tmp remote /tmp/second",
        );
        let still = srv.permits.lock().unwrap().get(&1).cloned().unwrap();
        assert_eq!(still.session_id, first.session_id);
        assert_eq!(still.target, first.target);

        srv.register_host_permit(1, 20, HdcCommand::FileInit as u16, b"recv");
        assert!(srv.permits.lock().unwrap().get(&1).is_none());

        srv.shutdown();
    }

    #[tokio::test]
    async fn tconn_and_checkdevice_error_paths_match_upstream() {
        let srv = test_server().await;
        let (addr, serve_task) = start_serving(&srv).await;

        let out = channel_command(&addr, "", "tconn").await;
        assert!(out.contains("[Fail]CreateConnect failed"), "out={out:?}");

        let out = channel_command(&addr, "", "tconn foo bar").await;
        assert!(out.contains("[Fail]No target available"), "out={out:?}");

        let out = channel_command(&addr, "", "tconn 127.0.0.1:1").await;
        assert!(out.contains("[Fail]Connect failed"), "out={out:?}");
        assert!(!out.contains("invalid argument"), "out={out:?}");
        assert!(!out.contains("os error"), "out={out:?}");

        let out = channel_command(&addr, "", "checkdevice bogus").await;
        assert!(out.contains("[Fail]CreateConnect failed"), "out={out:?}");

        srv.shutdown();
        serve_task.abort();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn uds_server_and_client_roundtrip() {
        ensure_isolated_home();
        #[cfg(target_os = "macos")]
        let tmp = TempDir::new_in("/tmp").unwrap();
        #[cfg(not(target_os = "macos"))]
        let tmp = TempDir::new().unwrap();
        let sock = tmp.path().join("hdc_server.sock");
        std::env::set_var(ENV_UDS_PATH_OVERRIDE, &sock);

        let srv = HdcServer::bind(UDS_STR, RuntimeConfig::default(), clean_env())
            .await
            .unwrap();
        srv.set_usb_autoscan(false);
        let run = Arc::clone(&srv);
        let task = tokio::spawn(async move {
            let _ = run.serve().await;
        });

        let out = crate::client::HdcChannelClient::execute_command(
            UDS_STR,
            None,
            "checkserver",
            crate::client::ChannelExecOptions::default(),
        )
        .await
        .unwrap();
        assert!(
            out.contains(&format!(
                "Client version:{}, server version:{}",
                get_version(),
                get_version()
            )),
            "out={out:?}"
        );

        srv.shutdown();
        task.abort();
        std::env::remove_var(ENV_UDS_PATH_OVERRIDE);
    }
}
