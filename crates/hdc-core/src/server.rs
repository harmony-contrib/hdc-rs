//! HDC host background/foreground server engine (`HdcServer`), managing client channels,
//! daemon target registry, port-forward registry, `HostReceivePermit` validation, and
//! USB/UART/TCP session lifecycles.

use crate::config::{hdc_tmp_dir, parse_listen_host_port, EnvConfig, RuntimeConfig};
use crate::crypto::{load_or_generate_session_keypair, SessionKeyPair};
use crate::logging::ServerCmdLogger;
use crate::session::{
    spawn_host_session, ChannelPacket, DaemonMeta, HandshakeOutcome, HdcSessionHandle,
    HostPermitChecker, SessionConfig,
};
use crate::subserver::{parse_command_param, SubserverRegistry, SubserverStatus};
use crate::tasks::format_echo_line;
use crate::tasks::split_command_to_args;
use crate::tasks::transfer::resolve_relative;
use crate::translate::string_to_format_command;
use crate::transport::tcp::{discover_lan_daemons, TcpSessionTransport};
use crate::transport::uart::UartLinkTransport;
use crate::transport::usb::NusbSessionTransport;
use crate::transport::SessionTransport;
use crate::{HdcError, Result};
use hdc_proto::constants::*;
use hdc_proto::enums::{ConnStatus, ConnType, HdcCommand, MessageLevel};
use hdc_proto::headers::{
    decode_channel_cmd_payload, encode_channel_cmd_payload, encode_channel_frame,
    ChannelHandShake,
};
use hdc_proto::serial_struct::{SerialStruct, TransferConfig};
use rand::Rng;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

#[derive(Debug, Clone)]
struct HostReceivePermit {
    session_id: u32,
    target: String,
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
        if command == HdcCommand::FileCheck as u16 {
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
    listener: Mutex<Option<TcpListener>>,
    bound_addr: SocketAddr,
    runtime: RuntimeConfig,
    env: EnvConfig,
    keypair: SessionKeyPair,
    cmd_logger: Arc<ServerCmdLogger>,
    daemons: Arc<RwLock<BTreeMap<String, DaemonEntry>>>,
    forwards: Arc<RwLock<BTreeMap<String, ForwardRule>>>,
    permits: Arc<Mutex<HashMap<u32, HostReceivePermit>>>,
    subservers: Arc<SubserverRegistry>,
    next_channel_id: AtomicU32,
    usb_rescan_blocked: Mutex<Vec<String>>,
    last_error: Mutex<Option<String>>,
    shutdown_tx: watch::Sender<bool>,
}

impl HdcServer {
    /// Binds a TCP server listener matching `listen_str` (e.g. `"::ffff:127.0.0.1:8710"` or `"127.0.0.1:0"`).
    pub async fn bind(listen_str: &str, runtime: RuntimeConfig, env: EnvConfig) -> Result<Arc<Self>> {
        let (host, port) = parse_listen_host_port(listen_str).ok_or_else(|| {
            HdcError::InvalidArgument(format!("invalid server listen address: {listen_str}"))
        })?;
        let listener = bind_server_listener(&host, port).await?;
        let bound_addr = listener.local_addr()?;
        let keypair = load_or_generate_session_keypair(None)?;
        let cmd_logger = Arc::new(ServerCmdLogger::new(env.cmd_record, &hdc_tmp_dir()));
        let (shutdown_tx, _) = watch::channel(false);

        Ok(Arc::new(Self {
            listener: Mutex::new(Some(listener)),
            bound_addr,
            runtime,
            env,
            keypair,
            cmd_logger,
            daemons: Arc::new(RwLock::new(BTreeMap::new())),
            forwards: Arc::new(RwLock::new(BTreeMap::new())),
            permits: Arc::new(Mutex::new(HashMap::new())),
            subservers: Arc::new(SubserverRegistry::new()),
            next_channel_id: AtomicU32::new(1),
            usb_rescan_blocked: Mutex::new(Vec::new()),
            last_error: Mutex::new(None),
            shutdown_tx,
        }))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.bound_addr
    }

    pub fn listen_connect_string(&self) -> String {
        format!("{}:{}", self.bound_addr.ip(), self.bound_addr.port())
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
    }

    /// Runs the server accept loop until [`HdcServer::shutdown`] is invoked.
    pub async fn serve(self: &Arc<Self>) -> Result<()> {
        let listener = self
            .listener
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| HdcError::CommandFailed("server already serving".to_string()))?;
        let mut shut_rx = self.shutdown_tx.subscribe();
        loop {
            tokio::select! {
                _ = shut_rx.changed() => break,
                res = listener.accept() => {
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
        }
        Ok(())
    }

    /// Attaches an already-constructed `SessionTransport` (e.g. `MockUsbTransport`, `NusbSessionTransport`,
    /// or `UartLinkTransport`) and begins its session handshake.
    pub fn attach_transport(
        self: &Arc<Self>,
        connect_key: String,
        usb_mount_point: Option<String>,
        transport: Box<dyn SessionTransport>,
    ) -> HdcSessionHandle {
        let conn_type = transport.conn_type();
        let daemons_cb = Arc::clone(&self.daemons);
        let forwards_cb = Arc::clone(&self.forwards);
        let permits_cb = Arc::clone(&self.permits);
        let on_disconnect = Arc::new(move |sid: u32, key: String| {
            if let Ok(mut map) = daemons_cb.write() {
                if let Some(entry) = map.get_mut(&key) {
                    if entry
                        .session
                        .as_ref()
                        .is_some_and(|s| s.session_id == sid)
                    {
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

        let session_cfg = SessionConfig {
            env: self.env.clone(),
            runtime: self.runtime.clone(),
            keypair: Some(self.keypair.clone()),
            permit_checker: Some(Arc::new(ServerPermitChecker {
                permits: Arc::clone(&self.permits),
            })),
            on_disconnect: Some(on_disconnect),
        };

        let handle = spawn_host_session(connect_key.clone(), transport, session_cfg);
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

    /// Initiates a TCP connection to `<ip>:<port>` and runs daemon handshake.
    pub async fn connect_tcp_target(self: &Arc<Self>, key: &str) -> Result<HdcSessionHandle> {
        let transport = TcpSessionTransport::connect(key).await?;
        Ok(self.attach_transport(key.to_string(), None, Box::new(transport)))
    }

    /// Scans USB interfaces via `nusb` (excluding reconnecting/explicitly skipped mount points).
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
            let session_id: u32 = rand::thread_rng().gen_range(1..u32::MAX);
            if let Ok(tp) =
                NusbSessionTransport::open_and_reset(&dev_info, &summary, session_id).await
            {
                self.attach_transport(key, Some(summary.usb_mount_point), Box::new(tp));
                attached += 1;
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

    async fn handle_client_stream(self: &Arc<Self>, mut stream: TcpStream) -> Result<()> {
        let _ = stream.set_nodelay(true);
        let channel_id = self.alloc_channel_id();

        let srv_hs =
            ChannelHandShake::from_server(channel_id, true, cfg!(target_os = "linux")).encode();
        stream.write_all(&encode_channel_frame(&srv_hs)).await?;
        stream.flush().await?;

        let Some(cli_hs_bytes) = read_channel_frame(&mut stream).await? else {
            return Ok(());
        };
        let cli_hs = ChannelHandShake::decode(&cli_hs_bytes)?;
        if !cli_hs.is_valid_banner() {
            return Ok(());
        }
        let is_wait_tag = cli_hs.is_wait_tag();
        let initial_key = cli_hs.connect_key();

        let Some(first_cmd_bytes) = read_channel_frame(&mut stream).await? else {
            return Ok(());
        };
        let cmd_str = String::from_utf8_lossy(&first_cmd_bytes)
            .trim_end_matches('\0')
            .to_string();
        let (mut fmt_cmd, immediate_err) = string_to_format_command(&first_cmd_bytes);
        if fmt_cmd.b_jump_do {
            if !immediate_err.is_empty() {
                let is_ok = cmd_str.starts_with(CMDSTR_SOFTWARE_HELP)
                    || cmd_str == CMDSTR_SOFTWARE_VERSION
                    || cmd_str == "flash";
                if is_ok && immediate_err.ends_with('\n') {
                    let _ = stream
                        .write_all(&encode_channel_frame(immediate_err.as_bytes()))
                        .await;
                } else {
                    let level = if is_ok {
                        MessageLevel::Ok
                    } else {
                        MessageLevel::Fail
                    };
                    let msg = format_echo_line(level, immediate_err.trim_end());
                    let _ = stream.write_all(&encode_channel_frame(msg.as_bytes())).await;
                }
                let _ = stream.flush().await;
            }
            return Ok(());
        }

        // Check if this command operates locally on server without needing an active session
        let is_local_only = initial_key.is_empty()
            || fmt_cmd.cmd_flag == HdcCommand::ForwardRemove as u16
            || fmt_cmd.cmd_flag == HdcCommand::SpawnSub as u16
            || fmt_cmd.cmd_flag == HdcCommand::ServiceStart as u16
            || fmt_cmd.cmd_flag == HdcCommand::ServerKill as u16
            || (fmt_cmd.cmd_flag == HdcCommand::WaitFor as u16 && is_wait_tag);

        if is_local_only {
            self.cmd_logger.record(0, &cmd_str);
            self.execute_local_command(channel_id, &initial_key, &fmt_cmd, &mut stream)
                .await?;
            return Ok(());
        }

        // Resolve "any" or explicit connect_key to an alive connected session
        let session = match self.find_alive_session(&initial_key) {
            Ok(s) => s,
            Err(err_msg) => {
                let line = format_echo_line(MessageLevel::Fail, &err_msg);
                let _ = stream.write_all(&encode_channel_frame(line.as_bytes())).await;
                return Ok(());
            }
        };

        self.cmd_logger.record(session.session_id, &cmd_str);

        if !self.command_matches_daemon_feature(fmt_cmd.cmd_flag, &session) {
            let line = format_echo_line(MessageLevel::Fail, "[E002105] Unsupport command");
            let _ = stream.write_all(&encode_channel_frame(line.as_bytes())).await;
            return Ok(());
        }

        let is_remote_file_or_app = (fmt_cmd.cmd_flag == HdcCommand::FileInit as u16
            || fmt_cmd.cmd_flag == HdcCommand::AppInit as u16)
            && strip_remote_token(&mut fmt_cmd.parameters);

        if fmt_cmd.cmd_flag == HdcCommand::FileInit as u16
            || fmt_cmd.cmd_flag == HdcCommand::ForwardInit as u16
        {
            self.register_host_permit(channel_id, session.session_id, fmt_cmd.cmd_flag, &fmt_cmd.parameters);
        }

        let is_passthrough = is_remote_file_or_app;
        let is_stable = false;
        let mut sess_rx = session.register_channel(
            channel_id,
            is_passthrough,
            is_stable,
            self.runtime.forward_listen_ip.clone(),
        )?;

        // Decide whether command executes on Daemon, locally as Server host task, or in Remote Client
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
                        let pkt =
                            encode_channel_cmd_payload(fmt_cmd.cmd_flag, rest.as_bytes());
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
                    let _ = session.send_frame(
                        channel_id,
                        HdcCommand::UnityBugreportInit as u16,
                        Vec::new(),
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
                let line =
                    format_echo_line(MessageLevel::Fail, "[E002106] Failed to communicate with daemon");
                let _ = stream.write_all(&encode_channel_frame(line.as_bytes())).await;
                session.unregister_channel(channel_id, false);
                return Ok(());
            }
        }

        // Bidirectional proxy loop between TCP client channel and HdcSession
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
        }
        let _ = stream.shutdown().await;
        Ok(())
    }

    async fn execute_local_command(
        self: &Arc<Self>,
        _channel_id: u32,
        connect_key: &str,
        fmt_cmd: &crate::translate::FormatCommand,
        stream: &mut TcpStream,
    ) -> Result<()> {
        match HdcCommand::try_from_u16(fmt_cmd.cmd_flag) {
            Some(HdcCommand::CheckServer) => {
                let ver = get_version();
                let payload = encode_channel_cmd_payload(HdcCommand::CheckServer as u16, ver.as_bytes());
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
                let found = discover_lan_daemons(Duration::from_millis(800))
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
                    match self.connect_and_wait_target(&key).await {
                        Ok(_) => send_echo(stream, MessageLevel::Ok, "Connect OK").await,
                        Err(e) => {
                            send_echo(
                                stream,
                                MessageLevel::Fail,
                                &format!("Connect failed\r\n{e}"),
                            )
                            .await;
                        }
                    }
                }
            }
            Some(HdcCommand::CheckDevice) => {
                let key = fmt_cmd.parameters_str().trim_end_matches('\0').to_string();
                match self.connect_and_wait_target(&key).await {
                    Ok(meta) => {
                        let ver = if meta.version.is_empty() {
                            get_version()
                        } else {
                            meta.version
                        };
                        self.remove_daemon_session(&key);
                        send_echo(stream, MessageLevel::Ok, &ver).await;
                    }
                    Err(e) => {
                        send_echo(
                            stream,
                            MessageLevel::Fail,
                            &format!("Connect failed\r\n{e}"),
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
                    send_echo(
                        stream,
                        MessageLevel::Fail,
                        "Usage: reconnect <target-key>",
                    )
                    .await;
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
                            send_echo(
                                stream,
                                MessageLevel::Ok,
                                &format!("Reconnecting {key} ..."),
                            )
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
                    Some(k) => match self.connect_and_wait_target(&k).await {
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
                    } else if let Ok(formatted) =
                        crate::config::format_server_listen_string(&listen)
                    {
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

    async fn connect_and_wait_target(self: &Arc<Self>, key: &str) -> Result<DaemonMeta> {
        let already = self
            .daemons
            .read()
            .unwrap()
            .get(key)
            .and_then(|e| e.session.clone());
        let handle = if let Some(h) = already {
            h
        } else if key.starts_with("uart:") || key.starts_with("COM") || key.starts_with("/dev/") {
            #[cfg(unix)]
            {
                let port_path = key.strip_prefix("uart:").unwrap_or(key);
                let file = crate::transport::uart::open_os_serial(port_path, UART_DEFAULT_BAUD)?;
                let sid: u32 = rand::thread_rng().gen_range(1..u32::MAX);
                let tp = UartLinkTransport::new(file, sid);
                self.attach_transport(key.to_string(), None, Box::new(tp))
            }
            #[cfg(not(unix))]
            {
                return Err(HdcError::Uart(
                    "OS serial connect unsupported on this platform".to_string(),
                ));
            }
        } else {
            self.connect_tcp_target(key).await?
        };

        match handle.wait_handshake(Duration::from_secs(6)).await {
            HandshakeOutcome::Connected | HandshakeOutcome::Unauthorized(_) => Ok(handle.meta()),
            HandshakeOutcome::Failed(reason) => Err(HdcError::ConnectionFailed(reason)),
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

    fn find_alive_session(&self, connect_key: &str) -> std::result::Result<HdcSessionHandle, String> {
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
        if args.is_empty() {
            return;
        }
        if cmd_flag == HdcCommand::FileInit as u16 && args[0] == "recv" {
            if let Some(target) = parse_recv_permit_target(&args) {
                self.permits.lock().unwrap().insert(
                    channel_id,
                    HostReceivePermit { session_id, target },
                );
            }
        } else if cmd_flag == HdcCommand::ForwardInit as u16
            && (args[0] == "fport" || args[0] == "rport")
            && args.len() >= 3
        {
            self.permits.lock().unwrap().insert(
                channel_id,
                HostReceivePermit {
                    session_id,
                    target: args[2].clone(),
                },
            );
        }
    }
}

/// Spawns a detached background server process (`<exe> -m -s <listen_str>`).
pub fn pullup_server(listen_str: &str, log_level: u8) -> Result<()> {
    let exe = std::env::current_exe()?;
    Command::new(exe)
        .args(["-l", &log_level.to_string(), "-s", listen_str, "-m"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    std::thread::sleep(Duration::from_millis(300));
    Ok(())
}

async fn send_echo(s: &mut TcpStream, level: MessageLevel, msg: &str) {
    let line = format_echo_line(level, msg);
    let _ = s.write_all(&encode_channel_frame(line.as_bytes())).await;
    let _ = s.flush().await;
}

/// Reads one 4-byte BE length-prefixed channel frame from TCP stream.
pub async fn read_channel_frame(stream: &mut TcpStream) -> Result<Option<Vec<u8>>> {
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
    !path.contains('\0')
        && path
            .split(['/', '\\'])
            .all(|seg| seg != "..")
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
