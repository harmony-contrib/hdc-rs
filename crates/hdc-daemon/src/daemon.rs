//! Pure-Rust OpenHarmony Device Connector daemon (`HdcDaemon` & `HdcDaemonBuilder`).

use crate::app::DaemonAppTask;
use crate::auth::{AuthStepOutcome, DaemonAuthManager, DaemonAuthState};
use crate::flashd::FlashdTask;
use crate::forward::create_daemon_forward_task;
use crate::jdwp::JdwpRegistry;
use crate::providers::{
    AuthConfirmProvider, BmExecutor, FlashBackend, MemoryFlashBackend, MemoryPropertyStore,
    StaticAuthConfirm, SystemOrSimBmExecutor, SystemPropertyProvider, UserPermit,
};
use crate::shell::ShellTask;
use crate::transports::{serve_udp_discovery_responder, DaemonTcpListener};
use crate::unity::UnityTask;
use hdc_core::crypto::keys::get_hostname;
use hdc_core::tasks::{encode_kernel_echo, TaskContext, TaskEvent};
use hdc_core::transport::SessionTransport;
use hdc_core::Result;
use hdc_proto::constants::*;
use hdc_proto::enums::{AuthType, HdcCommand, MessageLevel};
use hdc_proto::serial_struct::{HeartbeatMsg, SerialStruct};
use hdc_proto::SessionFrame;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::sync::{mpsc, watch};

#[derive(Clone)]
pub struct HdcDaemonConfig {
    pub tcp_bind_addr: Option<SocketAddr>,
    pub udp_discovery_port: Option<u16>,
    pub known_hosts_path: PathBuf,
    pub sandbox_root: PathBuf,
    pub tmp_dir: PathBuf,
    pub jdwp_socket_path: Option<PathBuf>,
    pub force_auth_enable: Option<bool>,
    pub dev_name: Option<String>,
    pub heartbeat_enabled: bool,
}

impl Default for HdcDaemonConfig {
    fn default() -> Self {
        let base_tmp = std::env::temp_dir();
        Self {
            tcp_bind_addr: None,
            udp_discovery_port: None,
            known_hosts_path: base_tmp.join("hdc_daemon_known_hosts"),
            sandbox_root: PathBuf::from(SANDBOX_ROOT_DIR),
            tmp_dir: base_tmp,
            jdwp_socket_path: None,
            force_auth_enable: None,
            dev_name: Some(get_hostname()),
            heartbeat_enabled: true,
        }
    }
}

pub struct HdcDaemonBuilder {
    config: HdcDaemonConfig,
    props: Option<Arc<dyn SystemPropertyProvider>>,
    confirm: Option<Arc<dyn AuthConfirmProvider>>,
    bm: Option<Arc<dyn BmExecutor>>,
    flash: Option<Arc<dyn FlashBackend>>,
    jdwp: Option<Arc<JdwpRegistry>>,
}

impl Default for HdcDaemonBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HdcDaemonBuilder {
    pub fn new() -> Self {
        Self {
            config: HdcDaemonConfig::default(),
            props: None,
            confirm: None,
            bm: None,
            flash: None,
            jdwp: None,
        }
    }

    pub fn tcp_bind_addr(mut self, addr: SocketAddr) -> Self {
        self.config.tcp_bind_addr = Some(addr);
        self
    }

    pub fn udp_discovery_port(mut self, port: u16) -> Self {
        self.config.udp_discovery_port = Some(port);
        self
    }

    pub fn known_hosts_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.known_hosts_path = path.into();
        self
    }

    pub fn sandbox_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.sandbox_root = path.into();
        self
    }

    pub fn tmp_dir(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.tmp_dir = path.into();
        self
    }

    pub fn jdwp_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.config.jdwp_socket_path = Some(path.into());
        self
    }

    pub fn force_auth_enable(mut self, enabled: bool) -> Self {
        self.config.force_auth_enable = Some(enabled);
        self
    }

    pub fn dev_name(mut self, name: impl Into<String>) -> Self {
        self.config.dev_name = Some(name.into());
        self
    }

    pub fn properties(mut self, props: Arc<dyn SystemPropertyProvider>) -> Self {
        self.props = Some(props);
        self
    }

    pub fn auth_confirm(mut self, confirm: Arc<dyn AuthConfirmProvider>) -> Self {
        self.confirm = Some(confirm);
        self
    }

    pub fn bm_executor(mut self, bm: Arc<dyn BmExecutor>) -> Self {
        self.bm = Some(bm);
        self
    }

    pub fn flash_backend(mut self, flash: Arc<dyn FlashBackend>) -> Self {
        self.flash = Some(flash);
        self
    }

    pub fn jdwp_registry(mut self, jdwp: Arc<JdwpRegistry>) -> Self {
        self.jdwp = Some(jdwp);
        self
    }

    pub fn build(self) -> Arc<HdcDaemon> {
        let props = self
            .props
            .unwrap_or_else(|| Arc::new(MemoryPropertyStore::new()));
        let confirm = self
            .confirm
            .unwrap_or_else(|| Arc::new(StaticAuthConfirm::new(UserPermit::AllowOnce)));
        let bm = self
            .bm
            .unwrap_or_else(|| Arc::new(SystemOrSimBmExecutor::simulated()));
        let flash = self
            .flash
            .unwrap_or_else(|| Arc::new(MemoryFlashBackend::default()));
        let jdwp = self.jdwp.unwrap_or_else(|| Arc::new(JdwpRegistry::new()));
        let mut auth = DaemonAuthManager::new(
            Arc::clone(&props),
            confirm,
            self.config.known_hosts_path.clone(),
        );
        auth.force_auth_enable = self.config.force_auth_enable;
        let (shutdown_tx, _) = watch::channel(false);

        Arc::new(HdcDaemon {
            config: self.config,
            props,
            auth: Arc::new(auth),
            bm,
            flash,
            jdwp,
            shutdown_tx,
        })
    }
}

pub struct HdcDaemon {
    pub config: HdcDaemonConfig,
    pub props: Arc<dyn SystemPropertyProvider>,
    pub auth: Arc<DaemonAuthManager>,
    pub bm: Arc<dyn BmExecutor>,
    pub flash: Arc<dyn FlashBackend>,
    pub jdwp: Arc<JdwpRegistry>,
    shutdown_tx: watch::Sender<bool>,
}

impl HdcDaemon {
    pub fn builder() -> HdcDaemonBuilder {
        HdcDaemonBuilder::new()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Starts TCP (+ optional UDP discovery & JDWP listener) and returns bound TCP address.
    pub async fn start_tcp_listener(
        self: &Arc<Self>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let bind_addr = self
            .config
            .tcp_bind_addr
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let listener = DaemonTcpListener::bind(bind_addr).await?;
        let bound = listener.local_addr();

        if let Some(udp_port) = self.config.udp_discovery_port {
            let rx = self.shutdown_tx.subscribe();
            let tcp_port = bound.port();
            tokio::spawn(async move {
                let _ = serve_udp_discovery_responder(udp_port, tcp_port, rx).await;
            });
        }

        #[cfg(unix)]
        if let Some(ref sock_path) = self.config.jdwp_socket_path {
            let reg = Arc::clone(&self.jdwp);
            let p = sock_path.clone();
            let rx = self.shutdown_tx.subscribe();
            tokio::spawn(async move {
                let _ = reg.listen_control(Some(p), rx).await;
            });
        }

        let daemon = Arc::clone(self);
        let mut shut_rx = self.shutdown_tx.subscribe();
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shut_rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((transport, _peer)) = res else { break; };
                        let d = Arc::clone(&daemon);
                        tokio::spawn(async move {
                            let _ = d.serve_transport(transport).await;
                        });
                    }
                }
            }
        });
        Ok((bound, handle))
    }

    /// Accepts a single connected `SessionTransport` (TCP, MockUSB, UART, Bridge) and serves it
    /// until EOF or shutdown.
    pub async fn serve_transport(
        self: &Arc<Self>,
        mut transport: Box<dyn SessionTransport>,
    ) -> Result<()> {
        let conn_type = transport.conn_type();
        let auth_enabled = self.auth.is_auth_enabled();
        let mut auth_state = DaemonAuthState::new(0, conn_type, auth_enabled);
        auth_state.dev_name = self.config.dev_name.clone();

        let (task_ev_tx, mut task_ev_rx) = mpsc::unbounded_channel::<(u32, TaskEvent)>();
        let mut tasks: HashMap<u32, mpsc::UnboundedSender<(u16, Vec<u8>)>> = HashMap::new();
        let mut shut_rx = self.shutdown_tx.subscribe();
        let mut hb_count: u64 = 0;

        loop {
            tokio::select! {
                _ = shut_rx.changed() => break,
                frame_res = transport.recv_frame() => {
                    let frame = match frame_res {
                        Ok(Some(f)) => f,
                        Ok(None) | Err(_) => break,
                    };
                    let cid = frame.channel_id;
                    let cmd = frame.command;
                    let mut payload = frame.payload;

                    if cmd == HdcCommand::KernelHandshake as u16 {
                        match self.auth.handle_handshake(&mut auth_state, cid, &payload).await {
                            AuthStepOutcome::Reply(frames) => {
                                for rf in frames {
                                    if transport.send_frame(&rf).await.is_err() {
                                        return Ok(());
                                    }
                                }
                            }
                            AuthStepOutcome::SendPlainThenEnableTls {
                                plain_frame,
                                tls,
                                encrypted_frames,
                            } => {
                                if transport.send_frame(&plain_frame).await.is_err() {
                                    return Ok(());
                                }
                                transport.enable_tls_server(*tls);
                                tokio::time::sleep(std::time::Duration::from_millis(
                                    SSL_HANDSHAKE_FINISHED_WAIT_MS,
                                ))
                                .await;
                                for ef in encrypted_frames {
                                    if transport.send_frame(&ef).await.is_err() {
                                        return Ok(());
                                    }
                                }
                            }
                            AuthStepOutcome::Reject(_) => break,
                        }
                        continue;
                    }

                    if cmd == HdcCommand::KernelWakeupSlavetask as u16 {
                        continue;
                    }

                    if cmd == HdcCommand::KernelChannelClose as u16 {
                        tasks.remove(&cid);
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
                        continue;
                    }

                    if cmd == HdcCommand::HeartbeatMsg as u16 {
                        if let Ok(hb) = HeartbeatMsg::decode_from(&payload) {
                            hb_count = hb.heartbeat_count;
                        } else {
                            hb_count = hb_count.saturating_add(1);
                        }
                        if auth_state.peer_supports_heartbeat && self.config.heartbeat_enabled {
                            let reply = HeartbeatMsg {
                                heartbeat_count: hb_count,
                                reserved: String::new(),
                            };
                            let _ = transport
                                .send_frame(&SessionFrame {
                                    channel_id: 0,
                                    command: HdcCommand::HeartbeatMsg as u16,
                                    payload: reply.encode_to_vec(),
                                })
                                .await;
                        }
                        continue;
                    }

                    // Auth enforcement (`CheckAuthStatus` in `daemon.cpp:1120`)
                    if auth_state.auth_enabled && auth_state.auth_status != AuthType::Ok {
                        if !auth_state.auth_msg.is_empty() {
                            let _ = transport
                                .send_frame(&SessionFrame {
                                    channel_id: cid,
                                    command: HdcCommand::KernelEcho as u16,
                                    payload: encode_kernel_echo(MessageLevel::Fail, &auth_state.auth_msg),
                                })
                                .await;
                        }
                        let _ = transport
                            .send_frame(&SessionFrame {
                                channel_id: cid,
                                command: HdcCommand::KernelChannelClose as u16,
                                payload: vec![1],
                            })
                            .await;
                        continue;
                    }

                    // Control policy enforcement (`CheckControl` in `daemon.cpp:1072`)
                    if !self.check_control(cmd) {
                        let _ = transport
                            .send_frame(&SessionFrame {
                                channel_id: cid,
                                command: HdcCommand::KernelEcho as u16,
                                payload: encode_kernel_echo(
                                    MessageLevel::Fail,
                                    "debugging is not allowed",
                                ),
                            })
                            .await;
                        let _ = transport
                            .send_frame(&SessionFrame {
                                channel_id: cid,
                                command: HdcCommand::KernelChannelClose as u16,
                                payload: vec![1],
                            })
                            .await;
                        continue;
                    }

                    if let Some(tx) = tasks.get(&cid) {
                        match tx.send((cmd, payload)) {
                            Ok(()) => continue,
                            Err(e) => {
                                payload = e.0 .1;
                                tasks.remove(&cid);
                            }
                        }
                    }

                    if let Some(tx) = self.spawn_daemon_task(cid, auth_state.session_id, cmd, &task_ev_tx) {
                        let _ = tx.send((cmd, payload));
                        tasks.insert(cid, tx);
                    }
                }
                Some((cid, ev)) = task_ev_rx.recv() => {
                    match ev {
                        TaskEvent::SendPeer { command, payload } => {
                            if transport
                                .send_frame(&SessionFrame {
                                    channel_id: cid,
                                    command,
                                    payload,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        TaskEvent::Echo { level, msg } => {
                            if transport
                                .send_frame(&SessionFrame {
                                    channel_id: cid,
                                    command: HdcCommand::KernelEcho as u16,
                                    payload: encode_kernel_echo(level, &msg),
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        TaskEvent::EchoRaw(raw) => {
                            if transport
                                .send_frame(&SessionFrame {
                                    channel_id: cid,
                                    command: HdcCommand::KernelEchoRaw as u16,
                                    payload: raw,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        TaskEvent::ServerCommand { command, payload } => {
                            if transport
                                .send_frame(&SessionFrame {
                                    channel_id: cid,
                                    command,
                                    payload,
                                })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        TaskEvent::Finished => {
                            tasks.remove(&cid);
                            let _ = transport
                                .send_frame(&SessionFrame {
                                    channel_id: cid,
                                    command: HdcCommand::KernelChannelClose as u16,
                                    payload: vec![1],
                                })
                                .await;
                        }
                    }
                }
            }
        }

        tasks.clear();
        Ok(())
    }

    fn check_control(&self, command: u16) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return true;
        };
        let key = match cmd {
            HdcCommand::UnityExecute
            | HdcCommand::UnityExecuteEx
            | HdcCommand::UnityRemount
            | HdcCommand::UnityReboot
            | HdcCommand::UnityRunmode
            | HdcCommand::UnityHilog
            | HdcCommand::UnityRootrun
            | HdcCommand::UnityBugreportInit
            | HdcCommand::JdwpList
            | HdcCommand::JdwpTrack
            | HdcCommand::ShellInit
            | HdcCommand::ShellData => "persist.hdc.control.shell",

            HdcCommand::FileCheck
            | HdcCommand::FileData
            | HdcCommand::FileFinish
            | HdcCommand::FileInit
            | HdcCommand::FileBegin
            | HdcCommand::FileMode
            | HdcCommand::DirMode
            | HdcCommand::AppCheck
            | HdcCommand::AppData
            | HdcCommand::AppUninstall => "persist.hdc.control.file",

            HdcCommand::ForwardInit
            | HdcCommand::ForwardCheck
            | HdcCommand::ForwardActiveMaster
            | HdcCommand::ForwardActiveSlave
            | HdcCommand::ForwardData
            | HdcCommand::ForwardFreeContext
            | HdcCommand::ForwardCheckResult => "persist.hdc.control.fport",

            _ => return true,
        };
        match self.props.get_prop(key) {
            None => true,
            Some(v) => v.is_empty() || v == "true",
        }
    }

    fn spawn_daemon_task(
        self: &Arc<Self>,
        channel_id: u32,
        session_id: u32,
        first_cmd: u16,
        task_ev_tx: &mpsc::UnboundedSender<(u32, TaskEvent)>,
    ) -> Option<mpsc::UnboundedSender<(u16, Vec<u8>)>> {
        let hcmd = HdcCommand::try_from_u16(first_cmd)?;
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<TaskEvent>();
        let fwd_tx = task_ev_tx.clone();
        tokio::spawn(async move {
            while let Some(ev) = ev_rx.recv().await {
                if fwd_tx.send((channel_id, ev)).is_err() {
                    break;
                }
            }
        });

        let mut ctx = TaskContext::host_default(channel_id, session_id, false, ev_tx);
        ctx.is_daemon = true;
        ctx.sandbox_root_dir = self.config.sandbox_root.clone();

        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<(u16, Vec<u8>)>();
        match hcmd {
            HdcCommand::UnityExecute
            | HdcCommand::UnityExecuteEx
            | HdcCommand::UnityRemount
            | HdcCommand::UnityReboot
            | HdcCommand::UnityRunmode
            | HdcCommand::UnityHilog
            | HdcCommand::UnityRootrun
            | HdcCommand::UnityBugreportInit
            | HdcCommand::JdwpList
            | HdcCommand::JdwpTrack => {
                let props = Arc::clone(&self.props);
                let jdwp = Arc::clone(&self.jdwp);
                let sandbox_root = self.config.sandbox_root.clone();
                let mut task = UnityTask::new(ctx, props, jdwp, sandbox_root, None);
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                });
                Some(cmd_tx)
            }
            HdcCommand::ShellInit | HdcCommand::ShellData => {
                let mut task = ShellTask::new(ctx, self.config.sandbox_root.clone());
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                    task.stop();
                });
                Some(cmd_tx)
            }
            HdcCommand::FileInit
            | HdcCommand::FileCheck
            | HdcCommand::FileBegin
            | HdcCommand::FileData
            | HdcCommand::FileFinish
            | HdcCommand::FileMode
            | HdcCommand::DirMode => {
                let mut task = hdc_core::tasks::transfer::TransferTask::new(ctx);
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                    task.stop();
                });
                Some(cmd_tx)
            }
            HdcCommand::AppCheck | HdcCommand::AppData | HdcCommand::AppUninstall => {
                let mut task =
                    DaemonAppTask::new(ctx, Arc::clone(&self.bm), self.config.tmp_dir.clone());
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                });
                Some(cmd_tx)
            }
            HdcCommand::ForwardInit
            | HdcCommand::ForwardCheck
            | HdcCommand::ForwardCheckResult
            | HdcCommand::ForwardActiveMaster
            | HdcCommand::ForwardActiveSlave
            | HdcCommand::ForwardData
            | HdcCommand::ForwardFreeContext => {
                let mut task = create_daemon_forward_task(ctx, Arc::clone(&self.jdwp));
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                    task.stop();
                });
                Some(cmd_tx)
            }
            HdcCommand::FlashdCheck
            | HdcCommand::FlashdData
            | HdcCommand::FlashdErase
            | HdcCommand::FlashdFormat => {
                let mut task = FlashdTask::new(ctx, Arc::clone(&self.flash));
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                });
                Some(cmd_tx)
            }
            _ => None,
        }
    }
}
