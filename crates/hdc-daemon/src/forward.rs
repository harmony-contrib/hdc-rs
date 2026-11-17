//! Daemon port-forwarding task (`HdcDaemonForward` in `src/daemon/daemon_forward.cpp`).
//!
//! Implements the daemon half of upstream `HdcForwardBase` (`src/common/forward.cpp`):
//! - master listener for `tcp:`, `localreserved:`, `localfilesystem:`, `localabstract:`
//! - direct master points for `dev:`, `jdwp:<pid>`, `ark:<pid>@<tid>@<debugger>`
//! - slave checks (`jdwp`/`ark` validate the registered pid) and active connections
//! - `CMD_FORWARD_CHECK_RESULT` always reports `Forwardport result:OK` and sends
//!   `CMD_FORWARD_SUCCESS` (upstream casts the payload *pointer* to bool, not the byte).

use crate::jdwp::JdwpRegistry;
use hdc_core::tasks::forward::{
    parse_node_info, ForwardNode, ForwardPlatformHook, HookFuture, PlatformUnixStream,
};
use hdc_core::tasks::TaskContext;
use hdc_proto::constants::BUF_SIZE_DEFAULT16;
use hdc_proto::enums::{HdcCommand, MessageLevel};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

const FORWARD_PARAM_RESERVE_BYTES: usize = 8;

pub struct DaemonForwardHook {
    // Only the Unix JDWP/Ark fd-passing paths read this; construction is shared.
    #[cfg_attr(not(unix), allow(dead_code))]
    jdwp: Arc<JdwpRegistry>,
}

impl DaemonForwardHook {
    pub fn new(jdwp: Arc<JdwpRegistry>) -> Self {
        Self { jdwp }
    }
}

impl ForwardPlatformHook for DaemonForwardHook {
    fn setup_jdwp<'a>(
        &'a self,
        pid: u32,
        check_only: bool,
    ) -> HookFuture<'a, Result<Option<PlatformUnixStream>, String>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                if !self.jdwp.contains(pid) {
                    // Upstream leaves `lastError` empty for a failed jdwp check, so
                    // the generic forward failure string is reported.
                    return Err("Forward parament failed".to_string());
                }
                if check_only {
                    return Ok(None);
                }
                self.jdwp.open_debugger_stream(pid, b"!").map(Some)
            }
            #[cfg(not(unix))]
            {
                let _ = (pid, check_only);
                Err("jdwp forwarding requires unix".to_string())
            }
        })
    }

    fn setup_ark<'a>(
        &'a self,
        spec: &'a str,
        check_only: bool,
    ) -> HookFuture<'a, Result<Option<PlatformUnixStream>, String>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let Some(pid_str) = spec.split('@').next() else {
                    return Err(format!("ark:{spec} parameter invalid"));
                };
                if !spec.contains('@') {
                    return Err(format!("ark:{spec} parameter invalid"));
                }
                let Ok(pid) = pid_str.parse::<u32>() else {
                    return Err(format!("ark:{spec} pid invalid"));
                };
                if !self.jdwp.contains(pid) {
                    return Err(format!("ark:{spec} pid invalid"));
                }
                if check_only {
                    return Ok(None);
                }
                let marker = format!("ark:{spec}");
                self.jdwp
                    .open_debugger_stream(pid, marker.as_bytes())
                    .map(Some)
            }
            #[cfg(not(unix))]
            {
                let _ = (spec, check_only);
                Err("ark forwarding requires unix".to_string())
            }
        })
    }
}

struct PendingConn {
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    activate_tx: Option<oneshot::Sender<()>>,
}

struct ActiveConn {
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
}

pub struct DaemonForwardTask {
    ctx: TaskContext,
    hook: Arc<dyn ForwardPlatformHook>,
    listen_ctx_id: Option<u32>,
    task_command: String,
    master_conns: Arc<Mutex<HashMap<u32, PendingConn>>>,
    slave_conns: Arc<Mutex<HashMap<u32, ActiveConn>>>,
    pending_ark: Arc<Mutex<HashMap<u32, PlatformUnixStream>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for DaemonForwardTask {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl DaemonForwardTask {
    pub fn new(ctx: TaskContext, hook: Arc<dyn ForwardPlatformHook>) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            ctx,
            hook,
            listen_ctx_id: None,
            task_command: String::new(),
            master_conns: Arc::new(Mutex::new(HashMap::new())),
            slave_conns: Arc::new(Mutex::new(HashMap::new())),
            pending_ark: Arc::new(Mutex::new(HashMap::new())),
            shutdown_tx,
        }
    }

    pub fn stop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Ok(mut m) = self.master_conns.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.slave_conns.lock() {
            m.clear();
        }
        if let Ok(mut m) = self.pending_ark.lock() {
            m.clear();
        }
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        let Some(cmd) = HdcCommand::try_from_u16(command) else {
            return false;
        };
        match cmd {
            HdcCommand::ForwardInit => {
                let s = String::from_utf8_lossy(payload)
                    .trim_end_matches('\0')
                    .to_string();
                self.begin_forward(&s).await
            }
            HdcCommand::ForwardCheck => self.slave_connect(payload, true).await,
            HdcCommand::ForwardActiveSlave => self.slave_connect(payload, false).await,
            HdcCommand::ForwardCheckResult => self.handle_check_result(payload),
            HdcCommand::ForwardActiveMaster => self.handle_active_master(payload),
            HdcCommand::ForwardData => self.handle_forward_data(payload),
            HdcCommand::ForwardFreeContext => self.handle_free_context(payload),
            _ => false,
        }
    }

    async fn begin_forward(&mut self, raw_cmd: &str) -> bool {
        let args = hdc_core::tasks::split_command_to_args(raw_cmd);
        let nodes: Vec<&str> = if args.first().is_some_and(|a| a == "fport" || a == "rport") {
            args[1..].iter().map(String::as_str).collect()
        } else {
            args.iter().map(String::as_str).collect()
        };
        if nodes.len() < 2 {
            self.ctx.echo(MessageLevel::Fail, "Forward parament failed");
            self.ctx.finish();
            return false;
        }
        let local_str = nodes[0];
        let remote_str = nodes[1];

        let local_node = match parse_node_info(local_str) {
            Ok(n) => n,
            Err(_) => {
                self.ctx.echo(MessageLevel::Fail, "Forward parament failed");
                self.ctx.finish();
                return false;
            }
        };
        if parse_node_info(remote_str).is_err() {
            self.ctx.echo(MessageLevel::Fail, "Forward parament failed");
            self.ctx.finish();
            return false;
        }

        let listen_id: u32 = rand::random::<u32>().max(1);
        self.listen_ctx_id = Some(listen_id);
        self.task_command = format!("{local_str} {remote_str}");

        if let Err(err) = self
            .setup_local_master(local_node, remote_str.to_string(), listen_id)
            .await
        {
            self.ctx.echo(MessageLevel::Fail, err);
            self.ctx.finish();
            return false;
        }

        let mut check_payload =
            Vec::with_capacity(4 + FORWARD_PARAM_RESERVE_BYTES + remote_str.len() + 1);
        check_payload.extend_from_slice(&listen_id.to_be_bytes());
        check_payload.extend_from_slice(&[0u8; FORWARD_PARAM_RESERVE_BYTES]);
        check_payload.extend_from_slice(remote_str.as_bytes());
        check_payload.push(0);
        self.ctx
            .send_peer(HdcCommand::ForwardCheck as u16, check_payload);
        true
    }

    async fn setup_local_master(
        &self,
        local_node: ForwardNode,
        remote_spec: String,
        ctx_id: u32,
    ) -> Result<(), String> {
        match local_node {
            ForwardNode::Tcp(port) => {
                let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port)))
                    .await
                    .map_err(|_| format!("TCP Port listen failed at tcp:{port}"))?;
                let master_conns = Arc::clone(&self.master_conns);
                let ctx = self.ctx.clone();
                let mut shutdown = self.shutdown_tx.subscribe();
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shutdown.changed() => break,
                            res = listener.accept() => {
                                let Ok((stream, _)) = res else { break; };
                                let _ = stream.set_nodelay(true);
                                let rx = shutdown.clone();
                                register_accepted_stream(
                                    AcceptedStream::Tcp(stream),
                                    &remote_spec,
                                    &master_conns,
                                    &ctx,
                                    rx,
                                );
                            }
                        }
                    }
                });
                Ok(())
            }
            ForwardNode::LocalReserved(path) | ForwardNode::LocalFilesystem(path) => {
                #[cfg(unix)]
                {
                    let _ = std::fs::remove_file(&path);
                    if let Some(parent) = path.parent() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                    let listener = tokio::net::UnixListener::bind(&path)
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    let cleanup = path.clone();
                    let master_conns = Arc::clone(&self.master_conns);
                    let ctx = self.ctx.clone();
                    let mut shutdown = self.shutdown_tx.subscribe();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = shutdown.changed() => break,
                                res = listener.accept() => {
                                    let Ok((stream, _)) = res else { break; };
                                    let rx = shutdown.clone();
                                    register_accepted_stream(
                                        AcceptedStream::Unix(stream),
                                        &remote_spec,
                                        &master_conns,
                                        &ctx,
                                        rx,
                                    );
                                }
                            }
                        }
                        let _ = std::fs::remove_file(cleanup);
                    });
                    Ok(())
                }
                #[cfg(not(unix))]
                {
                    let _ = (path, remote_spec);
                    Err("Unix pipe bind failed".to_string())
                }
            }
            ForwardNode::LocalAbstract(name) => {
                #[cfg(unix)]
                {
                    let listener = bind_abstract_listener(&name)
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    let master_conns = Arc::clone(&self.master_conns);
                    let ctx = self.ctx.clone();
                    let mut shutdown = self.shutdown_tx.subscribe();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = shutdown.changed() => break,
                                res = listener.accept() => {
                                    let Ok((stream, _)) = res else { break; };
                                    let rx = shutdown.clone();
                                    register_accepted_stream(
                                        AcceptedStream::Unix(stream),
                                        &remote_spec,
                                        &master_conns,
                                        &ctx,
                                        rx,
                                    );
                                }
                            }
                        }
                    });
                    Ok(())
                }
                #[cfg(not(unix))]
                {
                    let _ = (name, remote_spec);
                    Err("Unix pipe bind failed".to_string())
                }
            }
            ForwardNode::Device(path) => {
                let resolved = std::fs::canonicalize(&path)
                    .map_err(|_| "Invalid path : failed to resolve path".to_string())?;
                let _meta = std::fs::metadata(&resolved)
                    .map_err(|_| "Invalid path : stat failed or not a device file".to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::FileTypeExt;
                    if !(_meta.file_type().is_char_device() || _meta.file_type().is_block_device())
                    {
                        return Err("Invalid path : stat failed or not a device file".to_string());
                    }
                }
                let file = tokio::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&resolved)
                    .await
                    .map_err(|_| "Open unix-dev failed".to_string())?;
                self.register_direct_stream(ctx_id, file);
                Ok(())
            }
            ForwardNode::Jdwp(pid) => {
                let stream = self
                    .hook
                    .setup_jdwp(pid, false)
                    .await?
                    .ok_or_else(|| "Forward parament failed".to_string())?;
                self.register_direct_stream(ctx_id, stream);
                Ok(())
            }
            ForwardNode::Ark(spec) => {
                let stream = self
                    .hook
                    .setup_ark(&spec, false)
                    .await?
                    .ok_or_else(|| "Forward parament failed".to_string())?;
                self.register_direct_stream(ctx_id, stream);
                Ok(())
            }
        }
    }

    fn register_direct_stream<S>(&self, ctx_id: u32, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        register_stream(
            stream,
            ctx_id,
            true,
            None,
            &self.master_conns,
            &self.ctx,
            self.shutdown_tx.subscribe(),
        );
    }

    fn handle_check_result(&mut self, payload: &[u8]) -> bool {
        if payload.len() < 4 {
            return false;
        }
        // Parity note (`forward.cpp:986-1002`): upstream evaluates
        // `bool bCheck = static_cast<bool>(payload);` on the *pointer* passed to
        // `CommandForwardCheckResult`, not `*payload`, so `bCheck` is always true.
        // The peer's boolean byte is therefore ignored and success is always reported.
        self.ctx.echo(MessageLevel::Ok, "Forwardport result:OK");
        let dir = if self.ctx.is_daemon { '0' } else { '1' };
        let info = format!("{dir}|{}\0", self.task_command).into_bytes();
        self.ctx
            .server_command(HdcCommand::ForwardSuccess as u16, info);
        true
    }

    async fn slave_connect(&mut self, payload: &[u8], check_only: bool) -> bool {
        if payload.len() <= 4 + FORWARD_PARAM_RESERVE_BYTES {
            self.ctx
                .echo(MessageLevel::Fail, "Illegal forward payloadSize");
            self.ctx.finish();
            return false;
        }
        let ctx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let raw_node = &payload[4 + FORWARD_PARAM_RESERVE_BYTES..];
        let node_end = raw_node
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(raw_node.len());
        let node_str = String::from_utf8_lossy(&raw_node[..node_end]).into_owned();

        let node = match parse_node_info(&node_str) {
            Ok(n) => n,
            Err(e) => {
                self.ctx.echo(MessageLevel::Fail, e);
                self.send_free_context(ctx_id);
                if check_only {
                    self.send_check_result(ctx_id, false);
                    self.ctx.finish();
                }
                return !check_only;
            }
        };

        if check_only {
            let ok = match node {
                ForwardNode::Jdwp(pid) => self.hook.setup_jdwp(pid, true).await.is_ok(),
                ForwardNode::Ark(ref spec) => match self.hook.setup_ark(spec, true).await {
                    Ok(_) => true,
                    Err(e) => {
                        self.ctx.echo(MessageLevel::Fail, e);
                        false
                    }
                },
                ForwardNode::Device(ref path) => path.exists(),
                _ => true,
            };
            self.send_check_result(ctx_id, ok);
            return true;
        }

        match node {
            ForwardNode::Tcp(port) => {
                match TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], port))).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        self.start_slave_stream(ctx_id, stream);
                    }
                    Err(_) => self.send_free_context(ctx_id),
                }
            }
            ForwardNode::LocalReserved(path) | ForwardNode::LocalFilesystem(path) => {
                #[cfg(unix)]
                match tokio::net::UnixStream::connect(&path).await {
                    Ok(stream) => self.start_slave_stream(ctx_id, stream),
                    Err(_) => self.send_free_context(ctx_id),
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    self.send_free_context(ctx_id);
                }
            }
            ForwardNode::LocalAbstract(name) => {
                #[cfg(unix)]
                match connect_abstract(&name).await {
                    Ok(stream) => self.start_slave_stream(ctx_id, stream),
                    Err(_) => self.send_free_context(ctx_id),
                }
                #[cfg(not(unix))]
                {
                    let _ = name;
                    self.send_free_context(ctx_id);
                }
            }
            ForwardNode::Jdwp(pid) => match self.hook.setup_jdwp(pid, false).await {
                Ok(Some(stream)) => self.start_slave_stream(ctx_id, stream),
                _ => self.send_free_context(ctx_id),
            },
            ForwardNode::Ark(spec) => {
                let cached = self
                    .pending_ark
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&ctx_id));
                if let Some(stream) = cached {
                    self.start_slave_stream(ctx_id, stream);
                } else {
                    match self.hook.setup_ark(&spec, false).await {
                        Ok(Some(stream)) => self.start_slave_stream(ctx_id, stream),
                        _ => self.send_free_context(ctx_id),
                    }
                }
            }
            ForwardNode::Device(path) => {
                match tokio::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&path)
                    .await
                {
                    Ok(file) => self.start_slave_stream(ctx_id, file),
                    Err(_) => self.send_free_context(ctx_id),
                }
            }
        }
        true
    }

    fn send_check_result(&self, ctx_id: u32, ok: bool) {
        let mut reply = ctx_id.to_be_bytes().to_vec();
        reply.push(u8::from(ok));
        self.ctx
            .send_peer(HdcCommand::ForwardCheckResult as u16, reply);
    }

    fn start_slave_stream<S>(&self, ctx_id: u32, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        if let Ok(mut map) = self.slave_conns.lock() {
            map.insert(ctx_id, ActiveConn { writer_tx });
        }
        self.ctx.send_peer(
            HdcCommand::ForwardActiveMaster as u16,
            ctx_id.to_be_bytes().to_vec(),
        );

        let (mut rd, mut wr) = tokio::io::split(stream);
        let ctx_w = self.ctx.clone();
        let conns_w = Arc::clone(&self.slave_conns);
        let mut shutdown_w = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown_w.changed() => break,
                    pkt = writer_rx.recv() => {
                        let Some(data) = pkt else { break; };
                        if wr.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = wr.shutdown().await;
            if let Ok(mut m) = conns_w.lock() {
                m.remove(&ctx_id);
            }
            ctx_w.send_peer(
                HdcCommand::ForwardFreeContext as u16,
                ctx_id.to_be_bytes().to_vec(),
            );
        });

        let ctx_r = self.ctx.clone();
        let conns_r = Arc::clone(&self.slave_conns);
        let mut shutdown_r = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut buf = vec![0u8; BUF_SIZE_DEFAULT16];
            loop {
                let n = tokio::select! {
                    _ = shutdown_r.changed() => break,
                    res = rd.read(&mut buf) => match res {
                        Ok(n) => n,
                        Err(_) => break,
                    }
                };
                if n == 0 {
                    break;
                }
                let mut pkt = Vec::with_capacity(4 + n);
                pkt.extend_from_slice(&ctx_id.to_be_bytes());
                pkt.extend_from_slice(&buf[..n]);
                ctx_r.send_peer(HdcCommand::ForwardData as u16, pkt);
            }
            if let Ok(mut m) = conns_r.lock() {
                m.remove(&ctx_id);
            }
            ctx_r.send_peer(
                HdcCommand::ForwardFreeContext as u16,
                ctx_id.to_be_bytes().to_vec(),
            );
        });
    }

    fn handle_active_master(&mut self, payload: &[u8]) -> bool {
        if payload.len() < 4 {
            return true;
        }
        let ctx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if let Ok(mut map) = self.master_conns.lock() {
            if let Some(conn) = map.get_mut(&ctx_id) {
                if let Some(tx) = conn.activate_tx.take() {
                    let _ = tx.send(());
                }
            }
        }
        true
    }

    fn handle_forward_data(&mut self, payload: &[u8]) -> bool {
        if payload.len() <= 4 {
            return true;
        }
        let ctx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let data = payload[4..].to_vec();
        let mut delivered = false;
        if let Ok(map) = self.master_conns.lock() {
            if let Some(conn) = map.get(&ctx_id) {
                let _ = conn.writer_tx.send(data.clone());
                delivered = true;
            }
        }
        if !delivered {
            if let Ok(map) = self.slave_conns.lock() {
                if let Some(conn) = map.get(&ctx_id) {
                    let _ = conn.writer_tx.send(data);
                }
            }
        }
        true
    }

    fn handle_free_context(&mut self, payload: &[u8]) -> bool {
        if payload.len() < 4 {
            return true;
        }
        let ctx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
        if self.listen_ctx_id == Some(ctx_id) {
            self.stop();
            self.ctx.finish();
            return false;
        }
        if let Ok(mut m) = self.master_conns.lock() {
            m.remove(&ctx_id);
        }
        if let Ok(mut m) = self.slave_conns.lock() {
            m.remove(&ctx_id);
        }
        true
    }

    fn send_free_context(&self, ctx_id: u32) {
        self.ctx.send_peer(
            HdcCommand::ForwardFreeContext as u16,
            ctx_id.to_be_bytes().to_vec(),
        );
    }
}

pub fn create_daemon_forward_task(ctx: TaskContext, jdwp: Arc<JdwpRegistry>) -> DaemonForwardTask {
    DaemonForwardTask::new(ctx, Arc::new(DaemonForwardHook::new(jdwp)))
}

/// Boxed accepted stream used by the listener accept loop.
enum AcceptedStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

fn register_accepted_stream(
    stream: AcceptedStream,
    remote_spec: &str,
    master_conns: &Arc<Mutex<HashMap<u32, PendingConn>>>,
    ctx: &TaskContext,
    shutdown_rx: watch::Receiver<bool>,
) {
    let ctx_id: u32 = rand::random::<u32>().max(1);
    match stream {
        AcceptedStream::Tcp(stream) => register_stream(
            stream,
            ctx_id,
            false,
            Some(remote_spec),
            master_conns,
            ctx,
            shutdown_rx,
        ),
        #[cfg(unix)]
        AcceptedStream::Unix(stream) => register_stream(
            stream,
            ctx_id,
            false,
            Some(remote_spec),
            master_conns,
            ctx,
            shutdown_rx,
        ),
    }
}

/// Registers a master-side stream. `ready_now` streams (device/JDWP/ARK direct
/// points) start reading immediately; listener connections announce
/// `CMD_FORWARD_ACTIVE_SLAVE` and wait for `CMD_FORWARD_ACTIVE_MASTER`.
///
/// The connection must be inserted into `master_conns` *before* announcing it,
/// otherwise an immediate `ACTIVE_MASTER` reply would be dropped.
fn register_stream<S>(
    stream: S,
    ctx_id: u32,
    ready_now: bool,
    remote_spec: Option<&str>,
    master_conns: &Arc<Mutex<HashMap<u32, PendingConn>>>,
    ctx: &TaskContext,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (activate_tx, activate_rx) = oneshot::channel::<()>();
    let activate_tx = if ready_now {
        let _ = activate_tx.send(());
        None
    } else {
        Some(activate_tx)
    };
    if let Ok(mut map) = master_conns.lock() {
        map.insert(
            ctx_id,
            PendingConn {
                writer_tx,
                activate_tx,
            },
        );
    }

    if let Some(remote_spec) = remote_spec {
        let mut active_slave =
            Vec::with_capacity(4 + FORWARD_PARAM_RESERVE_BYTES + remote_spec.len() + 1);
        active_slave.extend_from_slice(&ctx_id.to_be_bytes());
        active_slave.extend_from_slice(&[0u8; FORWARD_PARAM_RESERVE_BYTES]);
        active_slave.extend_from_slice(remote_spec.as_bytes());
        active_slave.push(0);
        ctx.send_peer(HdcCommand::ForwardActiveSlave as u16, active_slave);
    }

    let (mut rd, mut wr) = tokio::io::split(stream);
    let conns_w = Arc::clone(master_conns);
    let ctx_w = ctx.clone();
    let mut shut_w = shutdown_rx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shut_w.changed() => break,
                pkt = writer_rx.recv() => {
                    let Some(data) = pkt else { break; };
                    if wr.write_all(&data).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = wr.shutdown().await;
        if let Ok(mut m) = conns_w.lock() {
            m.remove(&ctx_id);
        }
        ctx_w.send_peer(
            HdcCommand::ForwardFreeContext as u16,
            ctx_id.to_be_bytes().to_vec(),
        );
    });

    let conns_r = Arc::clone(master_conns);
    let ctx_r = ctx.clone();
    let mut shut_r = shutdown_rx;
    tokio::spawn(async move {
        let ready = if ready_now {
            true
        } else {
            tokio::select! {
                _ = shut_r.changed() => false,
                res = activate_rx => res.is_ok(),
            }
        };
        if ready {
            let mut buf = vec![0u8; BUF_SIZE_DEFAULT16];
            loop {
                let n = tokio::select! {
                    _ = shut_r.changed() => break,
                    res = rd.read(&mut buf) => match res {
                        Ok(n) => n,
                        Err(_) => break,
                    }
                };
                if n == 0 {
                    break;
                }
                let mut pkt = Vec::with_capacity(4 + n);
                pkt.extend_from_slice(&ctx_id.to_be_bytes());
                pkt.extend_from_slice(&buf[..n]);
                ctx_r.send_peer(HdcCommand::ForwardData as u16, pkt);
            }
        }
        if let Ok(mut m) = conns_r.lock() {
            m.remove(&ctx_id);
        }
        ctx_r.send_peer(
            HdcCommand::ForwardFreeContext as u16,
            ctx_id.to_be_bytes().to_vec(),
        );
    });
}

#[cfg(target_os = "linux")]
fn bind_abstract_listener(name: &str) -> std::io::Result<tokio::net::UnixListener> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as StdUnixAddr, UnixListener as StdUnixListener};

    let addr = StdUnixAddr::from_abstract_name(name.as_bytes())?;
    let listener = StdUnixListener::bind_addr(&addr)?;
    listener.set_nonblocking(true)?;
    tokio::net::UnixListener::from_std(listener)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn bind_abstract_listener(name: &str) -> std::io::Result<tokio::net::UnixListener> {
    let path = abstract_fallback_path(name);
    let _ = std::fs::remove_file(&path);
    tokio::net::UnixListener::bind(path)
}

#[cfg(target_os = "linux")]
async fn connect_abstract(name: &str) -> std::io::Result<tokio::net::UnixStream> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as StdUnixAddr, UnixStream as StdUnixStream};

    let addr = StdUnixAddr::from_abstract_name(name.as_bytes())?;
    let stream = StdUnixStream::connect_addr(&addr)?;
    stream.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(stream)
}

#[cfg(all(unix, not(target_os = "linux")))]
async fn connect_abstract(name: &str) -> std::io::Result<tokio::net::UnixStream> {
    tokio::net::UnixStream::connect(abstract_fallback_path(name)).await
}

#[cfg(all(unix, not(target_os = "linux")))]
fn abstract_fallback_path(name: &str) -> std::path::PathBuf {
    let encoded: String = name.bytes().map(|b| format!("{b:02x}")).collect();
    std::env::temp_dir().join(format!("hdc-abstract-{encoded}.sock"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn task_with_events() -> (
        DaemonForwardTask,
        mpsc::UnboundedReceiver<hdc_core::tasks::TaskEvent>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut ctx = TaskContext::host_default(9, 1, false, tx);
        ctx.is_daemon = true;
        let reg = Arc::new(JdwpRegistry::new());
        (create_daemon_forward_task(ctx, reg), rx)
    }

    fn check_result_payload(id: u32, ok: bool) -> Vec<u8> {
        let mut payload = id.to_be_bytes().to_vec();
        payload.push(u8::from(ok));
        payload
    }

    #[tokio::test]
    async fn check_result_true_sends_success_and_echoes_ok() {
        let (mut task, mut rx) = task_with_events();
        task.task_command = "tcp:1234 tcp:5678".to_string();
        assert!(
            task.command_dispatch(
                HdcCommand::ForwardCheckResult as u16,
                &check_result_payload(7, true)
            )
            .await
        );
        let mut echo_ok = false;
        let mut success = None;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                hdc_core::tasks::TaskEvent::Echo { level, msg } => {
                    assert_eq!(level, MessageLevel::Ok);
                    assert_eq!(msg, "Forwardport result:OK");
                    echo_ok = true;
                }
                hdc_core::tasks::TaskEvent::ServerCommand { command, payload } => {
                    success = Some((command, payload));
                }
                _ => {}
            }
        }
        assert!(echo_ok);
        let (command, payload) = success.expect("CMD_FORWARD_SUCCESS");
        assert_eq!(command, HdcCommand::ForwardSuccess as u16);
        assert_eq!(payload, b"0|tcp:1234 tcp:5678\0");
    }

    #[tokio::test]
    async fn check_result_byte_is_ignored_like_upstream_pointer_cast() {
        // Upstream's `static_cast<bool>(payload)` tests the pointer, so a false
        // result byte still reports OK and emits CMD_FORWARD_SUCCESS.
        let (mut task, mut rx) = task_with_events();
        task.task_command = "tcp:1234 tcp:5678".to_string();
        assert!(
            task.command_dispatch(
                HdcCommand::ForwardCheckResult as u16,
                &check_result_payload(7, false)
            )
            .await
        );
        let mut echo_ok = false;
        let mut success = false;
        let mut finished = false;
        while let Ok(ev) = rx.try_recv() {
            match ev {
                hdc_core::tasks::TaskEvent::Echo { level, msg } => {
                    assert_eq!(level, MessageLevel::Ok);
                    assert_eq!(msg, "Forwardport result:OK");
                    echo_ok = true;
                }
                hdc_core::tasks::TaskEvent::ServerCommand { command, .. }
                    if command == HdcCommand::ForwardSuccess as u16 =>
                {
                    success = true;
                }
                hdc_core::tasks::TaskEvent::Finished => finished = true,
                _ => {}
            }
        }
        assert!(echo_ok);
        assert!(success);
        assert!(!finished);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn daemon_forward_hook_passes_scm_rights_fd_for_jdwp_and_ark() {
        use crate::daemon_aux::JdwpProcessRegistrar;
        use std::os::unix::net::UnixStream as StdUnixStream;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let registry = Arc::new(JdwpRegistry::new());
        let (daemon_side, app_side) = StdUnixStream::pair().unwrap();
        registry.register_process(4242, true, "com.example.debug".to_string(), daemon_side);

        let hook = DaemonForwardHook::new(registry.clone());

        assert!(hook.setup_jdwp(4242, true).await.is_ok());
        assert!(hook.setup_ark("4242@1@ArkTS", true).await.is_ok());
        // Check-only validation fails for unknown pids.
        assert!(hook.setup_jdwp(9999, true).await.is_err());
        assert!(hook
            .setup_ark("9999@1@ArkTS", true)
            .await
            .unwrap_err()
            .contains("pid invalid"));
        assert!(hook
            .setup_ark("4242", true)
            .await
            .unwrap_err()
            .contains("parameter invalid"));

        let mut host_jdwp = hook.setup_jdwp(4242, false).await.unwrap().unwrap();
        let (marker, fd) = JdwpProcessRegistrar::recv_debugger_fd(&app_side).unwrap();
        assert_eq!(marker, b"!");
        let app_jdwp_std = StdUnixStream::from(fd);
        app_jdwp_std.set_nonblocking(true).unwrap();
        let mut app_jdwp = tokio::net::UnixStream::from_std(app_jdwp_std).unwrap();

        host_jdwp.write_all(b"JDWP-Handshake").await.unwrap();
        let mut buf = [0u8; 14];
        app_jdwp.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"JDWP-Handshake");

        let mut host_ark = hook
            .setup_ark("4242@7@ArkTS", false)
            .await
            .unwrap()
            .unwrap();
        let (ark_marker, ark_fd) = JdwpProcessRegistrar::recv_debugger_fd(&app_side).unwrap();
        assert_eq!(ark_marker, b"ark:4242@7@ArkTS");
        let app_ark_std = StdUnixStream::from(ark_fd);
        app_ark_std.set_nonblocking(true).unwrap();
        let mut app_ark = tokio::net::UnixStream::from_std(app_ark_std).unwrap();

        app_ark.write_all(b"pong").await.unwrap();
        let mut pong = [0u8; 4];
        host_ark.read_exact(&mut pong).await.unwrap();
        assert_eq!(&pong, b"pong");
    }
}
