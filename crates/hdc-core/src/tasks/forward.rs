//! Shared asynchronous port forwarding engine (`fport` / `rport`) supporting
//! `tcp:`, `localabstract:`, `localreserved:`, `localfilesystem:`, `dev:`, `jdwp:`, and `ark:`.
//!
//! Matches upstream `HdcForwardBase` (`src/common/forward.cpp`) wire framing:
//! - Every `CMD_FORWARD_*` task message is prefixed with a 4-byte big-endian `ctx_id`.
//! - `CMD_FORWARD_CHECK` and `CMD_FORWARD_ACTIVE_SLAVE` embed 8 zero reserve bytes between
//!   `ctx_id` and the NUL-terminated remote node specification.
//! - `CMD_FORWARD_CHECK_RESULT` replies with `[ctx_id BE (4B), 0x00]` on success.

use super::{split_command_to_args, TaskContext};
use hdc_proto::constants::{BUF_SIZE_DEFAULT16, BUF_SIZE_SMALL, MAX_IP_PORT};
use hdc_proto::enums::{HdcCommand, MessageLevel};
use hdc_proto::error_codes::check_path_traversal;
use rand::Rng;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};

const FORWARD_PARAM_RESERVE_BYTES: usize = 8;
const RESERVED_SOCKET_DIR: &str = "/dev/socket";
const FILESYSTEM_SOCKET_DIR: &str = "/tmp";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ForwardNode {
    Tcp(u16),
    LocalAbstract(String),
    LocalReserved(PathBuf),
    LocalFilesystem(PathBuf),
    Device(PathBuf),
    Jdwp(u32),
    Ark(String),
}

pub fn parse_node_info(raw: &str) -> std::result::Result<ForwardNode, String> {
    let trimmed = raw.trim_end_matches('\0');
    let Some((scheme, arg)) = trimmed.split_once(':') else {
        return Err("Forward parament failed".to_string());
    };
    if scheme.is_empty() || arg.is_empty() {
        return Err("Forward parament failed".to_string());
    }
    match scheme {
        "tcp" => {
            // `CheckNodeInfo` (`forward.cpp:332-362`): the textual port is at most the width of
            // `MAX_IP_PORT` and is parsed with `atoi` (non-digits stop the parse).
            if arg.len() > MAX_IP_PORT.to_string().len() {
                return Err("Forward parament failed".to_string());
            }
            let port = atoi_prefix(arg).unwrap_or(0);
            if port <= 0 || port > i64::from(MAX_IP_PORT) {
                return Err("Forward parament failed".to_string());
            }
            Ok(ForwardNode::Tcp(port as u16))
        }
        "localabstract" => Ok(ForwardNode::LocalAbstract(arg.to_string())),
        "localreserved" => {
            if !check_path_traversal(arg) {
                return Err("Invalid path: path traversal not allowed".to_string());
            }
            Ok(ForwardNode::LocalReserved(
                PathBuf::from(RESERVED_SOCKET_DIR).join(arg.trim_start_matches('/')),
            ))
        }
        "localfilesystem" => {
            if !check_path_traversal(arg) {
                return Err("Invalid path: path traversal not allowed".to_string());
            }
            Ok(ForwardNode::LocalFilesystem(
                PathBuf::from(FILESYSTEM_SOCKET_DIR).join(arg.trim_start_matches('/')),
            ))
        }
        "dev" => {
            if !check_path_traversal(arg) {
                return Err("Invalid path: path traversal not allowed".to_string());
            }
            Ok(ForwardNode::Device(PathBuf::from(arg)))
        }
        "jdwp" => Ok(ForwardNode::Jdwp(atoi_prefix(arg).unwrap_or(0) as u32)),
        "ark" => Ok(ForwardNode::Ark(arg.to_string())),
        // `DetechForwardType` returns false and `lastError` stays empty, so the caller prints
        // the generic "Forward parament failed".
        _ => Err("Forward parament failed".to_string()),
    }
}

/// C++ `atoi` semantics: parse an optional sign and leading decimal digits, else 0.
pub fn atoi_prefix(s: &str) -> Option<i64> {
    let bytes = s.as_bytes();
    let mut idx = 0usize;
    let mut sign = 1i64;
    if bytes.first() == Some(&b'-') {
        sign = -1;
        idx = 1;
    } else if bytes.first() == Some(&b'+') {
        idx = 1;
    }
    let start = idx;
    let mut value = 0i64;
    while idx < bytes.len() && bytes[idx].is_ascii_digit() {
        value = value
            .saturating_mul(10)
            .saturating_add((bytes[idx] - b'0') as i64);
        idx += 1;
    }
    if idx == start {
        None
    } else {
        Some(sign * value)
    }
}

pub type HookFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[cfg(unix)]
pub type PlatformUnixStream = tokio::net::UnixStream;
#[cfg(not(unix))]
pub type PlatformUnixStream = tokio::io::DuplexStream;

/// Optional platform hook implemented by `hdc-daemon` to attach `jdwp:<pid>` and
/// `ark:<pid>@<tid>@<Debugger>` debug sockets via `SCM_RIGHTS`.
pub trait ForwardPlatformHook: Send + Sync {
    /// Connects/passes an fd to a JDWP target PID (`jdwp:<pid>`), returning a stream if established.
    fn setup_jdwp<'a>(
        &'a self,
        _pid: u32,
        _check_only: bool,
    ) -> HookFuture<'a, std::result::Result<Option<PlatformUnixStream>, String>> {
        Box::pin(async { Err("jdwp forward unsupported on host".to_string()) })
    }

    /// Connects/passes an fd to an Ark debugger target (`ark:<spec>`).
    fn setup_ark<'a>(
        &'a self,
        _spec: &'a str,
        _check_only: bool,
    ) -> HookFuture<'a, std::result::Result<Option<PlatformUnixStream>, String>> {
        Box::pin(async { Err("ark forward unsupported on host".to_string()) })
    }
}

pub struct DefaultHostForwardHook;
impl ForwardPlatformHook for DefaultHostForwardHook {}

struct PendingMasterConn {
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
    activate_tx: Option<oneshot::Sender<()>>,
}

struct ActiveSlaveConn {
    writer_tx: mpsc::UnboundedSender<Vec<u8>>,
}

pub struct ForwardTask {
    ctx: TaskContext,
    hook: Arc<dyn ForwardPlatformHook>,
    listen_ctx_id: Option<u32>,
    task_command: String,
    master_conns: Arc<Mutex<HashMap<u32, PendingMasterConn>>>,
    slave_conns: Arc<Mutex<HashMap<u32, ActiveSlaveConn>>>,
    pending_ark: Arc<Mutex<HashMap<u32, PlatformUnixStream>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl Drop for ForwardTask {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl ForwardTask {
    pub fn new(ctx: TaskContext) -> Self {
        Self::with_hook(ctx, Arc::new(DefaultHostForwardHook))
    }

    pub fn with_hook(ctx: TaskContext, hook: Arc<dyn ForwardPlatformHook>) -> Self {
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
        let args = split_command_to_args(raw_cmd);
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
        // `forward.cpp:721-723`: each argv token must fit in BUF_SIZE_SMALL.
        if local_str.len() > BUF_SIZE_SMALL || remote_str.len() > BUF_SIZE_SMALL {
            self.ctx.echo(MessageLevel::Fail, "Forward parament failed");
            self.ctx.finish();
            return false;
        }

        let local_node = match parse_node_info(local_str) {
            Ok(n) => n,
            Err(e) => {
                self.ctx.echo(MessageLevel::Fail, e);
                self.ctx.finish();
                return false;
            }
        };
        if let Err(e) = parse_node_info(remote_str) {
            self.ctx.echo(MessageLevel::Fail, e);
            self.ctx.finish();
            return false;
        }

        let listen_id: u32 = rand::thread_rng().gen_range(1..u32::MAX);
        self.listen_ctx_id = Some(listen_id);
        self.task_command = format!("{local_str} {remote_str}");

        if let Err(err) = self
            .spawn_master_listener(local_node, local_str, remote_str.to_string())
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

    async fn spawn_master_listener(
        &self,
        local_node: ForwardNode,
        local_spec: &str,
        remote_spec: String,
    ) -> std::result::Result<(), String> {
        let master_conns = Arc::clone(&self.master_conns);
        let ctx = self.ctx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        match local_node {
            ForwardNode::Tcp(port) => {
                // Upstream binds the configured `-e` address and does **not** silently retarget
                // to loopback (`forward.cpp:444-486`).
                let listener = bind_tcp_listener(&ctx.forward_listen_ip, port)
                    .await
                    .map_err(|_| format!("TCP Port listen failed at {local_spec}"))?;
                tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            res = listener.accept() => {
                                let Ok((stream, _)) = res else { break; };
                                let _ = stream.set_nodelay(true);
                                register_accepted_stream(
                                    stream,
                                    &remote_spec,
                                    &master_conns,
                                    &ctx,
                                    shutdown_rx.clone(),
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
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = shutdown_rx.changed() => break,
                                res = listener.accept() => {
                                    let Ok((stream, _)) = res else { break; };
                                    register_accepted_stream(
                                        stream,
                                        &remote_spec,
                                        &master_conns,
                                        &ctx,
                                        shutdown_rx.clone(),
                                    );
                                }
                            }
                        }
                        let _ = std::fs::remove_file(&path);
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
                // Host `fport localabstract:<name> tcp:...`: upstream initialises a pipe and
                // binds it when it is the master (`forward.cpp:616-651`). On Linux this is an
                // abstract-namespace socket.
                #[cfg(target_os = "linux")]
                {
                    use std::os::linux::net::SocketAddrExt;
                    use std::os::unix::net::{
                        SocketAddr as StdUnixAddr, UnixListener as StdUnixListener,
                    };
                    let addr = StdUnixAddr::from_abstract_name(name.as_bytes())
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    let std_listener = StdUnixListener::bind_addr(&addr)
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    std_listener
                        .set_nonblocking(true)
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    let listener = tokio::net::UnixListener::from_std(std_listener)
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = shutdown_rx.changed() => break,
                                res = listener.accept() => {
                                    let Ok((stream, _)) = res else { break; };
                                    register_accepted_stream(
                                        stream,
                                        &remote_spec,
                                        &master_conns,
                                        &ctx,
                                        shutdown_rx.clone(),
                                    );
                                }
                            }
                        }
                    });
                    Ok(())
                }
                #[cfg(all(unix, not(target_os = "linux")))]
                {
                    // Upstream uses `uv_pipe_bind(name)`, which creates a filesystem socket at
                    // the literal name on non-Linux Unix hosts.
                    let path = PathBuf::from(&name);
                    let _ = std::fs::remove_file(&path);
                    let listener = tokio::net::UnixListener::bind(&path)
                        .map_err(|_| "Unix pipe bind failed".to_string())?;
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = shutdown_rx.changed() => break,
                                res = listener.accept() => {
                                    let Ok((stream, _)) = res else { break; };
                                    register_accepted_stream(
                                        stream,
                                        &remote_spec,
                                        &master_conns,
                                        &ctx,
                                        shutdown_rx.clone(),
                                    );
                                }
                            }
                        }
                        let _ = std::fs::remove_file(&path);
                    });
                    Ok(())
                }
                #[cfg(not(unix))]
                {
                    let _ = (name, remote_spec);
                    Err("Unix pipe bind failed".to_string())
                }
            }
            // Host-side jdwp/ark/device masters are unsupported upstream
            // (`forward.h:68-75` returns false), surfacing as `Forward parament failed`.
            ForwardNode::Jdwp(_) | ForwardNode::Ark(_) | ForwardNode::Device(_) => {
                Err("Forward parament failed".to_string())
            }
        }
    }

    fn handle_check_result(&mut self, payload: &[u8]) -> bool {
        // `forward.cpp:1004-1010`: payload must be longer than the 4-byte ctx id.
        if payload.len() <= 4 {
            return false;
        }
        let ok = payload[4] != 0;
        self.ctx.echo(
            if ok {
                MessageLevel::Ok
            } else {
                MessageLevel::Fail
            },
            format!("Forwardport result:{}", if ok { "OK" } else { "Failed" }),
        );
        if !ok {
            // `CommandForwardCheckResult` frees the context and the command layer reports the
            // generic failure before the task ends.
            self.ctx.echo(MessageLevel::Fail, "Forward parament failed");
            self.stop();
            self.ctx.finish();
            return false;
        }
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
                    self.ctx.finish();
                }
                return !check_only;
            }
        };

        if check_only {
            if let ForwardNode::Ark(ref spec) = node {
                match self.hook.setup_ark(spec, true).await {
                    Ok(Some(stream)) => {
                        if let Ok(mut pending) = self.pending_ark.lock() {
                            pending.insert(ctx_id, stream);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        // `SetupArkPoint` reports the failed check before returning.
                        self.send_check_result(ctx_id, false);
                        self.ctx.echo(MessageLevel::Fail, e);
                        self.send_free_context(ctx_id);
                        self.ctx.finish();
                        return false;
                    }
                }
            } else if let ForwardNode::Device(ref dev_path) = node {
                if !dev_path.exists() {
                    self.send_check_result(ctx_id, false);
                    self.ctx.echo(
                        MessageLevel::Fail,
                        format!("Device not found: {}", dev_path.display()),
                    );
                    self.send_free_context(ctx_id);
                    self.ctx.finish();
                    return false;
                }
            }
            self.send_check_result(ctx_id, true);
            return true;
        }

        // Active slave connection
        match node {
            ForwardNode::Tcp(port) => {
                let addr = SocketAddr::from(([127, 0, 0, 1], port));
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        let _ = stream.set_nodelay(true);
                        self.start_slave_stream(ctx_id, stream);
                    }
                    Err(e) => {
                        log::debug!("forward tcp connect 127.0.0.1:{port} failed: {e}");
                        self.send_free_context(ctx_id);
                    }
                }
            }
            ForwardNode::LocalReserved(path) | ForwardNode::LocalFilesystem(path) => {
                #[cfg(unix)]
                match tokio::net::UnixStream::connect(&path).await {
                    Ok(stream) => self.start_slave_stream(ctx_id, stream),
                    Err(e) => {
                        log::debug!("forward unix connect {} failed: {e}", path.display());
                        self.send_free_context(ctx_id);
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = path;
                    self.send_free_context(ctx_id);
                }
            }
            ForwardNode::LocalAbstract(name) => {
                #[cfg(target_os = "linux")]
                match connect_linux_abstract(&name).await {
                    Ok(stream) => self.start_slave_stream(ctx_id, stream),
                    Err(e) => {
                        log::debug!("forward abstract {name} failed: {e}");
                        self.send_free_context(ctx_id);
                    }
                }
                #[cfg(all(unix, not(target_os = "linux")))]
                match tokio::net::UnixStream::connect(PathBuf::from(&name)).await {
                    Ok(stream) => self.start_slave_stream(ctx_id, stream),
                    Err(e) => {
                        log::debug!("forward abstract {name} failed: {e}");
                        self.send_free_context(ctx_id);
                    }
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

    fn start_slave_stream<S>(&self, ctx_id: u32, stream: S)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        if let Ok(mut map) = self.slave_conns.lock() {
            map.insert(ctx_id, ActiveSlaveConn { writer_tx });
        }
        self.ctx.send_peer(
            HdcCommand::ForwardActiveMaster as u16,
            ctx_id.to_be_bytes().to_vec(),
        );

        let (mut rd, mut wr) = tokio::io::split(stream);
        let ctx_w = self.ctx.clone();
        let slave_conns_w = Arc::clone(&self.slave_conns);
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
            if let Ok(mut m) = slave_conns_w.lock() {
                m.remove(&ctx_id);
            }
            ctx_w.send_peer(
                HdcCommand::ForwardFreeContext as u16,
                ctx_id.to_be_bytes().to_vec(),
            );
        });

        let ctx_r = self.ctx.clone();
        let slave_conns_r = Arc::clone(&self.slave_conns);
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
            if let Ok(mut m) = slave_conns_r.lock() {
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

    fn send_check_result(&self, ctx_id: u32, ok: bool) {
        let mut reply = Vec::with_capacity(5);
        reply.extend_from_slice(&ctx_id.to_be_bytes());
        reply.push(u8::from(ok));
        self.ctx
            .send_peer(HdcCommand::ForwardCheckResult as u16, reply);
    }

    fn send_free_context(&self, ctx_id: u32) {
        self.ctx.send_peer(
            HdcCommand::ForwardFreeContext as u16,
            ctx_id.to_be_bytes().to_vec(),
        );
    }
}

fn register_accepted_stream<S>(
    stream: S,
    remote_spec: &str,
    master_conns: &Arc<Mutex<HashMap<u32, PendingMasterConn>>>,
    ctx: &TaskContext,
    shutdown_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let ctx_id: u32 = rand::thread_rng().gen_range(1..u32::MAX);
    let (writer_tx, mut writer_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (activate_tx, activate_rx) = oneshot::channel::<()>();

    if let Ok(mut map) = master_conns.lock() {
        map.insert(
            ctx_id,
            PendingMasterConn {
                writer_tx,
                activate_tx: Some(activate_tx),
            },
        );
    }

    let mut active_slave =
        Vec::with_capacity(4 + FORWARD_PARAM_RESERVE_BYTES + remote_spec.len() + 1);
    active_slave.extend_from_slice(&ctx_id.to_be_bytes());
    active_slave.extend_from_slice(&[0u8; FORWARD_PARAM_RESERVE_BYTES]);
    active_slave.extend_from_slice(remote_spec.as_bytes());
    active_slave.push(0);
    ctx.send_peer(HdcCommand::ForwardActiveSlave as u16, active_slave);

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
        let ready = tokio::select! {
            _ = shut_r.changed() => false,
            res = activate_rx => res.is_ok(),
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

async fn bind_tcp_listener(listen_ip: &str, port: u16) -> std::result::Result<TcpListener, String> {
    // Only the upstream IPv4-mapped IPv6 form is rewritten; any other address is bound exactly
    // as configured (no silent loopback retarget).
    let cleaned = listen_ip.strip_prefix("::ffff:").unwrap_or(listen_ip);
    let ip = cleaned
        .parse::<IpAddr>()
        .map_err(|_| format!("TCP Port listen failed at {listen_ip}"))?;
    TcpListener::bind(SocketAddr::new(ip, port))
        .await
        .map_err(|_| format!("TCP Port listen failed at tcp:{port}"))
}

#[cfg(target_os = "linux")]
async fn connect_linux_abstract(name: &str) -> std::io::Result<tokio::net::UnixStream> {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr as StdUnixAddr, UnixStream as StdUnixStream};
    let addr = StdUnixAddr::from_abstract_name(name.as_bytes())?;
    let std_stream = StdUnixStream::connect_addr(&addr)?;
    std_stream.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(std_stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::TaskEvent;

    #[test]
    fn node_parsing_preserves_reserved_vs_filesystem() {
        assert_eq!(
            parse_node_info("localfilesystem:my_sock").unwrap(),
            ForwardNode::LocalFilesystem(PathBuf::from("/tmp/my_sock"))
        );
        assert_eq!(
            parse_node_info("localreserved:my_sock").unwrap(),
            ForwardNode::LocalReserved(PathBuf::from("/dev/socket/my_sock"))
        );
        assert!(parse_node_info("localfilesystem:../escape").is_err());
        assert!(parse_node_info("tcp:0").is_err());
        assert!(parse_node_info("tcp:65536").is_err());
        assert!(parse_node_info("tcp:123456").is_err());
        assert!(parse_node_info("ohos:1").is_err());
        assert_eq!(parse_node_info("tcp:8080").unwrap(), ForwardNode::Tcp(8080));
        // C++ `atoi` stops at the first non-digit.
        assert_eq!(
            parse_node_info("tcp:8080x").unwrap(),
            ForwardNode::Tcp(8080)
        );
        assert_eq!(
            parse_node_info("ark:123@1@Debugger").unwrap(),
            ForwardNode::Ark("123@1@Debugger".to_string())
        );
    }

    #[test]
    fn atoi_prefix_matches_c_semantics() {
        assert_eq!(atoi_prefix("8080"), Some(8080));
        assert_eq!(atoi_prefix("8080abc"), Some(8080));
        assert_eq!(atoi_prefix("-12"), Some(-12));
        assert_eq!(atoi_prefix("abc"), None);
        assert_eq!(atoi_prefix(""), None);
    }

    #[tokio::test]
    async fn host_and_daemon_tasks_pump_tcp_forward_data() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::mpsc;

        // Echo target.
        let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let (mut r, mut w) = s.split();
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                });
            }
        });

        // Reserve a free local listener port.
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen_port = probe.local_addr().unwrap().port();
        drop(probe);

        let (htx, mut hrx) = mpsc::unbounded_channel();
        let mut hctx = TaskContext::host_default(1, 1, false, htx);
        hctx.forward_listen_ip = "127.0.0.1".to_string();
        let mut host = ForwardTask::new(hctx);

        let (dtx, mut drx) = mpsc::unbounded_channel();
        let mut dctx = TaskContext::host_default(2, 1, false, dtx);
        dctx.is_daemon = true;
        let mut daemon = ForwardTask::new(dctx);

        let cmd = format!("tcp:{listen_port} tcp:{echo_port}");
        assert!(
            host.command_dispatch(HdcCommand::ForwardInit as u16, cmd.as_bytes())
                .await
        );

        let check = next_send_peer(&mut hrx, HdcCommand::ForwardCheck).await;
        assert!(
            daemon
                .command_dispatch(HdcCommand::ForwardCheck as u16, &check)
                .await
        );
        let verdict = next_send_peer(&mut drx, HdcCommand::ForwardCheckResult).await;
        assert_eq!(verdict[4], 1, "check result must report success");
        assert!(
            host.command_dispatch(HdcCommand::ForwardCheckResult as u16, &verdict)
                .await
        );

        let mut tcp = TcpStream::connect(("127.0.0.1", listen_port))
            .await
            .unwrap();
        tcp.write_all(b"ping").await.unwrap();

        let mut got = Vec::new();
        let mut buf = [0u8; 16];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            tokio::select! {
                res = tcp.read(&mut buf) => {
                    let n = res.unwrap();
                    got.extend_from_slice(&buf[..n]);
                    if got.len() >= 4 { break; }
                }
                Some(ev) = hrx.recv() => {
                    if let TaskEvent::SendPeer { command, payload } = ev {
                        let _ = daemon.command_dispatch(command, &payload).await;
                    }
                }
                Some(ev) = drx.recv() => {
                    if let TaskEvent::SendPeer { command, payload } = ev {
                        let _ = host.command_dispatch(command, &payload).await;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => panic!("forward data did not flow"),
            }
        }
        assert_eq!(&got[..4], b"ping");
    }

    async fn next_send_peer(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<TaskEvent>,
        expected: HdcCommand,
    ) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("timed out waiting for SendPeer")
                .expect("task channel closed");
            if let TaskEvent::SendPeer { command, payload } = ev {
                if command == expected as u16 {
                    return payload;
                }
            }
        }
    }
}
