//! HDC channel client, remote task executor, hilog parser, and high-level third-party
//! Rust SDK (`HdcClient`, `DirectSession`).

use crate::config::{hdc_tmp_dir, parse_listen_host_port, uds_socket_path, RuntimeConfig};
use crate::crypto::{generate_legacy_keygen_pair, SessionKeyPair};
use crate::instance::{check_server_running, kill_process, pid_file_path_in, ServerLockState};
use crate::server::{pullup_server_with_options, read_channel_frame};
use crate::session::{
    spawn_host_session, ChannelPacket, DaemonMeta, HandshakeOutcome, HdcSessionHandle,
    SessionConfig,
};
use crate::subserver::kill_all_subservers;
use crate::tasks::app::AppTask;
use crate::tasks::shell::{InteractiveOutputPacer, RawTtyGuard};
use crate::tasks::transfer::TransferTask;
use crate::tasks::{TaskContext, TaskEvent};
use crate::translate::{format_shell_options_to_tlv, is_interactive_shell_command};
use crate::transport::tcp::TcpSessionTransport;
use crate::transport::SessionTransport;
use crate::{HdcError, Result};
use hdc_proto::constants::*;
use hdc_proto::enums::{ConnStatus, ConnType, HdcCommand};
use hdc_proto::headers::{
    decode_channel_cmd_payload, encode_channel_cmd_payload, encode_channel_frame, ChannelHandShake,
};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// Transport-agnostic client channel stream (`TcpStream` or Unix domain socket on `-s uds`).
#[derive(Debug)]
pub enum ClientStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Uds(tokio::net::UnixStream),
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Uds(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Uds(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Uds(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Uds(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TransferOptions {
    pub compress_lz4: bool,
    pub update_if_new: bool,
    pub hold_timestamp: bool,
    pub sync_mode: bool,
    pub bundle_name: Option<String>,
}

impl TransferOptions {
    fn format_flags(&self) -> String {
        let mut s = String::new();
        if self.compress_lz4 {
            s.push_str(" -z");
        }
        if self.update_if_new {
            s.push_str(" -sync");
        }
        if self.hold_timestamp {
            s.push_str(" -a");
        }
        if self.sync_mode {
            s.push_str(" -m");
        }
        if let Some(ref b) = self.bundle_name {
            s.push_str(&format!(" -b {b}"));
        }
        s
    }
}

#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    pub replace: bool,
    pub shared: bool,
    pub extra_flags: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UninstallOptions {
    pub shared: bool,
    pub extra_flags: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebootMode {
    Normal,
    Bootloader,
    Recovery,
    Flashd,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetInfo {
    pub connect_key: String,
    pub conn_type: ConnType,
    pub conn_status: ConnStatus,
    pub dev_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardEntry {
    pub connect_key: String,
    pub rule: String,
    pub forward_direction: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ChannelExecOptions {
    pub auto_pullup: bool,
    pub log_level: u8,
    pub stdin_to_tty: bool,
    pub stream_to_stdout: bool,
    pub forward_listen_ip: Option<String>,
}

/// Low-level channel client talking to `HdcServer` over TCP (`ChannelHandShake` + 4B BE frames).
pub struct HdcChannelClient;

/// Upstream prints this line to stderr when the server cannot be reached
/// (`CommandWorker`, `client.cpp:726-737`).
pub const CONNECT_SERVER_FAILED_MSG: &str = "Connect server failed";
/// `PrintConnectionError` prefix (`client.cpp:142-157`).
pub const HDC_SERVER_CONNECTION_FAILED_MSG: &str = "[E002110] HDC server connection failed";
/// `maxWaitRetry = 1200` ticks at `UV_START_REPEAT = 10ms` => ~12s (`client.cpp:728-730`).
pub const SERVER_CONNECT_WAIT: Duration = Duration::from_secs(12);
const SERVER_CONNECT_POLL_MS: u64 = 10;

/// Extracts the raw OS-level reason from a server connect failure, without
/// the duplicated `connection failed: Connect server failed (...)` wrapper.
pub fn server_connect_error_reason(err: &HdcError) -> Option<&str> {
    match err {
        HdcError::ConnectionFailed(reason) => Some(reason.as_str()),
        _ => None,
    }
}

/// `ListTargetsAll`: `list targets -v` appends `\thdc` to every line, including `[Empty]`
/// (`client.cpp:1321-1338`).
pub fn format_list_targets_verbose(text: &str) -> String {
    text.replace('\n', "\thdc\n")
}

fn tty_warning_line() -> String {
    format!("[W][{}] Not support stdio TTY mode\n", log_timestamp())
}

/// `[W][<localtime>.<millis>]` prefix used by `Base::PrintLogEx` (`base.cpp:131-163, 820-847`).
fn log_timestamp() -> String {
    #[cfg(unix)]
    {
        use std::ffi::CStr;
        use std::time::{SystemTime, UNIX_EPOCH};
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .subsec_millis();
        // SAFETY: `localtime_r` writes into a caller-owned `tm`; the format string is NUL
        // terminated and the output buffer is sized for the fixed format.
        unsafe {
            let now = libc::time(std::ptr::null_mut());
            let mut tm: libc::tm = std::mem::zeroed();
            if libc::localtime_r(&now, &mut tm).is_null() {
                return format!("{now}.{millis:03}");
            }
            let mut buf = [0i8; 32];
            let fmt = b"%Y-%m-%d %H:%M:%S\0";
            libc::strftime(
                buf.as_mut_ptr(),
                buf.len(),
                fmt.as_ptr() as *const libc::c_char,
                &tm,
            );
            let base = CStr::from_ptr(buf.as_ptr()).to_string_lossy();
            format!("{base}.{millis:03}")
        }
    }
    #[cfg(not(unix))]
    {
        let dur = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        format!("{}.{:03}", dur.as_secs(), dur.subsec_millis())
    }
}

impl HdcChannelClient {
    /// Connects to `HdcServer` over TCP or Unix Domain Socket (`"uds"`), retrying for ~12s
    /// with 10ms polls as upstream does (`client.cpp:726-737`).
    pub async fn connect_to_server(
        server_addr: &str,
        auto_pullup: bool,
        log_level: u8,
    ) -> Result<ClientStream> {
        Self::connect_to_server_with_options(
            server_addr,
            auto_pullup,
            log_level,
            None,
            SERVER_CONNECT_WAIT,
        )
        .await
    }

    /// Connect with an explicit retry window (tests use a short window).
    pub async fn connect_to_server_with_deadline(
        server_addr: &str,
        auto_pullup: bool,
        log_level: u8,
        wait: Duration,
    ) -> Result<ClientStream> {
        Self::connect_to_server_with_options(server_addr, auto_pullup, log_level, None, wait).await
    }

    /// Connect with explicit retry window and optional `-e <ip>` server pullup parameter.
    pub async fn connect_to_server_with_options(
        server_addr: &str,
        auto_pullup: bool,
        log_level: u8,
        forward_listen_ip: Option<&str>,
        wait: Duration,
    ) -> Result<ClientStream> {
        let tcp_target = if server_addr == UDS_STR {
            #[cfg(not(unix))]
            {
                return Err(HdcError::InvalidArgument(
                    "UDS server mode is only supported on Unix targets".to_string(),
                ));
            }
            #[cfg(unix)]
            {
                None
            }
        } else {
            let (host, port) = parse_listen_host_port(server_addr).ok_or_else(|| {
                HdcError::InvalidArgument(format!("invalid server address: {server_addr}"))
            })?;
            let connect_host = if host == "::" || host == "0.0.0.0" {
                "127.0.0.1".to_string()
            } else {
                host
            };
            Some((connect_host, port))
        };

        if auto_pullup
            && matches!(
                check_server_running(&hdc_tmp_dir()),
                Ok(ServerLockState::NotRunning)
            )
        {
            let _ = pullup_server_with_options(server_addr, log_level, forward_listen_ip);
        }

        let deadline = tokio::time::Instant::now() + wait;
        let last_err: std::io::Error = loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let attempt_timeout = remaining.min(Duration::from_secs(2));
            let err = if let Some((ref connect_host, port)) = tcp_target {
                match tokio::time::timeout(
                    attempt_timeout,
                    TcpStream::connect((connect_host.as_str(), port)),
                )
                .await
                {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(ClientStream::Tcp(stream));
                    }
                    Ok(Err(e)) => e,
                    Err(_) => {
                        std::io::Error::new(std::io::ErrorKind::TimedOut, "connect server timeout")
                    }
                }
            } else {
                #[cfg(unix)]
                {
                    let path = uds_socket_path();
                    match tokio::time::timeout(
                        attempt_timeout,
                        tokio::net::UnixStream::connect(&path),
                    )
                    .await
                    {
                        Ok(Ok(stream)) => return Ok(ClientStream::Uds(stream)),
                        Ok(Err(e)) => e,
                        Err(_) => std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "connect server timeout",
                        ),
                    }
                }
                #[cfg(not(unix))]
                {
                    unreachable!()
                }
            };
            if tokio::time::Instant::now() >= deadline {
                break err;
            }
            tokio::time::sleep(Duration::from_millis(SERVER_CONNECT_POLL_MS)).await;
        };
        // Expose only the raw reason: the CLI wrapper owns the "Connect server failed" /
        // "[E002110] ..." presentation (`client.cpp:142-157, 726-737`).
        Err(HdcError::ConnectionFailed(last_err.to_string()))
    }

    /// Executes a single HDC CLI command against `server_addr` and returns the collected output.
    pub async fn execute_command(
        server_addr: &str,
        connect_key: Option<&str>,
        command: &str,
        opts: ChannelExecOptions,
    ) -> Result<String> {
        let pre_key = connect_key.unwrap_or("");
        let resolved_key = auto_connect_key(command, pre_key);
        let is_wait = command.starts_with(CMDSTR_WAIT_FOR);
        let is_spawn = command.starts_with(CMDSTR_SPAWN_SUB);
        let mut spawn_retries = 0usize;
        // Upstream re-issues `wait`/`spawn-sub` quietly and prints only the final result
        // (`WaitFor`/`WaitForSpawn`, `client.cpp:1280-1318`).
        let mut attempt_opts = opts.clone();
        if is_wait || is_spawn {
            attempt_opts.stream_to_stdout = false;
        }

        loop {
            let out =
                Self::execute_once(server_addr, &resolved_key, command, &attempt_opts).await?;
            if is_wait && out.starts_with("[Fail]No any connected target") {
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            if is_spawn
                && out.starts_with("Subserver started, connecting USB")
                && spawn_retries <= 10
            {
                spawn_retries += 1;
                tokio::time::sleep(Duration::from_secs(1)).await;
                continue;
            }
            if (is_wait || is_spawn) && opts.stream_to_stdout && !out.is_empty() {
                print!("{out}");
                let _ = std::io::stdout().flush();
            }
            return Ok(out);
        }
    }

    async fn execute_once(
        server_addr: &str,
        connect_key: &str,
        command: &str,
        opts: &ChannelExecOptions,
    ) -> Result<String> {
        let mut stream = Self::connect_to_server_with_options(
            server_addr,
            opts.auto_pullup,
            opts.log_level,
            opts.forward_listen_ip.as_deref(),
            SERVER_CONNECT_WAIT,
        )
        .await?;

        let Some(srv_hs_bytes) = read_channel_frame(&mut stream).await? else {
            return Err(HdcError::ConnectionFailed(
                "server closed on handshake".to_string(),
            ));
        };
        let srv_hs = ChannelHandShake::decode(&srv_hs_bytes)?;
        let channel_id = srv_hs.channel_id();
        let is_stable_buf = !srv_hs.is_huge_buf();

        let is_wait_with_key = command.starts_with(CMDSTR_WAIT_FOR) && !connect_key.is_empty();
        let mut cli_hs =
            ChannelHandShake::from_client_checked(srv_hs.banner, connect_key, is_wait_with_key)?;
        cli_hs.version = srv_hs.version;
        let cli_hs_bytes = cli_hs.encode_checked()?;
        stream
            .write_all(&encode_channel_frame(&cli_hs_bytes))
            .await?;

        let mut cmd_bytes = command.as_bytes().to_vec();
        cmd_bytes.push(0);
        stream.write_all(&encode_channel_frame(&cmd_bytes)).await?;
        stream.flush().await?;

        let is_check_server = command == CMDSTR_CHECK_SERVER;
        let is_list_v = command.starts_with("list targets -v");
        let is_interactive = opts.stdin_to_tty && is_interactive_shell_command(command);
        let mut output = String::new();
        if is_interactive_shell_command(command) && !opts.stdin_to_tty {
            // `BindLocalStd`: interactive shell without a TTY stdin (`client.cpp:960-965`).
            let line = tty_warning_line();
            if opts.stream_to_stdout {
                print!("{line}");
                let _ = std::io::stdout().flush();
            }
            output.push_str(&line);
        }

        let _tty_guard = if is_interactive {
            Some(RawTtyGuard::enter_if_tty())
        } else {
            None
        };

        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        if is_interactive {
            let tx = stdin_tx;
            tokio::spawn(async move {
                let mut stdin = tokio::io::stdin();
                let mut buf = [0u8; 4096];
                while let Ok(n) = stdin.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            });
        }

        let (task_ev_tx, mut task_ev_rx) = mpsc::unbounded_channel::<TaskEvent>();
        let mut transfer_task: Option<TransferTask> = None;
        let mut app_task: Option<AppTask> = None;
        let mut pacer = InteractiveOutputPacer::new();

        loop {
            tokio::select! {
                frame_res = read_channel_frame(&mut stream) => {
                    let Some(bytes) = frame_res? else {
                        break;
                    };
                    if is_check_server {
                        if let Ok((cmd, rest)) = decode_channel_cmd_payload(&bytes) {
                            if cmd == HdcCommand::CheckServer as u16 {
                                let srv_ver = String::from_utf8_lossy(rest);
                                let line = format!("Client version:{}, server version:{srv_ver}\n", get_version());
                                if opts.stream_to_stdout {
                                    print!("{line}");
                                    let _ = std::io::stdout().flush();
                                }
                                output.push_str(&line);
                                continue;
                            }
                        }
                    }

                    if dispatch_remote_channel_packet(
                        &bytes,
                        channel_id,
                        is_stable_buf,
                        &task_ev_tx,
                        &mut transfer_task,
                        &mut app_task,
                    )
                    .await
                    .is_some()
                    {
                        continue;
                    }

                    let mut text = String::from_utf8_lossy(&bytes).into_owned();
                    // `ListTargetsAll` appends `\thdc` to every line, including `[Empty]`
                    // (`client.cpp:1322-1327`).
                    if is_list_v {
                        text = format_list_targets_verbose(&text);
                    }
                    if opts.stream_to_stdout {
                        let stdout = std::io::stdout();
                        let mut lock = stdout.lock();
                        let _ = pacer.write_chunk(&mut lock, text.as_bytes(), || {});
                    }
                    output.push_str(&text);
                }
                Some(ev) = task_ev_rx.recv() => {
                    match ev {
                        TaskEvent::SendPeer { command: sub_cmd, payload } => {
                            let pkt = encode_channel_cmd_payload(sub_cmd, &payload);
                            if stream.write_all(&encode_channel_frame(&pkt)).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                        TaskEvent::Echo { level, msg } => {
                            let prefix = level.prefix();
                            let line = format!("{prefix}{msg}\n");
                            if opts.stream_to_stdout {
                                print!("{line}");
                                let _ = std::io::stdout().flush();
                            }
                            output.push_str(&line);
                        }
                        TaskEvent::EchoRaw(raw) => {
                            let text = String::from_utf8_lossy(&raw).into_owned();
                            if opts.stream_to_stdout {
                                print!("{text}");
                                let _ = std::io::stdout().flush();
                            }
                            output.push_str(&text);
                        }
                        TaskEvent::ServerCommand { .. } => {}
                        TaskEvent::Finished => {
                            break;
                        }
                    }
                }
                Some(stdin_bytes) = stdin_rx.recv(), if is_interactive => {
                    if stream.write_all(&encode_channel_frame(&stdin_bytes)).await.is_err() {
                        break;
                    }
                    let _ = stream.flush().await;
                }
            }
        }
        Ok(output)
    }
}

async fn dispatch_remote_channel_packet(
    bytes: &[u8],
    channel_id: u32,
    is_stable_buf: bool,
    task_ev_tx: &mpsc::UnboundedSender<TaskEvent>,
    transfer_task: &mut Option<TransferTask>,
    app_task: &mut Option<AppTask>,
) -> Option<()> {
    let (cmd, rest) = decode_channel_cmd_payload(bytes).ok()?;
    let hcmd = HdcCommand::try_from_u16(cmd)?;
    match hcmd {
        HdcCommand::FileInit
        | HdcCommand::FileCheck
        | HdcCommand::FileBegin
        | HdcCommand::FileData
        | HdcCommand::FileFinish
        | HdcCommand::FileMode
        | HdcCommand::DirMode => {
            if transfer_task.is_none() {
                let mut ctx =
                    TaskContext::host_default(channel_id, 0, is_stable_buf, task_ev_tx.clone());
                ctx.channel_task = true;
                ctx.queued_packages =
                    Some(std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));
                *transfer_task = Some(TransferTask::new(ctx));
            }
            if let Some(ref mut t) = transfer_task {
                if !t.command_dispatch(cmd, rest).await {
                    let _ = task_ev_tx.send(TaskEvent::Finished);
                }
            }
            Some(())
        }
        HdcCommand::AppInit
        | HdcCommand::AppCheck
        | HdcCommand::AppBegin
        | HdcCommand::AppData
        | HdcCommand::AppFinish => {
            if app_task.is_none() {
                let mut ctx =
                    TaskContext::host_default(channel_id, 0, is_stable_buf, task_ev_tx.clone());
                ctx.channel_task = true;
                ctx.queued_packages =
                    Some(std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)));
                *app_task = Some(AppTask::new(ctx));
            }
            if let Some(ref mut a) = app_task {
                if !a.command_dispatch(cmd, rest).await {
                    let _ = task_ev_tx.send(TaskEvent::Finished);
                }
            }
            Some(())
        }
        _ => None,
    }
}

/// Computes `AutoConnectKey` matching `HdcClient::AutoConnectKey` (`client.cpp:344-381`).
pub fn auto_connect_key(command: &str, pre_connect_key: &str) -> String {
    const NO_TARGET_CMDS: &[&str] = &[
        CMDSTR_SOFTWARE_VERSION,
        CMDSTR_SOFTWARE_HELP,
        CMDSTR_TARGET_DISCOVER,
        CMDSTR_SPAWN_SUB,
        CMDSTR_KILLALL_SUB,
        CMDSTR_LIST_TARGETS,
        CMDSTR_CHECK_SERVER,
        CMDSTR_CONNECT_TARGET,
        CMDSTR_TARGET_RECONNECT,
        CMDSTR_CHECK_DEVICE,
        CMDSTR_WAIT_FOR,
        "fport ls",
        "fport rm",
    ];
    let is_no_target = NO_TARGET_CMDS.iter().any(|p| command.starts_with(p));
    if is_no_target {
        if command == CMDSTR_WAIT_FOR {
            pre_connect_key.to_string()
        } else {
            String::new()
        }
    } else if pre_connect_key.is_empty() {
        CMDSTR_CONNECT_ANY.to_string()
    } else {
        pre_connect_key.to_string()
    }
}

pub fn generate_key_file(file_path: &Path) -> Result<()> {
    generate_legacy_keygen_pair(file_path)
}

pub fn kill_local_server() -> Result<bool> {
    let tmp = hdc_tmp_dir();
    if check_server_running(&tmp)? == ServerLockState::NotRunning {
        return Ok(false);
    }
    let pid_path = pid_file_path_in(&tmp);
    let content = std::fs::read_to_string(&pid_path)?;
    let pid: u32 = content
        .trim()
        .parse()
        .map_err(|_| HdcError::CommandFailed("invalid server pid file".to_string()))?;
    kill_process(pid)?;
    // Match `CMD_SERVER_KILL`/Ctrl-C teardown: drop instance metadata so a subsequent
    // `hdc start` does not trip over stale `.HDCServer.info`/`.pid`.
    crate::instance::clear_server_instance_files(&tmp);
    Ok(true)
}

pub fn kill_subservers() {
    kill_all_subservers()
}

/// Parses an offline hilog file (`hdc hilog parse <file>`) cleanly.
pub fn parse_hilog_file(path: &Path) -> Result<String> {
    let bytes = std::fs::read(path)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

// ============================================================================
// High-Level Third-Party Rust SDK: HdcClient & DirectSession
// ============================================================================

#[derive(Debug, Clone)]
pub struct HdcClientBuilder {
    server_addr: String,
    target: Option<String>,
    auto_start_server: bool,
    timeout: Duration,
    log_level: u8,
}

impl Default for HdcClientBuilder {
    fn default() -> Self {
        Self {
            server_addr: DEFAULT_SERVER_ADDR.to_string(),
            target: None,
            auto_start_server: false,
            timeout: Duration::from_secs(GLOBAL_TIMEOUT_SECS),
            log_level: 3,
        }
    }
}

impl HdcClientBuilder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn server_addr(mut self, addr: impl Into<String>) -> Self {
        self.server_addr = addr.into();
        self
    }

    pub fn target(mut self, connect_key: impl Into<String>) -> Self {
        self.target = Some(connect_key.into());
        self
    }

    pub fn auto_start_server(mut self, enabled: bool) -> Self {
        self.auto_start_server = enabled;
        self
    }

    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn build(self) -> HdcClient {
        HdcClient {
            server_addr: self.server_addr,
            target: self.target,
            auto_start_server: self.auto_start_server,
            timeout: self.timeout,
            log_level: self.log_level,
        }
    }
}

/// Ergonomic async SDK client connecting through a running `HdcServer` (compatible with both
/// `hdc-rs` and official C++ `hdc -m`).
#[derive(Debug, Clone)]
pub struct HdcClient {
    server_addr: String,
    target: Option<String>,
    auto_start_server: bool,
    timeout: Duration,
    log_level: u8,
}

impl HdcClient {
    pub fn builder() -> HdcClientBuilder {
        HdcClientBuilder::new()
    }

    pub fn connect_addr(server_addr: impl Into<String>) -> Self {
        Self::builder().server_addr(server_addr).build()
    }

    pub fn with_target(&self, connect_key: impl Into<String>) -> Self {
        let mut c = self.clone();
        c.target = Some(connect_key.into());
        c
    }

    async fn exec(&self, command: &str) -> Result<String> {
        let opts = ChannelExecOptions {
            auto_pullup: self.auto_start_server,
            log_level: self.log_level,
            stdin_to_tty: false,
            stream_to_stdout: false,
            forward_listen_ip: None,
        };
        tokio::time::timeout(
            self.timeout,
            HdcChannelClient::execute_command(
                &self.server_addr,
                self.target.as_deref(),
                command,
                opts,
            ),
        )
        .await
        .map_err(|_| HdcError::Timeout(format!("command timeout: {command}")))?
    }

    pub async fn check_server(&self) -> Result<String> {
        Ok(self.exec(CMDSTR_CHECK_SERVER).await?.trim().to_string())
    }

    pub async fn list_targets(&self) -> Result<Vec<String>> {
        let raw = self.exec(CMDSTR_LIST_TARGETS).await?;
        let trimmed = raw.trim();
        if trimmed == EMPTY_ECHO || trimmed.is_empty() {
            return Ok(Vec::new());
        }
        Ok(trimmed
            .lines()
            .map(|l| l.split('\t').next().unwrap_or(l).trim().to_string())
            .filter(|s| !s.is_empty())
            .collect())
    }

    pub async fn list_targets_verbose(&self) -> Result<Vec<TargetInfo>> {
        let raw = self.exec("list targets -v").await?;
        let trimmed = raw.trim();
        if trimmed == EMPTY_ECHO || trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for line in trimmed.lines() {
            let fields: Vec<&str> = line.split('\t').filter(|s| !s.is_empty()).collect();
            if fields.is_empty() {
                continue;
            }
            let conn_type = match fields.get(1).copied().unwrap_or("") {
                "USB" => ConnType::Usb,
                "TCP" => ConnType::Tcp,
                "UART" => ConnType::Serial,
                _ => ConnType::Unknown,
            };
            let conn_status = match fields.get(2).copied().unwrap_or("") {
                "Connected" => ConnStatus::Connected,
                "Offline" => ConnStatus::Offline,
                "Ready" => ConnStatus::Ready,
                "Unauthorized" => ConnStatus::Unauthorized,
                _ => ConnStatus::Unknown,
            };
            out.push(TargetInfo {
                connect_key: fields[0].to_string(),
                conn_type,
                conn_status,
                dev_name: fields.get(3).copied().unwrap_or("").to_string(),
            });
        }
        Ok(out)
    }

    pub async fn connect_target(&self, addr: &str) -> Result<String> {
        let out = self.exec(&format!("tconn {addr}")).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn disconnect_target(&self, addr: &str) -> Result<String> {
        let out = self.exec(&format!("tconn {addr} -remove")).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn wait_for_device(&self) -> Result<String> {
        let out = self.exec(CMDSTR_WAIT_FOR).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn shell(&self, cmd: &str) -> Result<String> {
        let out = self.exec(&format!("shell {cmd}")).await?;
        check_fail_echo(&out)?;
        Ok(out)
    }

    pub async fn shell_bundle(&self, bundle: &str, cmd: &str) -> Result<String> {
        let out = self.exec(&format!("shell -b {bundle} {cmd}")).await?;
        check_fail_echo(&out)?;
        Ok(out)
    }

    pub async fn send_file(
        &self,
        local: impl AsRef<Path>,
        remote: &str,
        opts: &TransferOptions,
    ) -> Result<String> {
        let flags = opts.format_flags();
        let lpath = quote_arg(&local.as_ref().to_string_lossy());
        let rpath = quote_arg(remote);
        let cmd = format!("file send remote{flags} {lpath} {rpath}");
        let out = self.exec(&cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn recv_file(
        &self,
        remote: &str,
        local: impl AsRef<Path>,
        opts: &TransferOptions,
    ) -> Result<String> {
        let flags = opts.format_flags();
        let rpath = quote_arg(remote);
        let lpath = quote_arg(&local.as_ref().to_string_lossy());
        let cmd = format!("file recv remote{flags} {rpath} {lpath}");
        let out = self.exec(&cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn install(&self, paths: &[PathBuf], opts: &InstallOptions) -> Result<String> {
        let mut cmd = String::from("install");
        if opts.replace {
            cmd.push_str(" -r");
        }
        if opts.shared {
            cmd.push_str(" -s");
        }
        for fl in &opts.extra_flags {
            cmd.push(' ');
            cmd.push_str(fl);
        }
        for p in paths {
            cmd.push(' ');
            cmd.push_str(&quote_arg(&p.to_string_lossy()));
        }
        let out = self.exec(&cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn uninstall(&self, package: &str, opts: &UninstallOptions) -> Result<String> {
        let mut cmd = String::from("uninstall");
        if opts.shared {
            cmd.push_str(" -s");
        }
        for fl in &opts.extra_flags {
            cmd.push(' ');
            cmd.push_str(fl);
        }
        cmd.push(' ');
        cmd.push_str(package);
        let out = self.exec(&cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn forward(&self, local: &str, remote: &str) -> Result<String> {
        let out = self.exec(&format!("fport {local} {remote}")).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn reverse(&self, remote: &str, local: &str) -> Result<String> {
        let out = self.exec(&format!("rport {remote} {local}")).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn list_forwards(&self) -> Result<Vec<ForwardEntry>> {
        let raw = self.exec("fport ls").await?;
        let trimmed = raw.trim();
        if trimmed == EMPTY_ECHO || trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let mut list = Vec::new();
        for line in trimmed.lines() {
            let parts: Vec<&str> = line.split("    ").collect();
            if parts.len() >= 3 {
                list.push(ForwardEntry {
                    connect_key: parts[0].trim().to_string(),
                    rule: parts[1].trim().to_string(),
                    forward_direction: parts[2].contains("Forward"),
                });
            }
        }
        Ok(list)
    }

    pub async fn remove_forward(&self, local: &str, remote: &str) -> Result<String> {
        let out = self.exec(&format!("fport rm {local} {remote}")).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn list_jdwp(&self) -> Result<Vec<String>> {
        let raw = self.exec(CMDSTR_LIST_JDWP).await?;
        Ok(raw
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != EMPTY_ECHO)
            .collect())
    }

    pub async fn remount(&self) -> Result<String> {
        let out = self.exec(CMDSTR_TARGET_MOUNT).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn reboot(&self, mode: Option<RebootMode>) -> Result<String> {
        let cmd = match mode {
            None | Some(RebootMode::Normal) => "target boot".to_string(),
            Some(RebootMode::Bootloader) => "target boot -bootloader".to_string(),
            Some(RebootMode::Recovery) => "target boot -recovery".to_string(),
            Some(RebootMode::Flashd) => "target boot -flashd".to_string(),
        };
        let out = self.exec(&cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn set_root_mode(&self, remove_root: bool) -> Result<String> {
        let cmd = if remove_root { "smode -r" } else { "smode" };
        let out = self.exec(cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn set_tmode_tcp(&self, port: Option<u16>) -> Result<String> {
        let cmd = match port {
            Some(p) => format!("tmode port {p}"),
            None => "tmode port".to_string(),
        };
        let out = self.exec(&cmd).await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn set_tmode_usb(&self) -> Result<String> {
        let out = self.exec("tmode usb").await?;
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }
}

/// Serverless direct Host <-> Daemon SDK session (no `HdcServer` daemon process needed).
pub struct DirectSession {
    handle: HdcSessionHandle,
    next_cid: std::sync::atomic::AtomicU32,
}

impl DirectSession {
    pub async fn connect_tcp(addr: &str, keypair: Option<SessionKeyPair>) -> Result<Self> {
        let tp = TcpSessionTransport::connect(addr).await?;
        Self::from_transport(Box::new(tp), addr.to_string(), keypair).await
    }

    pub async fn from_transport(
        transport: Box<dyn SessionTransport>,
        connect_key: String,
        keypair: Option<SessionKeyPair>,
    ) -> Result<Self> {
        let mut cfg = SessionConfig::from_env()?;
        if let Some(kp) = keypair {
            cfg.keypair = Some(kp);
        }
        cfg.runtime = RuntimeConfig::default();
        let handle = spawn_host_session(connect_key, transport, cfg);
        match handle.wait_handshake(Duration::from_secs(6)).await {
            HandshakeOutcome::Connected => Ok(Self {
                handle,
                next_cid: std::sync::atomic::AtomicU32::new(1),
            }),
            HandshakeOutcome::Unauthorized(msg) => Err(HdcError::AuthFailed(msg)),
            HandshakeOutcome::Failed(msg) => Err(HdcError::ConnectionFailed(msg)),
            HandshakeOutcome::Pending => Err(HdcError::Timeout("handshake timeout".to_string())),
        }
    }

    pub fn meta(&self) -> DaemonMeta {
        self.handle.meta()
    }

    fn alloc_cid(&self) -> u32 {
        self.next_cid.fetch_add(1, Ordering::Relaxed)
    }

    async fn run_one_shot(&self, cmd: u16, payload: Vec<u8>) -> Result<String> {
        let cid = self.alloc_cid();
        let mut rx =
            self.handle
                .register_channel(cid, false, false, "::ffff:127.0.0.1".to_string())?;
        self.handle.send_frame(cid, cmd, payload)?;
        let mut out = String::new();
        while let Some(pkt) = rx.recv().await {
            match pkt {
                ChannelPacket::Raw(bytes) => {
                    out.push_str(&String::from_utf8_lossy(&bytes));
                }
                ChannelPacket::Closed => break,
                _ => {}
            }
        }
        self.handle.unregister_channel(cid, false);
        Ok(out)
    }

    pub async fn shell(&self, cmd: &str) -> Result<String> {
        let mut p = cmd.as_bytes().to_vec();
        p.push(0);
        let out = self
            .run_one_shot(HdcCommand::UnityExecute as u16, p)
            .await?;
        check_fail_echo(&out)?;
        Ok(out)
    }

    pub async fn shell_bundle(&self, bundle: &str, cmd: &str) -> Result<String> {
        let full = format!("shell -b {bundle} {cmd}");
        let (tlv, has_cmd) =
            format_shell_options_to_tlv(&full, 5).map_err(HdcError::InvalidArgument)?;
        if !has_cmd {
            return Err(HdcError::InvalidArgument(
                "shell_bundle requires a command".to_string(),
            ));
        }
        let out = self
            .run_one_shot(HdcCommand::UnityExecuteEx as u16, tlv)
            .await?;
        check_fail_echo(&out)?;
        Ok(out)
    }

    pub async fn send_file(
        &self,
        local: impl AsRef<Path>,
        remote: &str,
        opts: &TransferOptions,
    ) -> Result<String> {
        let cid = self.alloc_cid();
        let mut rx =
            self.handle
                .register_channel(cid, false, false, "::ffff:127.0.0.1".to_string())?;
        let flags = opts.format_flags();
        let param = format!(
            "{} {} {}",
            flags.trim_start(),
            quote_arg(&local.as_ref().to_string_lossy()),
            quote_arg(remote)
        );
        self.handle.start_host_task(
            cid,
            HdcCommand::FileInit as u16,
            param.trim_start().as_bytes().to_vec(),
            false,
            "::ffff:127.0.0.1".to_string(),
        )?;
        let mut out = String::new();
        while let Some(pkt) = rx.recv().await {
            match pkt {
                ChannelPacket::Raw(b) => out.push_str(&String::from_utf8_lossy(&b)),
                ChannelPacket::Closed => break,
                _ => {}
            }
        }
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn recv_file(
        &self,
        remote: &str,
        local: impl AsRef<Path>,
        opts: &TransferOptions,
    ) -> Result<String> {
        let cid = self.alloc_cid();
        let mut rx =
            self.handle
                .register_channel(cid, false, false, "::ffff:127.0.0.1".to_string())?;
        let flags = opts.format_flags();
        let param = format!(
            "{} {} {}\0",
            flags.trim_start(),
            quote_arg(remote),
            quote_arg(&local.as_ref().to_string_lossy())
        );
        self.handle.send_frame(
            cid,
            HdcCommand::FileInit as u16,
            param.trim_start().as_bytes().to_vec(),
        )?;
        let mut out = String::new();
        while let Some(pkt) = rx.recv().await {
            match pkt {
                ChannelPacket::Raw(b) => out.push_str(&String::from_utf8_lossy(&b)),
                ChannelPacket::Closed => break,
                _ => {}
            }
        }
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn install(&self, paths: &[PathBuf], opts: &InstallOptions) -> Result<String> {
        let cid = self.alloc_cid();
        let mut rx =
            self.handle
                .register_channel(cid, false, false, "::ffff:127.0.0.1".to_string())?;
        let mut param = String::new();
        if opts.replace {
            param.push_str("-r ");
        }
        if opts.shared {
            param.push_str("-s ");
        }
        for fl in &opts.extra_flags {
            param.push_str(fl);
            param.push(' ');
        }
        for p in paths {
            param.push_str(&quote_arg(&p.to_string_lossy()));
            param.push(' ');
        }
        self.handle.start_host_task(
            cid,
            HdcCommand::AppInit as u16,
            param.trim().as_bytes().to_vec(),
            false,
            "::ffff:127.0.0.1".to_string(),
        )?;
        let mut out = String::new();
        while let Some(pkt) = rx.recv().await {
            match pkt {
                ChannelPacket::Raw(b) => out.push_str(&String::from_utf8_lossy(&b)),
                ChannelPacket::Closed => break,
                _ => {}
            }
        }
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn uninstall(&self, package: &str, opts: &UninstallOptions) -> Result<String> {
        let cid = self.alloc_cid();
        let mut rx =
            self.handle
                .register_channel(cid, false, false, "::ffff:127.0.0.1".to_string())?;
        let mut param = String::new();
        if opts.shared {
            param.push_str("-s ");
        }
        for fl in &opts.extra_flags {
            param.push_str(fl);
            param.push(' ');
        }
        param.push_str(package);
        self.handle.start_host_task(
            cid,
            HdcCommand::AppUninstall as u16,
            param.into_bytes(),
            false,
            "::ffff:127.0.0.1".to_string(),
        )?;
        let mut out = String::new();
        while let Some(pkt) = rx.recv().await {
            match pkt {
                ChannelPacket::Raw(b) => out.push_str(&String::from_utf8_lossy(&b)),
                ChannelPacket::Closed => break,
                _ => {}
            }
        }
        check_fail_echo(&out)?;
        Ok(out.trim().to_string())
    }

    pub async fn list_jdwp(&self) -> Result<Vec<String>> {
        let raw = self
            .run_one_shot(HdcCommand::JdwpList as u16, Vec::new())
            .await?;
        Ok(raw
            .lines()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && s != EMPTY_ECHO)
            .collect())
    }

    pub fn shutdown(&self) {
        self.handle.shutdown();
    }
}

fn quote_arg(s: &str) -> String {
    if s.contains(' ') {
        format!("\"{s}\"")
    } else {
        s.to_string()
    }
}

fn check_fail_echo(out: &str) -> Result<()> {
    if let Some(rest) = out.strip_prefix(MESSAGE_FAIL) {
        Err(HdcError::CommandFailed(rest.trim().to_string()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_failure_exposes_reason_without_duplicated_wrapper() {
        // Grab an unused local port by binding then dropping the listener.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr = format!("127.0.0.1:{port}");

        let err = HdcChannelClient::connect_to_server_with_deadline(
            &addr,
            false,
            0,
            Duration::from_millis(100),
        )
        .await
        .unwrap_err();
        let reason = server_connect_error_reason(&err).expect("connection failure");
        // The raw reason must not repeat the client wrapper; the CLI owns presentation.
        assert!(!reason.contains("Connect server failed"), "{reason}");
        assert!(!err.to_string().contains("connection failed:"), "{err}");

        // Exact upstream stderr contract (`client.cpp:142-157, 726-737`).
        let stderr =
            format!("{CONNECT_SERVER_FAILED_MSG}\n{HDC_SERVER_CONNECTION_FAILED_MSG}: {reason}\n");
        assert!(stderr.starts_with("Connect server failed\n[E002110] HDC server connection failed"));
        assert!(!stderr.contains("Connect server failed ("), "{stderr}");
    }

    #[test]
    fn list_targets_verbose_appends_hdc_even_when_empty() {
        assert_eq!(
            format_list_targets_verbose("[Empty]\r\n"),
            "[Empty]\r\thdc\n"
        );
        assert_eq!(
            format_list_targets_verbose("abc\t\tTCP\tConnected\tdev\n"),
            "abc\t\tTCP\tConnected\tdev\thdc\n"
        );
    }

    #[test]
    fn non_tty_interactive_shell_warning_matches_upstream_shape() {
        let line = tty_warning_line();
        assert!(line.starts_with("[W]["), "{line}");
        assert!(line.contains("] Not support stdio TTY mode\n"), "{line}");
        assert!(line.ends_with('\n'));
    }
}
