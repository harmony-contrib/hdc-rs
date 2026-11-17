//! Pure-Rust OpenHarmony Device Connector daemon (`HdcDaemon` & `HdcDaemonBuilder`).

use crate::app::DaemonAppTask;
use crate::auth::{AuthStepOutcome, ChannelAuthNotifySink, DaemonAuthManager, DaemonAuthState};
use crate::flashd::FlashdTask;
use crate::forward::create_daemon_forward_task;
use crate::jdwp::{JdwpRegistry, TrackFilter};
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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use tokio::task::AbortHandle;

/// Device-profile `known_hosts` file (`main.cpp`/`daemon.cpp` upstream constant).
pub const DEVICE_KNOWN_HOSTS_PATH: &str = "/data/service/el1/public/hdc/hdc_keys";

/// Default thread-pool size when `persist.hdc.uv.threads` is absent/zero.
pub const DEFAULT_UV_THREADS: usize = 4;

/// Resolves the platform default `known_hosts` path: the device profile uses the
/// OpenHarmony system path, while host tests keep the isolated temp-directory path.
pub fn default_known_hosts_path() -> PathBuf {
    if crate::providers::is_device_profile() {
        PathBuf::from(DEVICE_KNOWN_HOSTS_PATH)
    } else {
        std::env::temp_dir().join("hdc_daemon_known_hosts")
    }
}

/// Enabled daemon transports, equivalent to the `g_enable*` flags in `main.cpp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DaemonMode {
    pub tcp: bool,
    pub usb: bool,
    pub uart: bool,
    pub bridge: bool,
}

impl DaemonMode {
    pub fn any(&self) -> bool {
        self.tcp || self.usb || self.uart || self.bridge
    }

    /// Reads `persist.hdc.mode`, `persist.hdc.mode.tcp`, `persist.hdc.mode.usb`
    /// (`CheckTcpAndUSBSwitch`/`ForkChildCheck`, `main.cpp:49-121`).
    pub fn from_properties(props: &dyn SystemPropertyProvider) -> Self {
        let enabled = |key: &str| {
            props
                .get_prop(key)
                .map(|v| v.trim() == "enable")
                .unwrap_or(false)
        };
        let mut mode = Self {
            tcp: enabled("persist.hdc.mode.tcp"),
            usb: enabled("persist.hdc.mode.usb"),
            ..Self::default()
        };
        let work = props
            .get_prop("persist.hdc.mode")
            .unwrap_or_default()
            .trim()
            .to_string();
        match work.as_str() {
            "all" => {
                mode.tcp = true;
                mode.usb = true;
                #[cfg(unix)]
                {
                    mode.uart = true;
                }
            }
            "uart" => {
                mode.uart = true;
                mode.tcp = false;
                mode.usb = false;
            }
            "bridge" => {
                mode.bridge = true;
                mode.tcp = false;
                mode.usb = false;
            }
            "" => {
                // Emulator default: bridge when the platform provides it.
                #[cfg(target_os = "linux")]
                {
                    mode.bridge = true;
                }
            }
            "usb" | "tcp" => {}
            _ => {
                #[cfg(unix)]
                {
                    mode.uart = true;
                }
            }
        }
        mode
    }

    /// Applies explicit CLI switches (`-u`, `-t`, `-i`) on top of property selection.
    pub fn with_cli_flags(mut self, usb: bool, tcp: bool, uart: bool) -> Self {
        self.usb |= usb;
        self.tcp |= tcp;
        self.uart |= uart;
        self
    }
}

/// Resolved property-backed startup parameters (`persist.hdc.port`, `persist.hdc.uv.threads`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DaemonProperties {
    pub mode: DaemonMode,
    /// `persist.hdc.port`; `0` asks the OS for an ephemeral port (upstream behaviour).
    pub tcp_port: u16,
    pub uv_threads: usize,
}

/// Reads the daemon startup properties through the provider abstraction.
pub fn resolve_daemon_properties(props: &dyn SystemPropertyProvider) -> DaemonProperties {
    let mode = DaemonMode::from_properties(props);
    let tcp_port = props
        .get_prop("persist.hdc.port")
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|p| *p > 0 && *p <= u16::MAX as i64)
        .map(|p| p as u16)
        .unwrap_or(0);
    let uv_threads = props
        .get_prop("persist.hdc.uv.threads")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or(DEFAULT_UV_THREADS);
    DaemonProperties {
        mode,
        tcp_port,
        uv_threads,
    }
}

/// Outcome of the startup developer-mode / privilege checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupPrivilege {
    /// Host profile (no `const.debuggable` property) — nothing changed.
    Host,
    /// Kept root because `const.debuggable=1` and `persist.hdc.root=1`.
    KeptRoot,
    /// Dropped to the `shell` user/groups.
    DroppedToShell,
    /// Debuggable but non-root with `persist.hdc.root=0`; already unprivileged.
    AlreadyUnprivileged,
}

/// Applies upstream startup security gates (`main.cpp:209-317`):
/// the developer-mode gate, then `NeedDropRootPrivileges`.
///
/// The privilege path only runs when `const.debuggable` is present (OHOS device
/// profile), so desktop/test processes are unaffected.
pub fn apply_startup_security(
    props: &dyn SystemPropertyProvider,
) -> std::result::Result<StartupPrivilege, String> {
    if let Some(developer_mode) = props.get_prop("const.security.developermode.state") {
        if developer_mode.trim() != "true" {
            return Err("non developer mode, hdcd does not start".to_string());
        }
    }
    let Some(debuggable) = props.get_prop("const.debuggable") else {
        return Ok(StartupPrivilege::Host);
    };
    apply_privileges(props, debuggable.trim() == "1")
}

#[cfg(unix)]
fn apply_privileges(
    props: &dyn SystemPropertyProvider,
    debuggable: bool,
) -> std::result::Result<StartupPrivilege, String> {
    if debuggable {
        match props.get_prop("persist.hdc.root").as_deref().map(str::trim) {
            Some("1") => {
                // SAFETY: plain setuid(0) syscall; failure is logged as upstream does.
                let rc = unsafe { libc::setuid(0) };
                if rc != 0 {
                    log::error!("setuid(0) fail: {}", std::io::Error::last_os_error());
                }
                Ok(StartupPrivilege::KeptRoot)
            }
            Some("0") => {
                // SAFETY: getuid has no preconditions.
                if unsafe { libc::getuid() } == 0 {
                    drop_root_privileges()?;
                    Ok(StartupPrivilege::DroppedToShell)
                } else {
                    Ok(StartupPrivilege::AlreadyUnprivileged)
                }
            }
            _ => Ok(StartupPrivilege::KeptRoot),
        }
    } else {
        drop_root_privileges()?;
        Ok(StartupPrivilege::DroppedToShell)
    }
}

#[cfg(not(unix))]
fn apply_privileges(
    _props: &dyn SystemPropertyProvider,
    _debuggable: bool,
) -> std::result::Result<StartupPrivilege, String> {
    Ok(StartupPrivilege::Host)
}

/// `DropRootPrivileges` (`main.cpp:209-272`): groups `shell,log,readproc,file_manager`,
/// then `setgid`/`setuid("shell")`, then SELinux `setcon("u:r:hdcd:s0")`.
#[cfg(unix)]
fn drop_root_privileges() -> std::result::Result<(), String> {
    use std::ffi::CString;
    const USER: &str = "shell";
    const GROUPS: [&str; 4] = ["shell", "log", "readproc", "file_manager"];

    let user_c = CString::new(USER).map_err(|e| e.to_string())?;
    // SAFETY: getpwnam returns a pointer into libc-managed storage; it is consumed
    // immediately while the process is still single-threaded at startup.
    let pw = unsafe { libc::getpwnam(user_c.as_ptr()) };
    if pw.is_null() {
        return Err(format!(
            "DropRootPrivileges fail, EXITING... getpwnam {USER} failed"
        ));
    }
    let mut gids: Vec<libc::gid_t> = Vec::with_capacity(GROUPS.len());
    for group in GROUPS {
        let name = CString::new(group).map_err(|e| e.to_string())?;
        // SAFETY: see getpwnam above.
        let gr = unsafe { libc::getgrnam(name.as_ptr()) };
        if gr.is_null() {
            gids.push(!0 as libc::gid_t);
        } else {
            // SAFETY: non-null group pointer from getgrnam.
            gids.push(unsafe { (*gr).gr_gid });
        }
    }
    // SAFETY: gids is a valid contiguous array of `gid_t`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let rc = unsafe { libc::setgroups(gids.len(), gids.as_ptr()) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let rc = unsafe { libc::setgroups(gids.len() as libc::c_int, gids.as_ptr()) };
    if rc != 0 {
        return Err(format!(
            "DropRootPrivileges fail, EXITING... setgroups {USER}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: pw points to a valid passwd struct (checked non-null).
    let (uid, gid) = unsafe { ((*pw).pw_uid, (*pw).pw_gid) };
    // SAFETY: standard credential syscalls.
    if unsafe { libc::setgid(gid) } != 0 {
        return Err(format!(
            "DropRootPrivileges fail, EXITING... setgid {USER}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::setuid(uid) } != 0 {
        return Err(format!(
            "DropRootPrivileges fail, EXITING... setuid {USER}: {}",
            std::io::Error::last_os_error()
        ));
    }
    #[cfg(target_os = "linux")]
    try_setcon("u:r:hdcd:s0");
    Ok(())
}

/// Best-effort SELinux `setcon` via `libselinux.so.1` without a hard link dependency.
#[cfg(target_os = "linux")]
fn try_setcon(label: &str) {
    use std::ffi::{c_char, CString};
    // SAFETY: dlopen/dlsym with valid NUL-terminated names; failure yields null.
    unsafe {
        let lib = CString::new("libselinux.so.1").ok();
        let Some(lib) = lib else { return };
        let handle = libc::dlopen(lib.as_ptr(), libc::RTLD_LAZY);
        if handle.is_null() {
            log::warn!("setcon unavailable: libselinux.so.1 not loadable");
            return;
        }
        let func = libc::dlsym(handle, c"setcon".as_ptr());
        if func.is_null() {
            log::warn!("setcon unavailable: symbol missing");
            return;
        }
        let setcon: unsafe extern "C" fn(*const c_char) -> libc::c_int = std::mem::transmute(func);
        let Ok(lbl) = CString::new(label) else { return };
        if setcon(lbl.as_ptr()) != 0 {
            log::error!("setcon fail: {}", std::io::Error::last_os_error());
        }
    }
}

#[derive(Clone)]
pub struct HdcDaemonConfig {
    pub tcp_bind_addr: Option<SocketAddr>,
    pub udp_discovery_port: Option<u16>,
    /// Always-on LAN discovery switch (default `true` for `start_all`).
    pub udp_discovery_enabled: bool,
    pub known_hosts_path: PathBuf,
    pub sandbox_root: PathBuf,
    pub tmp_dir: PathBuf,
    pub jdwp_socket_path: Option<PathBuf>,
    /// JDWP registry is on by default (`--jdwp-socket` is an override, not a switch).
    pub jdwp_enabled: bool,
    pub force_auth_enable: Option<bool>,
    pub dev_name: Option<String>,
    pub heartbeat_enabled: bool,
    pub mode: DaemonMode,
    /// Explicit ephemeral/port override from `persist.hdc.port` or CLI.
    pub tcp_port: Option<u16>,
    pub uv_threads: usize,
    pub uart_device: Option<String>,
}

impl Default for HdcDaemonConfig {
    fn default() -> Self {
        let base_tmp = std::env::temp_dir();
        Self {
            tcp_bind_addr: None,
            udp_discovery_port: None,
            udp_discovery_enabled: true,
            known_hosts_path: default_known_hosts_path(),
            sandbox_root: PathBuf::from(SANDBOX_ROOT_DIR),
            tmp_dir: base_tmp,
            jdwp_socket_path: None,
            jdwp_enabled: true,
            force_auth_enable: None,
            dev_name: Some(get_hostname()),
            heartbeat_enabled: true,
            mode: DaemonMode::default(),
            tcp_port: None,
            uv_threads: DEFAULT_UV_THREADS,
            uart_device: None,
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

    /// Explicit UDP discovery bind port (0 selects an ephemeral test port).
    pub fn udp_discovery_port(mut self, port: u16) -> Self {
        self.config.udp_discovery_port = Some(port);
        self
    }

    /// Enables/disables UDP discovery (`start_all` enables it by default).
    pub fn udp_discovery_enabled(mut self, enabled: bool) -> Self {
        self.config.udp_discovery_enabled = enabled;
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

    pub fn jdwp_enabled(mut self, enabled: bool) -> Self {
        self.config.jdwp_enabled = enabled;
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

    pub fn daemon_mode(mut self, mode: DaemonMode) -> Self {
        self.config.mode = mode;
        self
    }

    pub fn tcp_port(mut self, port: u16) -> Self {
        self.config.tcp_port = Some(port);
        self
    }

    pub fn uv_threads(mut self, threads: usize) -> Self {
        self.config.uv_threads = threads;
        self
    }

    pub fn uart_device(mut self, path: impl Into<String>) -> Self {
        self.config.uart_device = Some(path.into());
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
            restart_requested: Arc::new(AtomicBool::new(false)),
        })
    }
}

/// Forks the daemon into the background (`BackgroundRun`, `main.cpp:128-144`).
///
/// Returns `true` in the child (caller should re-exec with `-forkchild`) and
/// `false` in the parent (caller should exit successfully). The child closes
/// file descriptors 0..64, matching upstream.
#[cfg(unix)]
pub fn detach_background() -> std::io::Result<bool> {
    // SAFETY: fork has no preconditions; the child only calls async-signal-safe
    // `close` before re-exec and never touches Rust state that could be locked.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if pid == 0 {
        for fd in 0..64 {
            // SAFETY: closing arbitrary low descriptors is safe and matches upstream.
            unsafe {
                libc::close(fd);
            }
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Non-Unix platforms cannot fork; `-b` degrades to foreground execution.
#[cfg(not(unix))]
pub fn detach_background() -> std::io::Result<bool> {
    Ok(true)
}
/// Handle returned by [`HdcDaemon::start_all`].
pub struct DaemonStartup {
    pub mode: DaemonMode,
    pub tcp_addr: Option<SocketAddr>,
    pub jdwp_socket: Option<PathBuf>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl DaemonStartup {
    /// Aborts all listener tasks (shutdown is normally driven through `HdcDaemon::shutdown`).
    pub fn abort(&mut self) {
        for handle in self.handles.drain(..) {
            handle.abort();
        }
    }

    /// Waits for all listener tasks to finish after [`HdcDaemon::shutdown`].
    pub async fn join(mut self) {
        for handle in self.handles.drain(..) {
            let _ = handle.await;
        }
    }
}

struct TaskHandle {
    tx: Option<mpsc::UnboundedSender<(u16, Vec<u8>)>>,
    abort: AbortHandle,
}

impl TaskHandle {
    fn send(
        &self,
        cmd: u16,
        payload: Vec<u8>,
    ) -> std::result::Result<(), mpsc::error::SendError<(u16, Vec<u8>)>> {
        match self.tx.as_ref() {
            Some(tx) => tx.send((cmd, payload)),
            None => Err(mpsc::error::SendError((cmd, payload))),
        }
    }

    /// Drops the command channel first (graceful task-loop exit / `stop()`), then
    /// aborts after a short grace period if the task is stuck in an await.
    fn cancel(mut self) {
        self.tx.take();
        let abort = self.abort;
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            abort.abort();
        });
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
    restart_requested: Arc<AtomicBool>,
}

impl HdcDaemon {
    pub fn builder() -> HdcDaemonBuilder {
        HdcDaemonBuilder::new()
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Shutdown watch receiver, used by the binary to wake on internal restarts.
    pub fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// True when a task (e.g. `UnityRootrun`) requested a daemon re-exec
    /// (`WantRestart`/`RestartDaemon`, `main.cpp:36-47,393-400`).
    pub fn want_restart(&self) -> bool {
        self.restart_requested.load(Ordering::SeqCst)
    }

    /// Clears `known_hosts` when `persist.hdc.daemon.auth_cancel=true`
    /// (`HdcDaemon::ClearKnownHosts`, `daemon.cpp:463-497`; called from `main.cpp:391`).
    pub fn clear_known_hosts(&self) {
        self.auth.clear_known_hosts_if_cancelled();
    }

    fn restart_callback(self: &Arc<Self>) -> Arc<dyn Fn() + Send + Sync> {
        let flag = Arc::clone(&self.restart_requested);
        let shutdown = self.shutdown_tx.clone();
        Arc::new(move || {
            flag.store(true, Ordering::SeqCst);
            let _ = shutdown.send(true);
        })
    }

    /// Starts the JDWP control socket unless explicitly disabled. `socket_path` is an
    /// override; without it Linux binds `\0ohjpid-control` and other hosts use a
    /// temp-directory filesystem socket.
    fn spawn_jdwp(self: &Arc<Self>) -> Option<PathBuf> {
        if !self.config.jdwp_enabled {
            return None;
        }
        #[cfg(unix)]
        {
            let reg = Arc::clone(&self.jdwp);
            let path = self.config.jdwp_socket_path.clone();
            let rx = self.shutdown_tx.subscribe();
            let exposed = path.clone().unwrap_or_else(|| {
                #[cfg(target_os = "linux")]
                {
                    // Abstract socket has no filesystem path.
                    PathBuf::from(format!("\0{JDWP_CONTROL_SOCKET_NAME}"))
                }
                #[cfg(not(target_os = "linux"))]
                {
                    std::env::temp_dir().join(format!("{JDWP_CONTROL_SOCKET_NAME}.sock"))
                }
            });
            tokio::spawn(async move {
                if let Err(e) = reg.listen_control(path, rx).await {
                    log::warn!("JDWP control listener stopped: {e}");
                }
            });
            Some(exposed)
        }
        #[cfg(not(unix))]
        {
            log::warn!("JDWP control socket unsupported on this platform");
            None
        }
    }

    fn spawn_tcp_accept_loop(
        self: &Arc<Self>,
        listener: DaemonTcpListener,
    ) -> tokio::task::JoinHandle<()> {
        let daemon = Arc::clone(self);
        let mut shut_rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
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
        })
    }

    fn spawn_udp_discovery(
        self: &Arc<Self>,
        port: u16,
        tcp_port: u16,
    ) -> tokio::task::JoinHandle<()> {
        let rx = self.shutdown_tx.subscribe();
        tokio::spawn(async move {
            if let Err(e) = serve_udp_discovery_responder(port, tcp_port, rx).await {
                log::warn!("UDP discovery unavailable on port {port}: {e}");
            }
        })
    }

    /// Starts TCP (+ always-on UDP discovery & JDWP) and returns bound TCP address.
    ///
    /// Test-oriented helper: UDP discovery only starts when an explicit port is set.
    pub async fn start_tcp_listener(
        self: &Arc<Self>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        self.clear_known_hosts();
        if self.config.jdwp_enabled {
            let _ = self.spawn_jdwp();
        }
        let bind_addr = self
            .config
            .tcp_bind_addr
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let listener = DaemonTcpListener::bind(bind_addr).await?;
        let bound = listener.local_addr();

        if let Some(udp_port) = self.config.udp_discovery_port {
            std::mem::drop(self.spawn_udp_discovery(udp_port, bound.port()));
        }

        let handle = self.spawn_tcp_accept_loop(listener);
        Ok((bound, handle))
    }

    /// `HdcDaemon::InitMod` equivalent: brings up every transport selected by
    /// `persist.hdc.mode*` / CLI overrides, plus the always-on JDWP control plane.
    ///
    /// TCP binds `0.0.0.0:${persist.hdc.port}` (0 => ephemeral), writes the actual
    /// port back, and starts UDP discovery on 8710 unless configured otherwise.
    pub async fn start_all(self: &Arc<Self>) -> Result<DaemonStartup> {
        self.clear_known_hosts();
        let mode = self.config.mode;
        let mut startup = DaemonStartup {
            mode,
            tcp_addr: None,
            jdwp_socket: self.spawn_jdwp(),
            handles: Vec::new(),
        };

        let tcp_enabled = mode.tcp || self.config.tcp_bind_addr.is_some();
        if tcp_enabled {
            let port = self
                .config
                .tcp_port
                .unwrap_or_else(|| resolve_daemon_properties(self.props.as_ref()).tcp_port);
            let bind_addr = self
                .config
                .tcp_bind_addr
                .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], port)));
            let listener = DaemonTcpListener::bind(bind_addr).await?;
            let bound = listener.local_addr();
            // daemon_tcp.cpp:153-160 writes the actual (possibly ephemeral) port back.
            let _ = self
                .props
                .set_prop("persist.hdc.port", &bound.port().to_string());
            if self.config.udp_discovery_enabled {
                let udp_port = self.config.udp_discovery_port.unwrap_or(DEFAULT_PORT);
                startup
                    .handles
                    .push(self.spawn_udp_discovery(udp_port, bound.port()));
            }
            startup.handles.push(self.spawn_tcp_accept_loop(listener));
            startup.tcp_addr = Some(bound);
        } else if self.config.jdwp_enabled {
            log::debug!("TCP disabled; only JDWP/other transports will start");
        }

        #[cfg(unix)]
        if mode.uart {
            let device = self
                .config
                .uart_device
                .clone()
                .unwrap_or_else(|| crate::transports::UART_HDC_NODE.to_string());
            let daemon = Arc::clone(self);
            let rx = self.shutdown_tx.subscribe();
            startup.handles.push(tokio::spawn(async move {
                crate::transports::DaemonUartListener::serve_device(daemon, device, rx).await;
            }));
        }

        #[cfg(target_os = "linux")]
        if mode.usb {
            let daemon = Arc::clone(self);
            let props = Arc::clone(&self.props);
            let rx = self.shutdown_tx.subscribe();
            startup.handles.push(tokio::spawn(async move {
                crate::transports::usb_ffs::serve_usb_ffs(daemon, props, rx).await;
            }));
        }
        #[cfg(not(target_os = "linux"))]
        if mode.usb {
            log::warn!("USB FunctionFS is only available on Linux");
        }

        #[cfg(target_os = "linux")]
        if mode.bridge {
            let daemon = Arc::clone(self);
            let mut rx = self.shutdown_tx.subscribe();
            let port = self.config.tcp_port.unwrap_or(0);
            startup.handles.push(tokio::spawn(async move {
                match crate::transports::BridgeDaemonListener::bind(port) {
                    Ok(mut listener) => loop {
                        tokio::select! {
                            _ = rx.changed() => break,
                            res = listener.accept() => match res {
                                Ok(transport) => {
                                    let d = Arc::clone(&daemon);
                                    tokio::spawn(async move {
                                        let _ = d.serve_transport(transport).await;
                                    });
                                }
                                Err(e) => {
                                    log::warn!("bridge accept failed: {e}");
                                    break;
                                }
                            }
                        }
                    },
                    Err(e) => log::warn!("bridge listener unavailable: {e}"),
                }
            }));
        }
        #[cfg(not(target_os = "linux"))]
        if mode.bridge {
            log::warn!("emulator bridge is only available on Linux");
        }

        Ok(startup)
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
        // Publish the pre-dialog `[E000002]` notice while `PostUIConfirm` blocks
        // (`daemon.cpp:617-624`).
        let (notify_tx, mut notify_rx) = mpsc::unbounded_channel();
        auth_state.notify = Some(Arc::new(ChannelAuthNotifySink { tx: notify_tx }));

        let (task_ev_tx, mut task_ev_rx) = mpsc::unbounded_channel::<(u32, TaskEvent)>();
        let mut tasks: HashMap<u32, TaskHandle> = HashMap::new();
        let mut shut_rx = self.shutdown_tx.subscribe();
        let mut hb_count: u64 = 0;

        loop {
            tokio::select! {
                _ = shut_rx.changed() => break,
                Some(notice) = notify_rx.recv() => {
                    if transport.send_frame(&notice).await.is_err() {
                        return Ok(());
                    }
                }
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
                        if let Some(task) = tasks.remove(&cid) {
                            task.cancel();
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
                        continue;
                    }

                    if cmd == HdcCommand::HeartbeatMsg as u16 {
                        // daemon.cpp:1267-1273: parse and log only; the host answers.
                        if let Ok(hb) = HeartbeatMsg::decode_from(&payload) {
                            hb_count = hb.heartbeat_count;
                        } else {
                            hb_count = hb_count.saturating_add(1);
                        }
                        if self.config.heartbeat_enabled {
                            log::debug!("recv heartbeat count {hb_count}");
                        }
                        continue;
                    }

                    // Control policy is evaluated before the auth gate, matching
                    // daemon.cpp:1238-1247 (`isNotIntercepted = CheckControl(...)`).
                    let control_allowed = self.check_control(cmd);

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
                    if !control_allowed {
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

                    if let Some(task) = tasks.get(&cid) {
                        match task.send(cmd, payload) {
                            Ok(()) => continue,
                            Err(e) => {
                                payload = e.0 .1;
                                if let Some(task) = tasks.remove(&cid) {
                                    task.cancel();
                                }
                            }
                        }
                    }

                    if let Some(task) = self.spawn_daemon_task(cid, auth_state.session_id, cmd, &task_ev_tx) {
                        let _ = task.send(cmd, payload);
                        tasks.insert(cid, task);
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
                            if let Some(task) = tasks.remove(&cid) {
                                task.cancel();
                            }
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

        // Channel/session teardown stops every spawned task, including JDWP trackers.
        for (_, task) in tasks.drain() {
            task.cancel();
        }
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
    ) -> Option<TaskHandle> {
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
        let spawned = match hcmd {
            // Owned here (rather than in `UnityTask`) so the registry watch loop is
            // cancelled with the channel: dropping `cmd_tx` closes `cmd_rx`.
            HdcCommand::JdwpTrack => {
                let jdwp = Arc::clone(&self.jdwp);
                let ctx_track = ctx.clone();
                tokio::spawn(async move {
                    let Some((_, payload)) = cmd_rx.recv().await else {
                        return;
                    };
                    let filter = TrackFilter::from_payload(&String::from_utf8_lossy(&payload));
                    let mut rx = jdwp.subscribe();
                    let loop_ctx = ctx_track.clone();
                    tokio::select! {
                        _ = async {
                            loop {
                                loop_ctx.echo_raw(jdwp.format_track_frame(filter).into_bytes());
                                if rx.changed().await.is_err() {
                                    break;
                                }
                            }
                        } => {}
                        // Channel close / task cancellation drops the sender.
                        _ = cmd_rx.recv() => {}
                    }
                    ctx_track.finish();
                })
            }
            HdcCommand::UnityExecute
            | HdcCommand::UnityExecuteEx
            | HdcCommand::UnityRemount
            | HdcCommand::UnityReboot
            | HdcCommand::UnityRunmode
            | HdcCommand::UnityHilog
            | HdcCommand::UnityRootrun
            | HdcCommand::UnityBugreportInit
            | HdcCommand::JdwpList => {
                let props = Arc::clone(&self.props);
                let jdwp = Arc::clone(&self.jdwp);
                let sandbox_root = self.config.sandbox_root.clone();
                // Rootrun restart parity (`daemon_unity.cpp:466-485` -> `main.cpp:393-400`).
                let restart_cb = self.restart_callback();
                let mut task = UnityTask::new(ctx, props, jdwp, sandbox_root, Some(restart_cb));
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                })
            }
            HdcCommand::ShellInit | HdcCommand::ShellData => {
                let mut task = ShellTask::new(ctx, self.config.sandbox_root.clone())
                    .with_properties(Arc::clone(&self.props));
                tokio::spawn(async move {
                    while let Some((c, p)) = cmd_rx.recv().await {
                        if !task.command_dispatch(c, &p).await {
                            break;
                        }
                    }
                    task.stop();
                })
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
                })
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
                })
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
                })
            }
            HdcCommand::FlashdUpdateInit
            | HdcCommand::FlashdFlashInit
            | HdcCommand::FlashdCheck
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
                })
            }
            _ => return None,
        };
        Some(TaskHandle {
            tx: Some(cmd_tx),
            abort: spawned.abort_handle(),
        })
    }
}
