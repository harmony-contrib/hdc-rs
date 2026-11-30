//! Daemon interactive PTY shell (`src/daemon/shell.cpp`):
//! - Parses optional binary `TlvBuf` (`CMD_SHELL_INIT` with bundle tag / `-b <bundle>`)
//! - Resolves the active OS account debug root (`daemon_base.cpp:30-83`, default 100)
//! - Spawns the shell as a login shell (`argv[0] == "-"`) attached to a POSIX PTY
//! - Applies device hardening (`oom_score_adj=0`, SELinux label, HOME/chdir, history env)
//! - Handles `0x03` (`Ctrl+C`) -> `SIGINT` to foreground pgrp (`tcgetpgrp`)
//! - Kills and reaps the child on stop / client disconnect

#[cfg(unix)]
use crate::platform;
use crate::providers::SystemPropertyProvider;
use hdc_core::tasks::{split_command_to_args, TaskContext};
use hdc_proto::constants::DEBUG_BUNDLE_PATH;
use hdc_proto::enums::{HdcCommand, MessageLevel, ShellExecuteTag};
use hdc_proto::error_codes::check_bundle_name;
use hdc_proto::{registered_shell_tags, TlvBuf};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;

/// Default user id used when the active account cannot be determined
/// (`DEFAULT_USER_ID` in `daemon_base.cpp`).
pub const DEFAULT_USER_ID: i32 = 100;

/// Resolves the active OS account id (`OsAccountManager::QueryActiveOsAccountIds`).
pub trait ActiveUserProvider: Send + Sync {
    fn active_user_id(&self) -> i32;
}

/// Discovers the active OS account ID (`daemon_base.cpp:30-83`), probing `/mnt/debug/<uid>/debug_hap`
/// on OpenHarmony devices and defaulting to `100` (`DEFAULT_USER_ID`) when unavailable.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultActiveUserProvider;

impl ActiveUserProvider for DefaultActiveUserProvider {
    fn active_user_id(&self) -> i32 {
        #[cfg(target_os = "linux")]
        {
            let debug_base = Path::new(DEBUG_BUNDLE_PATH);
            if debug_base.is_dir() && !debug_base.join("100/debug_hap").exists() {
                if let Ok(entries) = std::fs::read_dir(debug_base) {
                    let mut uids: Vec<i32> = entries
                        .filter_map(|e| e.ok())
                        .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
                        .filter(|&id| id >= 100 && debug_base.join(format!("{id}/debug_hap")).is_dir())
                        .collect();
                    uids.sort_unstable();
                    if let Some(&first) = uids.first() {
                        return first;
                    }
                }
            }
        }
        DEFAULT_USER_ID
    }
}

/// Fixed user id (tests / embedders).
#[derive(Debug, Clone, Copy)]
pub struct StaticActiveUserProvider(pub i32);

impl ActiveUserProvider for StaticActiveUserProvider {
    fn active_user_id(&self) -> i32 {
        self.0
    }
}

/// Resolves `<DEBUG_BUNDLE_PATH><user>/debug_hap/<bundle>`, rejecting a symlinked
/// debug root and missing/unsafe bundles (`HdcDaemonBase::CheckBundlePath`), while
/// falling back across active multi-user `/mnt/debug/<uid>/debug_hap/` accounts when
/// using the default device debug root.
pub fn resolve_bundle_path(sandbox_root: &Path, bundle: &str, user_id: i32) -> Option<PathBuf> {
    if !check_bundle_name(bundle) {
        return None;
    }
    let default_root = Path::new(hdc_proto::constants::SANDBOX_ROOT_DIR);
    let is_device_default = sandbox_root.as_os_str().is_empty() || sandbox_root == default_root;
    let primary_root = if is_device_default {
        PathBuf::from(format!("{DEBUG_BUNDLE_PATH}{user_id}/debug_hap/"))
    } else {
        sandbox_root.to_path_buf()
    };

    let check_candidate = |root: &Path| -> Option<PathBuf> {
        match std::fs::symlink_metadata(root) {
            Ok(meta) if meta.file_type().is_symlink() => return None,
            Ok(_) => {}
            Err(_) => return None,
        }
        let target = root.join(bundle);
        target.exists().then_some(target)
    };

    if let Some(found) = check_candidate(&primary_root) {
        return Some(found);
    }

    if is_device_default {
        let debug_base = Path::new(DEBUG_BUNDLE_PATH);
        if let Ok(entries) = std::fs::read_dir(debug_base) {
            let mut uids: Vec<i32> = entries
                .filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
                .filter(|&id| id != user_id && id >= 0)
                .collect();
            uids.sort_unstable();
            for uid in uids {
                let candidate_root = PathBuf::from(format!("{DEBUG_BUNDLE_PATH}{uid}/debug_hap/"));
                if let Some(found) = check_candidate(&candidate_root) {
                    return Some(found);
                }
            }
        }
    }
    None
}

pub struct ShellTask {
    ctx: TaskContext,
    sandbox_root: PathBuf,
    props: Option<Arc<dyn SystemPropertyProvider>>,
    user_provider: Arc<dyn ActiveUserProvider>,
    #[cfg(unix)]
    pty_master: Option<std::os::unix::io::RawFd>,
    #[cfg(unix)]
    child_pid: Option<Arc<std::sync::atomic::AtomicI32>>,
    stdin_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    child_started: bool,
}

impl ShellTask {
    pub fn new(ctx: TaskContext, sandbox_root: PathBuf) -> Self {
        Self {
            ctx,
            sandbox_root,
            props: None,
            user_provider: Arc::new(DefaultActiveUserProvider),
            #[cfg(unix)]
            pty_master: None,
            #[cfg(unix)]
            child_pid: None,
            stdin_tx: None,
            child_started: false,
        }
    }

    /// Supplies device properties for SELinux label selection and shell history.
    pub fn with_properties(mut self, props: Arc<dyn SystemPropertyProvider>) -> Self {
        self.props = Some(props);
        self
    }

    /// Overrides the active-user lookup used for the bundle debug root.
    pub fn with_user_provider(mut self, provider: Arc<dyn ActiveUserProvider>) -> Self {
        self.user_provider = provider;
        self
    }

    pub fn stop(&mut self) {
        self.stdin_tx.take();
        #[cfg(unix)]
        {
            // `HdcShell::StopTask`: SIGKILL the shell and reap it.
            if let Some(pid) = self.child_pid.take() {
                let pid = pid.swap(0, std::sync::atomic::Ordering::SeqCst);
                if pid > 0 {
                    // SAFETY: pid names our child until the reader thread reaps it;
                    // it swaps the shared id to 0 immediately after `wait()`.
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                        libc::waitpid(pid, std::ptr::null_mut(), 0);
                    }
                }
            }
            if let Some(fd) = self.pty_master.take() {
                // SAFETY: closing master pty fd once when stopping shell task.
                unsafe {
                    libc::close(fd);
                }
            }
        }
    }

    pub async fn command_dispatch(&mut self, command: u16, payload: &[u8]) -> bool {
        match HdcCommand::try_from_u16(command) {
            Some(HdcCommand::ShellInit) => {
                if self.child_started {
                    return false;
                }
                let bundle = match parse_shell_init_bundle(payload) {
                    Ok(b) => b,
                    Err(msg) => {
                        self.ctx.echo(MessageLevel::Fail, msg);
                        self.ctx.finish();
                        return false;
                    }
                };
                if let Some(ref b) = bundle {
                    let user = self.user_provider.active_user_id();
                    let Some(target_dir) = resolve_bundle_path(&self.sandbox_root, b, user) else {
                        self.ctx.echo(
                            MessageLevel::Fail,
                            format!("[E003001] Invalid bundle name: {b}"),
                        );
                        self.ctx.finish();
                        return false;
                    };
                    self.start_pty_shell(Some(target_dir))
                } else {
                    self.start_pty_shell(None)
                }
            }
            Some(HdcCommand::ShellData) => {
                if !self.child_started || payload.is_empty() {
                    return false;
                }
                #[cfg(unix)]
                if payload.len() == 1 && payload[0] == 0x03 {
                    if let Some(master_fd) = self.pty_master {
                        // SAFETY: send SIGINT to active pty foreground process group.
                        unsafe {
                            let pgid = libc::tcgetpgrp(master_fd);
                            if pgid > 1 {
                                libc::kill(pgid, libc::SIGINT);
                            }
                        }
                        return true;
                    }
                }
                if let Some(ref tx) = self.stdin_tx {
                    let _ = tx.send(payload.to_vec());
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    #[cfg(unix)]
    fn start_pty_shell(&mut self, work_dir: Option<PathBuf>) -> bool {
        use std::os::unix::io::FromRawFd;
        use std::os::unix::process::CommandExt;

        let mut master: libc::c_int = -1;
        let mut slave: libc::c_int = -1;
        // SAFETY: standard POSIX openpty with valid stack integers.
        if unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        } != 0
        {
            self.ctx
                .echo(MessageLevel::Fail, "Shell initialize failed (openpty)");
            self.ctx.finish();
            return false;
        }

        let shell_bin = if std::path::Path::new("/system/bin/sh").exists() {
            "/system/bin/sh"
        } else {
            "/bin/sh"
        };

        let mut cmd = std::process::Command::new(shell_bin);
        // Upstream `execl(cmd, cmd, "-", NULL)`: a login shell.
        cmd.arg0("-");
        cmd.env("TERM", "xterm-256color");

        let selinux_label = self
            .props
            .as_deref()
            .and_then(platform::select_selinux_label);
        if let Some(history) = self.history_file() {
            cmd.env("HISTFILE", history);
            cmd.env("HISTFILESIZE", "20000");
        }

        let home = std::env::var_os("HOME");
        let work_dir = work_dir.map(|dir| dir.into_os_string());

        // SAFETY: duplicate slave pty into child stdio and attach controlling terminal.
        unsafe {
            let s_fd = slave;
            let m_fd = master;
            let label = selinux_label.clone();
            cmd.pre_exec(move || {
                libc::close(m_fd);
                libc::setsid();
                if let Some(label) = label.as_deref() {
                    platform::apply_selinux_label(label);
                }
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                libc::ioctl(s_fd, libc::TIOCSCTTY as _, 0);
                libc::dup2(s_fd, libc::STDIN_FILENO);
                libc::dup2(s_fd, libc::STDOUT_FILENO);
                libc::dup2(s_fd, libc::STDERR_FILENO);
                if s_fd > libc::STDERR_FILENO {
                    libc::close(s_fd);
                }
                set_oom_score_adj();
                chdir_like_upstream(work_dir.as_deref(), home.as_deref());
                Ok(())
            });
        }

        let child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                unsafe {
                    libc::close(master);
                    libc::close(slave);
                }
                self.ctx
                    .echo(MessageLevel::Fail, format!("Shell initialize failed: {e}"));
                self.ctx.finish();
                return false;
            }
        };
        unsafe {
            libc::close(slave);
        }

        self.child_pid = Some(Arc::new(std::sync::atomic::AtomicI32::new(
            child.id() as i32
        )));
        self.pty_master = Some(master);
        self.child_started = true;

        // SAFETY: dup master fd for separate blocking read/write halves cleanly.
        let read_fd = unsafe { libc::dup(master) };
        let write_fd = unsafe { libc::dup(master) };
        let (stdin_tx, mut stdin_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        self.stdin_tx = Some(stdin_tx);

        // Writer thread
        std::thread::spawn(move || {
            use std::io::Write;
            let mut f = unsafe { std::fs::File::from_raw_fd(write_fd) };
            while let Some(chunk) = stdin_rx.blocking_recv() {
                if f.write_all(&chunk).is_err() {
                    break;
                }
                let _ = f.flush();
            }
        });

        // Reader + child waiter thread
        let ctx = self.ctx.clone();
        let child_pid = self
            .child_pid
            .as_ref()
            .map(Arc::clone)
            .expect("child pid recorded before spawn");
        std::thread::spawn(move || {
            use std::io::Read;
            let mut f = unsafe { std::fs::File::from_raw_fd(read_fd) };
            let mut buf = [0u8; 4096];
            loop {
                match f.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => ctx.echo_raw(buf[..n].to_vec()),
                }
            }
            let mut ch = child;
            let _ = ch.wait();
            // The pid is no longer valid for signalling after reaping.
            child_pid.store(0, std::sync::atomic::Ordering::SeqCst);
            ctx.finish();
        });

        true
    }

    #[cfg(not(unix))]
    fn start_pty_shell(&mut self, _work_dir: Option<PathBuf>) -> bool {
        self.ctx.echo(
            MessageLevel::Fail,
            "PTY shell unsupported on Windows daemon",
        );
        self.ctx.finish();
        false
    }

    /// `HDC_SUPPORT_REPORT_COMMAND_EVENT` history file under `/data/local/tmp/ecd/`.
    #[cfg(unix)]
    fn history_file(&self) -> Option<String> {
        let props = self.props.as_deref()?;
        if props
            .get_prop("persist.hdc.shell_history.enable")
            .as_deref()
            != Some("true")
        {
            return None;
        }
        // Use a stable 16-hex-char name derived from the session id. (Upstream
        // hashes SHA-512; any stable name serves the same shell-history role.)
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for b in self.ctx.session_id.to_string().bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        Some(format!("/data/local/tmp/ecd/{hash:016x}"))
    }
}

/// Linux `oom_score_adj=0` for the shell (`shell.cpp:224-230`).
#[cfg(unix)]
fn set_oom_score_adj() {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::FromRawFd;
        // SAFETY: open/write/close on a literal path inside the forked child.
        unsafe {
            let path = b"/proc/self/oom_score_adj\0";
            let fd = libc::open(path.as_ptr().cast(), libc::O_WRONLY);
            if fd >= 0 {
                let mut f = std::fs::File::from_raw_fd(fd);
                use std::io::Write;
                let _ = f.write_all(b"0");
            }
        }
    }
}

/// Upstream `ChildForkDo` working-directory selection: bundle dir, else HOME, else `/`.
#[cfg(unix)]
fn chdir_like_upstream(work_dir: Option<&std::ffi::OsStr>, home: Option<&std::ffi::OsStr>) {
    use std::os::unix::ffi::OsStrExt;

    let chdir = |dir: &std::ffi::OsStr| {
        let Ok(c) = std::ffi::CString::new(dir.as_bytes()) else {
            return false;
        };
        // SAFETY: valid NUL-terminated path.
        unsafe { libc::chdir(c.as_ptr()) == 0 }
    };
    if work_dir.is_some_and(chdir) {
        return;
    }
    if home.is_some_and(chdir) {
        return;
    }
    if let Ok(root) = std::ffi::CString::new("/") {
        // SAFETY: literal valid path.
        unsafe {
            libc::chdir(root.as_ptr());
        }
    }
}

fn parse_shell_init_bundle(payload: &[u8]) -> Result<Option<String>, String> {
    if payload.is_empty() {
        return Ok(None);
    }
    if payload.len() >= 8 {
        if let Ok(tlv) = TlvBuf::from_bytes_with_valid_tags(payload, registered_shell_tags()) {
            if !tlv.contain_invalid_tag() {
                if let Some(bundle) = tlv.find_str(ShellExecuteTag::Bundle as u32) {
                    return Ok(Some(bundle));
                }
            }
        }
    }
    let raw = String::from_utf8_lossy(payload)
        .trim_end_matches('\0')
        .to_string();
    let args = split_command_to_args(&raw);
    for (idx, arg) in args.iter().enumerate() {
        if arg == "-b" {
            return args
                .get(idx + 1)
                .cloned()
                .map(Some)
                .ok_or_else(|| "[E003005] The parameter is missing".to_string());
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn bundle_path_rejects_symlinked_debug_root() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real");
        let _link = tmp.path().join("link");
        std::fs::create_dir_all(real.join("com.example.app")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &_link).unwrap();
        #[cfg(unix)]
        assert!(resolve_bundle_path(&_link, "com.example.app", DEFAULT_USER_ID).is_none());

        assert!(resolve_bundle_path(&real, "com.example.app", DEFAULT_USER_ID).is_some());
        assert!(resolve_bundle_path(&real, "missing.app", DEFAULT_USER_ID).is_none());
        assert!(resolve_bundle_path(&real, "a;b", DEFAULT_USER_ID).is_none());
    }

    #[test]
    fn active_user_default_is_100() {
        assert_eq!(DefaultActiveUserProvider.active_user_id(), 100);
        assert_eq!(StaticActiveUserProvider(200).active_user_id(), 200);
    }
}
