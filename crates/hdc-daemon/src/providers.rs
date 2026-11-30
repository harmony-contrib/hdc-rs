//! Pluggable platform providers allowing `hdc-daemon` to run seamlessly on real
//! OpenHarmony hardware (`libbegetutil.z.so`, `/system/bin/bm`, `/system/bin/hdcd_user_permit`,
//! `/dev/block/by-name/*`, `/data/updater/*`) as well as host simulation/testing harnesses.

use hdc_core::crypto::keys::get_hostname;
use hdc_proto::error_codes::check_path_traversal;
use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Authorization decision returned by [`AuthConfirmProvider`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPermit {
    Refuse,
    AllowOnce,
    AllowForever,
}

/// System parameter provider abstraction (`SystemDepend::GetDevItem` / `SetDevItem`).
pub trait SystemPropertyProvider: Send + Sync {
    fn get_prop(&self, key: &str) -> Option<String>;
    fn set_prop(&self, key: &str, value: &str) -> bool;
}

/// In-memory system property store pre-populated with safe OpenHarmony daemon defaults.
#[derive(Debug)]
pub struct MemoryPropertyStore {
    props: Mutex<HashMap<String, String>>,
}

impl Default for MemoryPropertyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryPropertyStore {
    pub fn new() -> Self {
        let mut map = HashMap::new();
        map.insert("const.hdc.secure".to_string(), "0".to_string());
        map.insert("const.boot.oemmode".to_string(), "rd".to_string());
        map.insert("persist.hdc.auth_bypass".to_string(), "0".to_string());
        map.insert("persist.hdc.control.shell".to_string(), "true".to_string());
        map.insert("persist.hdc.control.file".to_string(), "true".to_string());
        map.insert("persist.hdc.control.fport".to_string(), "true".to_string());
        map.insert("persist.hdc.root".to_string(), "1".to_string());
        map.insert("const.product.name".to_string(), get_hostname());
        Self {
            props: Mutex::new(map),
        }
    }

    pub fn with_secure(self, secure: bool) -> Self {
        self.set_prop("const.hdc.secure", if secure { "1" } else { "0" });
        self
    }
}

impl SystemPropertyProvider for MemoryPropertyStore {
    fn get_prop(&self, key: &str) -> Option<String> {
        self.props.lock().ok()?.get(key).cloned()
    }

    fn set_prop(&self, key: &str, value: &str) -> bool {
        if let Ok(mut guard) = self.props.lock() {
            guard.insert(key.to_string(), value.to_string());
            true
        } else {
            false
        }
    }
}

/// Real device property store backed by OpenHarmony `libbegetutil.z.so` (`GetParameter` /
/// `SetParameter` resolved at runtime via `dlopen`/`dlsym`) with `param get`/`param set`
/// CLI fallback (`SystemDepend::GetDevItem` / `SetDevItem`).
///
/// Only immutable `const.*` properties are cached across calls; mutable `persist.*`,
/// `ohos.*`, and `sys.*` keys are queried live so external changes (`hdcd_user_permit`,
/// Settings UI toggles, MDM policies) take effect immediately.
#[derive(Debug, Default)]
pub struct SystemPropertyStore {
    const_cache: Mutex<HashMap<String, String>>,
    fallback_local: Mutex<HashMap<String, String>>,
}

impl SystemPropertyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[cfg(target_os = "linux")]
mod begetutil_dyn {
    use std::ffi::{c_char, c_int, c_uint, CStr, CString};
    use std::sync::OnceLock;

    type GetParameterFn =
        unsafe extern "C" fn(*const c_char, *const c_char, *mut c_char, c_uint) -> c_int;
    type SetParameterFn = unsafe extern "C" fn(*const c_char, *const c_char) -> c_int;

    struct BegetApi {
        get_param: GetParameterFn,
        set_param: SetParameterFn,
    }

    fn api() -> Option<&'static BegetApi> {
        static API: OnceLock<Option<BegetApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            for soname in [c"libbegetutil.z.so", c"libbegetutil.so"] {
                let handle = libc::dlopen(soname.as_ptr(), libc::RTLD_LAZY);
                if handle.is_null() {
                    continue;
                }
                let g = libc::dlsym(handle, c"GetParameter".as_ptr());
                let s = libc::dlsym(handle, c"SetParameter".as_ptr());
                if !g.is_null() && !s.is_null() {
                    return Some(BegetApi {
                        get_param: std::mem::transmute::<*mut libc::c_void, GetParameterFn>(g),
                        set_param: std::mem::transmute::<*mut libc::c_void, SetParameterFn>(s),
                    });
                }
            }
            None
        })
        .as_ref()
    }

    pub fn get_parameter(key: &str) -> Option<String> {
        let api = api()?;
        let c_key = CString::new(key).ok()?;
        let mut buf: [c_char; 512] = [0; 512];
        // SAFETY: `c_key` is NUL-terminated, `def` is NULL so unset keys return < 0,
        // and `buf` has capacity 512 bytes.
        let rc =
            unsafe { (api.get_param)(c_key.as_ptr(), std::ptr::null(), buf.as_mut_ptr(), 512) };
        if rc <= 0 {
            return None;
        }
        let val = unsafe { CStr::from_ptr(buf.as_ptr()) }
            .to_string_lossy()
            .trim()
            .to_string();
        (!val.is_empty()).then_some(val)
    }

    pub fn set_parameter(key: &str, value: &str) -> Option<bool> {
        let api = api()?;
        let c_key = CString::new(key).ok()?;
        let c_val = CString::new(value).ok()?;
        // SAFETY: both `c_key` and `c_val` are valid NUL-terminated C strings.
        let rc = unsafe { (api.set_param)(c_key.as_ptr(), c_val.as_ptr()) };
        Some(rc == 0)
    }
}

impl SystemPropertyProvider for SystemPropertyStore {
    fn get_prop(&self, key: &str) -> Option<String> {
        let is_const = key.starts_with("const.");
        if is_const {
            if let Some(cached) = self.const_cache.lock().ok()?.get(key).cloned() {
                return Some(cached);
            }
        }

        #[cfg(target_os = "linux")]
        {
            if let Some(val) = begetutil_dyn::get_parameter(key) {
                if is_const {
                    if let Ok(mut guard) = self.const_cache.lock() {
                        guard.insert(key.to_string(), val.clone());
                    }
                }
                return Some(val);
            }
            if let Ok(output) = std::process::Command::new("param")
                .args(["get", key])
                .output()
            {
                if output.status.success() {
                    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if !value.is_empty() && !value.contains("not found") {
                        if is_const {
                            if let Ok(mut guard) = self.const_cache.lock() {
                                guard.insert(key.to_string(), value.clone());
                            }
                        }
                        return Some(value);
                    }
                }
            }
        }

        self.fallback_local.lock().ok()?.get(key).cloned()
    }

    fn set_prop(&self, key: &str, value: &str) -> bool {
        if key.starts_with("const.") {
            if let Ok(mut guard) = self.const_cache.lock() {
                guard.insert(key.to_string(), value.to_string());
            }
        }

        #[cfg(target_os = "linux")]
        {
            if begetutil_dyn::set_parameter(key, value) == Some(true) {
                return true;
            }
            if let Ok(out) = std::process::Command::new("param")
                .args(["set", key, value])
                .output()
            {
                if out.status.success() {
                    return true;
                }
            }
        }

        if let Ok(mut guard) = self.fallback_local.lock() {
            guard.insert(key.to_string(), value.to_string());
            true
        } else {
            false
        }
    }
}

/// True when the process is running on an OpenHarmony device profile.
pub fn is_device_profile() -> bool {
    cfg!(target_os = "linux")
        && (PathBuf::from("/data/service/el1/public").exists()
            || PathBuf::from("/system/bin/param").exists()
            || std::env::var_os("HDC_RS_DEVICE_PROFILE").is_some())
}

/// Chooses the real device property store on OpenHarmony, otherwise the safe host
/// simulation store (tests/desktop keep working without a property service).
pub fn default_property_store() -> Arc<dyn SystemPropertyProvider> {
    if is_device_profile() {
        Arc::new(SystemPropertyStore::new())
    } else {
        Arc::new(MemoryPropertyStore::new())
    }
}

/// Interactive confirmation provider (`PostUIConfirm` / `hdcd_user_permit` equivalent).
pub trait AuthConfirmProvider: Send + Sync {
    fn confirm<'a>(&'a self, hostname: &'a str, pubkey_pem: &'a str) -> BoxFuture<'a, UserPermit>;
}

/// Fixed authorization policy provider (for automated daemons and test fixtures).
#[derive(Debug, Clone)]
pub struct StaticAuthConfirm {
    pub permit: UserPermit,
    pub observed: Arc<Mutex<Vec<(String, String)>>>,
}

impl StaticAuthConfirm {
    pub fn new(permit: UserPermit) -> Self {
        Self {
            permit,
            observed: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl AuthConfirmProvider for StaticAuthConfirm {
    fn confirm<'a>(&'a self, hostname: &'a str, pubkey_pem: &'a str) -> BoxFuture<'a, UserPermit> {
        let host = hostname.to_string();
        let pk = pubkey_pem.to_string();
        Box::pin(async move {
            if let Ok(mut guard) = self.observed.lock() {
                guard.push((host, pk));
            }
            self.permit
        })
    }
}

/// Real device UI confirmation provider invoking `/system/bin/hdcd_user_permit` and polling
/// `persist.hdc.daemon.auth_result` (`PostUIConfirm`, `daemon.cpp:585-672`), with graceful
/// fallback to `fallback_permit` when `hdcd_user_permit` is absent on host environments.
pub struct DeviceAuthConfirmProvider {
    props: Arc<dyn SystemPropertyProvider>,
    permit_bin: PathBuf,
    timeout: Duration,
    fallback_permit: UserPermit,
}

impl DeviceAuthConfirmProvider {
    pub const DEFAULT_PERMIT_BIN: &'static str = "/system/bin/hdcd_user_permit";

    pub fn new(props: Arc<dyn SystemPropertyProvider>) -> Self {
        Self {
            props,
            permit_bin: PathBuf::from(Self::DEFAULT_PERMIT_BIN),
            timeout: Duration::from_secs(120),
            fallback_permit: UserPermit::AllowOnce,
        }
    }

    pub fn with_permit_bin(mut self, path: impl Into<PathBuf>) -> Self {
        self.permit_bin = path.into();
        self
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn with_fallback(mut self, fallback: UserPermit) -> Self {
        self.fallback_permit = fallback;
        self
    }
}

impl AuthConfirmProvider for DeviceAuthConfirmProvider {
    fn confirm<'a>(&'a self, _hostname: &'a str, _pubkey_pem: &'a str) -> BoxFuture<'a, UserPermit> {
        Box::pin(async move {
            if !self.permit_bin.exists() {
                return self.fallback_permit;
            }
            let mut child_opt = tokio::process::Command::new(&self.permit_bin)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .ok();

            let deadline = tokio::time::Instant::now() + self.timeout;
            loop {
                match self
                    .props
                    .get_prop("persist.hdc.daemon.auth_result")
                    .as_deref()
                    .map(str::trim)
                {
                    Some("auth_result:0") => {
                        if let Some(ref mut c) = child_opt {
                            let _ = c.start_kill();
                        }
                        return UserPermit::Refuse;
                    }
                    Some("auth_result:1") => {
                        if let Some(ref mut c) = child_opt {
                            let _ = c.start_kill();
                        }
                        return UserPermit::AllowOnce;
                    }
                    Some("auth_result:2") => {
                        if let Some(ref mut c) = child_opt {
                            let _ = c.start_kill();
                        }
                        return UserPermit::AllowForever;
                    }
                    _ => {}
                }

                if let Some(ref mut child) = child_opt {
                    if let Ok(Some(_status)) = child.try_wait() {
                        // Re-check property one final time right after UI helper exits.
                        return match self
                            .props
                            .get_prop("persist.hdc.daemon.auth_result")
                            .as_deref()
                            .map(str::trim)
                        {
                            Some("auth_result:1") => UserPermit::AllowOnce,
                            Some("auth_result:2") => UserPermit::AllowForever,
                            _ => UserPermit::Refuse,
                        };
                    }
                }

                if tokio::time::Instant::now() >= deadline {
                    if let Some(ref mut c) = child_opt {
                        let _ = c.start_kill();
                    }
                    return UserPermit::Refuse;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
    }
}

/// Default authorization confirmation provider: uses `/system/bin/hdcd_user_permit` on
/// OpenHarmony devices and `StaticAuthConfirm(AllowOnce)` on desktop simulation.
pub fn default_auth_confirm(props: Arc<dyn SystemPropertyProvider>) -> Arc<dyn AuthConfirmProvider> {
    if is_device_profile() {
        Arc::new(DeviceAuthConfirmProvider::new(props))
    } else {
        Arc::new(StaticAuthConfirm::new(UserPermit::AllowOnce))
    }
}

/// Application installation/uninstallation executor (`bm install` / `bm uninstall`).
pub trait BmExecutor: Send + Sync {
    fn install<'a>(
        &'a self,
        options: &'a str,
        package_path: &'a str,
    ) -> BoxFuture<'a, (i32, String)>;
    fn uninstall<'a>(
        &'a self,
        options: &'a str,
        package_name: &'a str,
    ) -> BoxFuture<'a, (i32, String)>;
}

#[derive(Debug, Clone)]
pub struct BmCallRecord {
    pub is_install: bool,
    pub options: String,
    pub target: String,
}

/// Uses `/system/bin/bm` when running on OpenHarmony, or simulates `bm` cleanly on host OS/tests.
#[derive(Debug, Default)]
pub struct SystemOrSimBmExecutor {
    pub history: Mutex<Vec<BmCallRecord>>,
    pub force_simulate: bool,
}

impl SystemOrSimBmExecutor {
    pub fn simulated() -> Self {
        Self {
            history: Mutex::new(Vec::new()),
            force_simulate: true,
        }
    }
}

impl BmExecutor for SystemOrSimBmExecutor {
    fn install<'a>(
        &'a self,
        options: &'a str,
        package_path: &'a str,
    ) -> BoxFuture<'a, (i32, String)> {
        let opts = options.to_string();
        let pkg = package_path.to_string();
        Box::pin(async move {
            if let Ok(mut h) = self.history.lock() {
                h.push(BmCallRecord {
                    is_install: true,
                    options: opts.clone(),
                    target: pkg.clone(),
                });
            }
            if !self.force_simulate && PathBuf::from("/system/bin/bm").exists() {
                return run_bm_cli("install", &opts, "-p", &pkg).await;
            }
            (0, "install bundle successfully.".to_string())
        })
    }

    fn uninstall<'a>(
        &'a self,
        options: &'a str,
        package_name: &'a str,
    ) -> BoxFuture<'a, (i32, String)> {
        let opts = options.to_string();
        let pkg = package_name.to_string();
        Box::pin(async move {
            if let Ok(mut h) = self.history.lock() {
                h.push(BmCallRecord {
                    is_install: false,
                    options: opts.clone(),
                    target: pkg.clone(),
                });
            }
            if !self.force_simulate && PathBuf::from("/system/bin/bm").exists() {
                return run_bm_cli("uninstall", &opts, "-n", &pkg).await;
            }
            (0, "uninstall bundle successfully.".to_string())
        })
    }
}

/// Builds the `bm` argv, injecting the implicit target flag only when the caller's
/// options do not already select it (`PackageShell`, `daemon_app.cpp:201-210`).
fn build_bm_argv(sub: &str, opts: &str, implicit_flag: &str, target: &str) -> Vec<String> {
    let parts: Vec<&str> = opts.split_whitespace().collect();
    let has_implicit = parts.contains(&implicit_flag);
    let mut args = Vec::with_capacity(parts.len() + 3);
    args.push(sub.to_string());
    args.extend(parts.into_iter().map(str::to_string));
    if !has_implicit {
        args.push(implicit_flag.to_string());
    }
    args.push(target.to_string());
    args
}

async fn run_bm_cli(sub: &str, opts: &str, implicit_flag: &str, target: &str) -> (i32, String) {
    let argv = build_bm_argv(sub, opts, implicit_flag, target);
    let mut cmd = tokio::process::Command::new("/system/bin/bm");
    cmd.args(&argv[1..]);
    match cmd.output().await {
        Ok(out) => {
            let code = out.status.code().unwrap_or(1);
            let mut msg = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.stderr.is_empty() {
                msg.push_str(&String::from_utf8_lossy(&out.stderr));
            }
            (code, msg.trim().to_string())
        }
        Err(e) => (1, format!("execute bm failed: {e}")),
    }
}

/// Partition flashing / updater backend (`CMD_FLASHD_*`).
pub trait FlashBackend: Send + Sync {
    fn update_package<'a>(
        &'a self,
        data: &'a [u8],
        filename: &'a str,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn flash_partition<'a>(
        &'a self,
        partition: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>>;
    fn erase_partition<'a>(&'a self, partition: &'a str) -> BoxFuture<'a, Result<(), String>>;
    fn format_partition<'a>(
        &'a self,
        partition: &'a str,
        fs_type: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>>;

    /// File-backed OTA staging hook used by `FlashdTask` when payloads are spooled to disk.
    fn update_package_file<'a>(
        &'a self,
        staged_path: &'a Path,
        filename: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let bytes = std::fs::read(staged_path)
                .map_err(|e| format!("read staged update package failed: {e}"))?;
            self.update_package(&bytes, filename).await
        })
    }

    /// File-backed partition flashing hook used by `FlashdTask` when payloads are spooled to disk.
    fn flash_partition_file<'a>(
        &'a self,
        partition: &'a str,
        staged_path: &'a Path,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let bytes = std::fs::read(staged_path)
                .map_err(|e| format!("read staged partition image failed: {e}"))?;
            self.flash_partition(partition, &bytes).await
        })
    }
}

#[derive(Debug, Default)]
pub struct MemoryFlashBackend {
    pub updated_files: Mutex<Vec<(String, usize)>>,
    pub flashed_partitions: Mutex<HashMap<String, Vec<u8>>>,
    pub erased_partitions: Mutex<Vec<String>>,
    pub formatted_partitions: Mutex<Vec<(String, Option<String>)>>,
}

impl FlashBackend for MemoryFlashBackend {
    fn update_package<'a>(
        &'a self,
        data: &'a [u8],
        filename: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        let name = filename.to_string();
        let len = data.len();
        Box::pin(async move {
            self.updated_files.lock().unwrap().push((name, len));
            Ok(())
        })
    }

    fn flash_partition<'a>(
        &'a self,
        partition: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>> {
        let part = partition.to_string();
        let bytes = data.to_vec();
        Box::pin(async move {
            self.flashed_partitions.lock().unwrap().insert(part, bytes);
            Ok(())
        })
    }

    fn erase_partition<'a>(&'a self, partition: &'a str) -> BoxFuture<'a, Result<(), String>> {
        let part = partition.to_string();
        Box::pin(async move {
            self.erased_partitions.lock().unwrap().push(part);
            Ok(())
        })
    }

    fn format_partition<'a>(
        &'a self,
        partition: &'a str,
        fs_type: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>> {
        let part = partition.to_string();
        let fs = fs_type.map(str::to_string);
        Box::pin(async move {
            self.formatted_partitions.lock().unwrap().push((part, fs));
            Ok(())
        })
    }
}

/// Real device partition flasher / OTA updater (`/dev/block/by-name/*` + `/data/updater/*`)
/// on OpenHarmony device profiles, delegating cleanly to [`MemoryFlashBackend`] on host simulation.
pub struct DeviceOrSimFlashBackend {
    props: Arc<dyn SystemPropertyProvider>,
    pub sim: MemoryFlashBackend,
}

impl DeviceOrSimFlashBackend {
    pub fn new(props: Arc<dyn SystemPropertyProvider>) -> Self {
        Self {
            props,
            sim: MemoryFlashBackend::default(),
        }
    }
}

fn is_safe_partition_name(part: &str) -> bool {
    !part.is_empty()
        && part.len() <= 64
        && check_path_traversal(part)
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn resolve_partition_block_device(partition: &str) -> Result<PathBuf, String> {
    if !is_safe_partition_name(partition) {
        return Err(format!("Invalid partition name: {partition}"));
    }
    let direct = PathBuf::from("/dev/block/by-name").join(partition);
    if direct.exists() {
        return Ok(direct);
    }
    let platform_root = Path::new("/dev/block/platform");
    if let Ok(entries) = std::fs::read_dir(platform_root) {
        for entry in entries.flatten() {
            let by_name = entry.path().join("by-name").join(partition);
            if by_name.exists() {
                return Ok(by_name);
            }
            if let Ok(sub_entries) = std::fs::read_dir(entry.path()) {
                for sub in sub_entries.flatten() {
                    let sub_by_name = sub.path().join("by-name").join(partition);
                    if sub_by_name.exists() {
                        return Ok(sub_by_name);
                    }
                }
            }
        }
    }
    Err(format!("Partition block device not found: {partition}"))
}

/// Stages an OTA update archive into `/data/updater/` and triggers `reboot,updater`.
pub fn stage_device_ota_package(
    props: &dyn SystemPropertyProvider,
    staged_or_src: Option<&Path>,
    raw_bytes: Option<&[u8]>,
    filename: &str,
) -> Result<(), String> {
    use std::io::Write;
    let safe_name = Path::new(if filename.is_empty() {
        "updater.zip"
    } else {
        filename
    })
    .file_name()
    .map(|s| s.to_string_lossy().into_owned())
    .unwrap_or_else(|| "updater.zip".to_string());
    if !check_path_traversal(&safe_name) {
        return Err("Invalid OTA package filename".to_string());
    }

    let updater_dir = Path::new("/data/updater");
    std::fs::create_dir_all(updater_dir)
        .map_err(|e| format!("create /data/updater failed: {e}"))?;
    let target_pkg = updater_dir.join(&safe_name);

    if let Some(src_path) = staged_or_src {
        if src_path != target_pkg && std::fs::rename(src_path, &target_pkg).is_err() {
            std::fs::copy(src_path, &target_pkg)
                .map_err(|e| format!("stage OTA package failed: {e}"))?;
        }
    } else if let Some(bytes) = raw_bytes {
        let mut f = std::fs::File::create(&target_pkg)
            .map_err(|e| format!("create {} failed: {e}", target_pkg.display()))?;
        f.write_all(bytes)
            .and_then(|_| f.sync_all())
            .map_err(|e| format!("write {} failed: {e}", target_pkg.display()))?;
    }

    let cmd_file = updater_dir.join("command");
    let cmd_text = format!("--update_package=/data/updater/{safe_name}\n");
    std::fs::write(cmd_file, cmd_text.as_bytes())
        .map_err(|e| format!("write /data/updater/command failed: {e}"))?;
    crate::platform::sync_filesystems();
    let _ = props.set_prop("ohos.startup.powerctrl", "reboot,updater");
    Ok(())
}

impl FlashBackend for DeviceOrSimFlashBackend {
    fn update_package<'a>(
        &'a self,
        data: &'a [u8],
        filename: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !is_device_profile() {
                return self.sim.update_package(data, filename).await;
            }
            stage_device_ota_package(self.props.as_ref(), None, Some(data), filename)
        })
    }

    fn update_package_file<'a>(
        &'a self,
        staged_path: &'a Path,
        filename: &'a str,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !is_device_profile() {
                let bytes = std::fs::read(staged_path)
                    .map_err(|e| format!("read staged update package failed: {e}"))?;
                return self.sim.update_package(&bytes, filename).await;
            }
            stage_device_ota_package(self.props.as_ref(), Some(staged_path), None, filename)
        })
    }

    fn flash_partition<'a>(
        &'a self,
        partition: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !is_device_profile() {
                return self.sim.flash_partition(partition, data).await;
            }
            use std::io::Write;
            let dev = resolve_partition_block_device(partition)?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&dev)
                .map_err(|e| format!("open {} failed: {e}", dev.display()))?;
            f.write_all(data)
                .and_then(|_| f.sync_all())
                .map_err(|e| format!("write {} failed: {e}", dev.display()))
        })
    }

    fn flash_partition_file<'a>(
        &'a self,
        partition: &'a str,
        staged_path: &'a Path,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !is_device_profile() {
                let bytes = std::fs::read(staged_path)
                    .map_err(|e| format!("read staged image failed: {e}"))?;
                return self.sim.flash_partition(partition, &bytes).await;
            }
            use std::io::{Read, Write};
            let dev = resolve_partition_block_device(partition)?;
            let mut src = std::fs::File::open(staged_path)
                .map_err(|e| format!("open staged image failed: {e}"))?;
            let mut dst = std::fs::OpenOptions::new()
                .write(true)
                .open(&dev)
                .map_err(|e| format!("open {} failed: {e}", dev.display()))?;
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = src
                    .read(&mut buf)
                    .map_err(|e| format!("read staged image failed: {e}"))?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n])
                    .map_err(|e| format!("write {} failed: {e}", dev.display()))?;
            }
            dst.sync_all()
                .map_err(|e| format!("sync {} failed: {e}", dev.display()))
        })
    }

    fn erase_partition<'a>(&'a self, partition: &'a str) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !is_device_profile() {
                return self.sim.erase_partition(partition).await;
            }
            let dev = resolve_partition_block_device(partition)?;
            erase_block_device(&dev)
        })
    }

    fn format_partition<'a>(
        &'a self,
        partition: &'a str,
        fs_type: Option<&'a str>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if !is_device_profile() {
                return self.sim.format_partition(partition, fs_type).await;
            }
            let dev = resolve_partition_block_device(partition)?;
            let fs_kind = fs_type.unwrap_or("ext4").trim().to_ascii_lowercase();
            let candidates: &[(&str, &[&str])] = if fs_kind == "f2fs" {
                &[
                    ("/system/bin/mkfs.f2fs", &["-f"]),
                    ("mkfs.f2fs", &["-f"]),
                ]
            } else {
                &[
                    ("/system/bin/mke2fs", &["-t", "ext4", "-F"]),
                    ("/system/bin/mkfs.ext4", &["-F"]),
                    ("mke2fs", &["-t", "ext4", "-F"]),
                ]
            };
            for (tool, flags) in candidates {
                if tool.starts_with('/') && !Path::new(tool).exists() {
                    continue;
                }
                if let Ok(out) = tokio::process::Command::new(tool)
                    .args(*flags)
                    .arg(&dev)
                    .output()
                    .await
                {
                    if out.status.success() {
                        crate::platform::sync_filesystems();
                        return Ok(());
                    }
                    let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    return Err(format!("format {partition} ({fs_kind}) failed: {err_txt}"));
                }
            }
            Err(format!("mkfs tool for {fs_kind} not found on device"))
        })
    }
}

fn erase_block_device(dev: &Path) -> Result<(), String> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev)
        .map_err(|e| format!("open {} failed: {e}", dev.display()))?;

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        // BLKGETSIZE64 = _IOR(0x12, 114, size_t) = 0x80081272 on 64-bit, BLKDISCARD = _IO(0x12, 119) = 0x1277.
        const BLKDISCARD_IOCTL: libc::c_ulong = 0x1277;
        const BLKGETSIZE64_IOCTL: libc::c_ulong = 0x8008_1272;
        unsafe {
            let mut size_bytes: u64 = 0;
            if libc::ioctl(f.as_raw_fd(), BLKGETSIZE64_IOCTL, &mut size_bytes) == 0
                && size_bytes > 0
            {
                let range: [u64; 2] = [0, size_bytes];
                if libc::ioctl(f.as_raw_fd(), BLKDISCARD_IOCTL, range.as_ptr()) == 0 {
                    let _ = f.sync_all();
                    return Ok(());
                }
            }
        }
    }

    // Fallback: zero the first 4 MiB superblock/header region.
    let zeros = vec![0u8; 64 * 1024];
    for _ in 0..64 {
        if f.write_all(&zeros).is_err() {
            break;
        }
    }
    f.sync_all()
        .map_err(|e| format!("sync {} failed: {e}", dev.display()))
}

/// Default flash backend: uses [`DeviceOrSimFlashBackend`] (real block devices on OpenHarmony,
/// [`MemoryFlashBackend`] on host simulation).
pub fn default_flash_backend(props: Arc<dyn SystemPropertyProvider>) -> Arc<dyn FlashBackend> {
    Arc::new(DeviceOrSimFlashBackend::new(props))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn joined(args: &[String]) -> String {
        args.join(" ")
    }

    #[test]
    fn uninstall_only_n_suppresses_implicit_n() {
        assert_eq!(
            joined(&build_bm_argv("uninstall", "-n", "-n", "com.x")),
            "uninstall -n com.x"
        );
        for opts in ["-s", "-k", "-u 100", "-m entry", "-v 10001"] {
            assert_eq!(
                joined(&build_bm_argv("uninstall", opts, "-n", "com.x")),
                format!("uninstall {opts} -n com.x")
            );
        }
        assert_eq!(
            joined(&build_bm_argv("uninstall", "", "-n", "com.x")),
            "uninstall -n com.x"
        );
    }

    #[test]
    fn install_only_p_suppresses_implicit_p() {
        assert_eq!(
            joined(&build_bm_argv("install", "-p", "-p", "x.hap")),
            "install -p x.hap"
        );
        for opts in ["-s", "-k", "-u 100", "-m entry", "-v 10001", "-n foo"] {
            assert_eq!(
                joined(&build_bm_argv("install", opts, "-p", "x.hap")),
                format!("install {opts} -p x.hap")
            );
        }
    }

    #[test]
    fn partition_name_validation_blocks_traversal_and_metachars() {
        assert!(is_safe_partition_name("system"));
        assert!(is_safe_partition_name("boot_a"));
        assert!(!is_safe_partition_name("../system"));
        assert!(!is_safe_partition_name("sys/tem"));
        assert!(!is_safe_partition_name(""));
    }

    #[tokio::test]
    async fn device_auth_confirm_falls_back_cleanly_without_helper_binary() {
        let props = Arc::new(MemoryPropertyStore::new());
        let provider = DeviceAuthConfirmProvider::new(props)
            .with_permit_bin("/nonexistent/hdcd_user_permit")
            .with_fallback(UserPermit::AllowOnce);
        assert_eq!(provider.confirm("my-mac", "pem").await, UserPermit::AllowOnce);
    }
}
