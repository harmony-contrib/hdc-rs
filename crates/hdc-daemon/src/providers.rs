//! Pluggable platform providers allowing `hdc-daemon` to run either on OpenHarmony
//! hardware or inside host-based simulation/testing harnesses.

use hdc_core::crypto::keys::get_hostname;
use std::collections::HashMap;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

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

/// Real device property store backed by `param get`/`param set`
/// (`SystemDepend::GetDevItem`/`SetDevItem`) with a local override cache.
///
/// On a host OS (or when `param` is unavailable) reads return `None`, so callers
/// fall back to their host/test defaults rather than inheriting device-only values.
#[derive(Debug, Default)]
pub struct SystemPropertyStore {
    local: Mutex<HashMap<String, String>>,
}

impl SystemPropertyStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl SystemPropertyProvider for SystemPropertyStore {
    fn get_prop(&self, key: &str) -> Option<String> {
        if let Some(value) = self.local.lock().ok()?.get(key).cloned() {
            return Some(value);
        }
        #[cfg(target_os = "linux")]
        {
            let output = std::process::Command::new("param")
                .args(["get", key])
                .output()
                .ok()?;
            if output.status.success() {
                let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if let Ok(mut guard) = self.local.lock() {
                    guard.insert(key.to_string(), value.clone());
                }
                return Some(value);
            }
        }
        None
    }

    fn set_prop(&self, key: &str, value: &str) -> bool {
        let _ = self.local.lock().map(|mut g| {
            g.insert(key.to_string(), value.to_string());
        });
        #[cfg(target_os = "linux")]
        {
            let _ = std::process::Command::new("param")
                .args(["set", key, value])
                .output();
        }
        true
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
///
/// Install suppresses `-p` only; uninstall suppresses `-n` only. Other option
/// letters (`-s`, `-k`, `-u`, `-m`, `-v`, ...) never suppress the implicit flag.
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

#[cfg(test)]
mod tests {
    use super::build_bm_argv;

    fn joined(args: &[String]) -> String {
        args.join(" ")
    }

    #[test]
    fn uninstall_only_n_suppresses_implicit_n() {
        // `-n` already present: no duplicate.
        assert_eq!(
            joined(&build_bm_argv("uninstall", "-n", "-n", "com.x")),
            "uninstall -n com.x"
        );
        // Everything else keeps the implicit `-n`.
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
}
