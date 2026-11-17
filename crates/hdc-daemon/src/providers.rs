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
    fn install<'a>(&'a self, options: &'a str, package_path: &'a str) -> BoxFuture<'a, (i32, String)>;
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

async fn run_bm_cli(sub: &str, opts: &str, req_flag: &str, target: &str) -> (i32, String) {
    let mut cmd = tokio::process::Command::new("/system/bin/bm");
    cmd.arg(sub);
    let mut has_flag = false;
    for part in opts.split_whitespace() {
        if part == "-p" || part == "-s" || part == "-n" {
            has_flag = true;
        }
        cmd.arg(part);
    }
    if !has_flag {
        cmd.arg(req_flag);
    }
    cmd.arg(target);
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
    fn update_package<'a>(&'a self, data: &'a [u8], filename: &'a str) -> BoxFuture<'a, Result<(), String>>;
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
