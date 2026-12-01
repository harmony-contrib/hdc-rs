//! Device-only platform backends used by the daemon opcodes (`remount`, `reboot`,
//! privilege checks, SELinux context transitions, and runtime `libhilog.so` logging).

use crate::providers::SystemPropertyProvider;
use std::sync::{Arc, Mutex};

/// Re-mounts `/vendor` and `/` read-write (`HdcDaemonUnity::RemountDevice`).
pub trait RemountBackend: Send + Sync {
    fn remount(&self) -> Result<(), String>;
}

/// Triggers a device reboot through `ohos.startup.powerctrl` (`SystemDepend::RebootDevice`).
pub trait RebootBackend: Send + Sync {
    fn reboot(&self, reason: &str) -> bool;
}

/// Reports whether the daemon currently runs with uid 0 (`getuid()`).
pub trait PrivilegeBackend: Send + Sync {
    fn is_root(&self) -> bool;
}

/// Combined platform surface consumed by [`crate::unity::UnityTask`].
pub trait PlatformBackends: RemountBackend + RebootBackend + PrivilegeBackend {
    fn is_emulator(&self) -> bool {
        false
    }
}

impl PlatformBackends for NativePlatform {}

/// Real device backend: Linux syscalls/properties, best-effort elsewhere.
pub struct NativePlatform {
    props: Arc<dyn SystemPropertyProvider>,
}

impl NativePlatform {
    pub fn new(props: Arc<dyn SystemPropertyProvider>) -> Self {
        Self { props }
    }
}

impl RebootBackend for NativePlatform {
    fn reboot(&self, reason: &str) -> bool {
        sync_filesystems();
        self.props.set_prop("ohos.startup.powerctrl", reason)
    }
}

impl PrivilegeBackend for NativePlatform {
    fn is_root(&self) -> bool {
        #[cfg(unix)]
        {
            // SAFETY: geteuid has no preconditions.
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

impl RemountBackend for NativePlatform {
    fn remount(&self) -> Result<(), String> {
        #[cfg(target_os = "linux")]
        {
            linux_remount()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err("remount is only supported on Linux devices".to_string())
        }
    }
}

/// Flushes filesystem buffers (`sync()` in `RebootDevice`).
pub fn sync_filesystems() {
    #[cfg(unix)]
    {
        // SAFETY: sync() takes no arguments and cannot fail.
        unsafe { libc::sync() };
    }
}

/// In-memory platform used by unit tests and host simulation.
#[derive(Debug)]
pub struct MockPlatform {
    pub is_root: bool,
    pub is_emulator: bool,
    pub remount_result: Result<(), String>,
    pub reboots: Mutex<Vec<String>>,
    pub remount_calls: Mutex<usize>,
}

impl Default for MockPlatform {
    fn default() -> Self {
        Self::new(false)
    }
}

impl MockPlatform {
    pub fn new(is_root: bool) -> Self {
        Self {
            is_root,
            is_emulator: false,
            remount_result: Ok(()),
            reboots: Mutex::new(Vec::new()),
            remount_calls: Mutex::new(0),
        }
    }

    pub fn with_remount_error(mut self, err: impl Into<String>) -> Self {
        self.remount_result = Err(err.into());
        self
    }

    pub fn emulator(mut self) -> Self {
        self.is_emulator = true;
        self
    }

    pub fn reboot_reasons(&self) -> Vec<String> {
        self.reboots.lock().map(|v| v.clone()).unwrap_or_default()
    }

    pub fn remount_call_count(&self) -> usize {
        self.remount_calls.lock().map(|v| *v).unwrap_or(0)
    }
}

impl RemountBackend for MockPlatform {
    fn remount(&self) -> Result<(), String> {
        if let Ok(mut n) = self.remount_calls.lock() {
            *n += 1;
        }
        self.remount_result.clone()
    }
}

impl RebootBackend for MockPlatform {
    fn reboot(&self, reason: &str) -> bool {
        if let Ok(mut v) = self.reboots.lock() {
            v.push(reason.to_string());
        }
        true
    }
}

impl PrivilegeBackend for MockPlatform {
    fn is_root(&self) -> bool {
        self.is_root
    }
}

impl PlatformBackends for MockPlatform {
    fn is_emulator(&self) -> bool {
        self.is_emulator
    }
}

#[cfg(target_os = "linux")]
const BLKROSET: libc::c_ulong = 0x125d;

#[cfg(target_os = "linux")]
fn linux_remount() -> Result<(), String> {
    use std::fs;

    let is_dir = |path: &str| {
        fs::symlink_metadata(path)
            .map(|m| m.file_type().is_dir())
            .unwrap_or(false)
    };
    if is_dir("/vendor") {
        let _ = linux_remount_partition("/vendor");
    }
    if is_dir("/system") {
        let _ = linux_remount_partition("/");
    }

    let status = std::process::Command::new("remount")
        .status()
        .map_err(|e| format!("Failed to execute /bin/remount: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "Remount failed with exit code: {}",
            status.code().unwrap_or(-1)
        ))
    }
}

#[cfg(target_os = "linux")]
fn linux_remount_partition(dir: &str) -> Option<()> {
    use std::ffi::CString;

    let dev = find_mount_device(dir)?;
    if dev.len() < 4 {
        return None;
    }
    let c_dev = CString::new(dev.clone()).ok()?;
    unsafe {
        let fd = libc::open(c_dev.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
        if fd < 0 {
            return None;
        }
        let off: libc::c_int = 0;
        libc::ioctl(fd, BLKROSET, &off);
        libc::close(fd);
    }

    let c_dir = CString::new(dir).ok()?;
    let c_fs = CString::new("none").ok()?;
    let rc = unsafe {
        libc::mount(
            c_dev.as_ptr(),
            c_dir.as_ptr(),
            c_fs.as_ptr(),
            libc::MS_REMOUNT,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        None
    } else {
        Some(())
    }
}

#[cfg(target_os = "linux")]
fn find_mount_device(to_query: &str) -> Option<String> {
    let mounts = std::fs::read_to_string("/proc/mounts").ok()?;
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let dev = fields.next()?;
        let dir = fields.next()?;
        if dir == to_query {
            return Some(dev.to_string());
        }
    }
    None
}

/// Selects the child SELinux label following `HdcShell::SetSelinuxLabel`.
pub fn select_selinux_label(props: &dyn SystemPropertyProvider) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        let current = current_selinux_label()?;
        if current != "u:r:hdcd:s0" && current != "u:r:updater:s0" {
            return None;
        }
        let debug = props.get_prop("const.debuggable").unwrap_or_default();
        if debug != "1" {
            return Some("u:r:sh:s0".to_string());
        }
        let root = props.get_prop("persist.hdc.root").unwrap_or_default();
        let flashd = props
            .get_prop("updater.flashd.configfs")
            .unwrap_or_default();
        if root == "1" || flashd == "1" {
            Some("u:r:su:s0".to_string())
        } else {
            Some("u:r:sh:s0".to_string())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = props;
        None
    }
}

/// Applies an SELinux label through `libselinux` when it is loaded.
pub fn apply_selinux_label(label: &str) {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;

        type Setcon = unsafe extern "C" fn(*const libc::c_char) -> libc::c_int;
        let Ok(c_label) = CString::new(label) else {
            return;
        };
        unsafe {
            let sym = libc::dlsym(libc::RTLD_DEFAULT, c"setcon".as_ptr().cast());
            if !sym.is_null() {
                let setcon: Setcon = std::mem::transmute(sym);
                let _ = setcon(c_label.as_ptr());
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = label;
    }
}

#[cfg(target_os = "linux")]
fn current_selinux_label() -> Option<String> {
    type Getcon = unsafe extern "C" fn(*mut *mut libc::c_char) -> libc::c_int;
    type Freecon = unsafe extern "C" fn(*mut libc::c_char) -> libc::c_int;

    unsafe {
        let getcon_sym = libc::dlsym(libc::RTLD_DEFAULT, c"getcon".as_ptr().cast());
        let freecon_sym = libc::dlsym(libc::RTLD_DEFAULT, c"freecon".as_ptr().cast());
        if getcon_sym.is_null() || freecon_sym.is_null() {
            return None;
        }
        let getcon: Getcon = std::mem::transmute(getcon_sym);
        let freecon: Freecon = std::mem::transmute(freecon_sym);
        let mut con: *mut libc::c_char = std::ptr::null_mut();
        if getcon(&mut con) != 0 || con.is_null() {
            return None;
        }
        let label = std::ffi::CStr::from_ptr(con).to_string_lossy().into_owned();
        freecon(con);
        Some(label)
    }
}

/// Emits a log record to OpenHarmony `hilogd` via runtime-loaded `libhilog.so` (`HiLogPrint`)
/// when available on device (`LOG_CORE = 3`, domain `0xD002D13`, tag `"HDC_LOG"`).
pub fn try_hilog_print(level: log::Level, message: &str) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::{c_char, c_int, c_uint, CString};
        use std::sync::OnceLock;

        type HiLogPrintFn = unsafe extern "C" fn(
            c_uint,
            c_uint,
            c_uint,
            *const c_char,
            *const c_char,
            *const c_char,
        ) -> c_int;

        static HILOG_FN: OnceLock<Option<HiLogPrintFn>> = OnceLock::new();
        let Some(func) = HILOG_FN
            .get_or_init(|| unsafe {
                for soname in [c"libhilog.so", c"libhilog.z.so", c"libhilog_ndk.z.so"] {
                    let handle = libc::dlopen(soname.as_ptr(), libc::RTLD_LAZY);
                    if handle.is_null() {
                        continue;
                    }
                    let sym = libc::dlsym(handle, c"HiLogPrint".as_ptr());
                    if !sym.is_null() {
                        return Some(std::mem::transmute::<*mut libc::c_void, HiLogPrintFn>(sym));
                    }
                }
                None
            })
            .as_ref()
        else {
            return false;
        };

        let hilog_lvl: c_uint = match level {
            log::Level::Trace | log::Level::Debug => 3,
            log::Level::Info => 4,
            log::Level::Warn => 5,
            log::Level::Error => 6,
        };
        let Ok(c_msg) = CString::new(message.replace('\0', " ")) else {
            return false;
        };
        unsafe {
            let _ = func(
                3,
                hilog_lvl,
                0x0D00_2D13,
                c"HDC_LOG".as_ptr(),
                c"%{public}s".as_ptr(),
                c_msg.as_ptr(),
            );
        }
        true
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (level, message);
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::MemoryPropertyStore;

    #[test]
    fn mock_platform_records_reboot_and_remount() {
        let mock = MockPlatform::new(true);
        assert!(mock.reboot("reboot,recovery"));
        assert_eq!(mock.reboot_reasons(), vec!["reboot,recovery"]);
        assert!(mock.remount().is_ok());
        assert_eq!(mock.remount_call_count(), 1);
        assert!(mock.is_root());
    }

    #[test]
    fn mock_platform_can_fail_remount_and_report_emulator() {
        let mock = MockPlatform::new(false).with_remount_error("Mount failed");
        assert_eq!(mock.remount(), Err("Mount failed".to_string()));
        assert!(!mock.is_root());
        assert!(MockPlatform::new(true).emulator().is_emulator());
    }

    #[test]
    fn selinux_label_is_off_on_host() {
        let props = MemoryPropertyStore::new();
        assert_eq!(select_selinux_label(&props), None);
    }
}
