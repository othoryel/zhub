use crate::error::{ZhubError, ZhubResult};
use crate::types::{
    AutostartReport, Capabilities, DiagnosticItem, DiagnosticReport, InstalledApp, NetworkReport,
    ZapretConfig, ZapretInstallStatus,
};
use rand::Rng;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::UdpSocket;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
#[cfg(any(target_os = "linux", test))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(any(target_os = "linux", test))]
use std::sync::Arc;
use std::time::Duration;

#[cfg(windows)]
use std::os::windows::io::AsRawHandle;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(windows)]
const REQUIRED_WINDOWS_FILES: &[&str] = &[
    "winws.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
];

#[cfg(windows)]
const REQUIRED_WINDOWS_V2_FILES: &[&str] = &[
    "winws2.exe",
    "WinDivert.dll",
    "WinDivert64.sys",
    "cygwin1.dll",
];

const REQUIRED_LUA_FILES: &[&str] = &["zapret-lib.lua", "zapret-antidpi.lua", "blobs.lua"];

#[derive(Debug, Clone)]
pub struct AppPaths {
    pub config_dir: PathBuf,
    pub data_dir: PathBuf,
    pub state_file: PathBuf,
    pub secrets_file: PathBuf,
    pub custom_strategies_dir: PathBuf,
    pub zapret_dir: PathBuf,
    pub zapret2_dir: PathBuf,
    pub lua_dir: PathBuf,
    pub lists_dir: PathBuf,
    pub fake_dir: PathBuf,
    pub backup_dir: PathBuf,
}

// Move whole directories on the same volume. Never merge partial profiles,
// follow a directory link, or start with an empty profile after a failed move.
fn adopt_directory(old: &Path, new: PathBuf) -> PathBuf {
    if old == new || new.symlink_metadata().is_ok() { return new; }
    match old.symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return new,
        Ok(m) if m.is_dir() && !m.is_symlink() => {
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                if m.file_attributes() & 0x400 != 0 { return old.to_owned(); }
            }
        }
        _ => return old.to_owned(),
    }
    let Some(parent) = new.parent() else { return old.to_owned() };
    if fs::create_dir_all(parent).and_then(|_| fs::rename(old, &new)).is_ok()
        || (new.is_dir() && !old.exists()) {
        return new;
    }
    tracing::warn!("ZHub directory migration deferred; keeping previous location");
    old.to_owned()
}

#[test]
fn migration_preserves_nested_files_and_never_replaces_existing_profile() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old");
    let new = dir.path().join("ZHub/data/config");
    fs::create_dir_all(old.join("strategies")).unwrap();
    fs::write(old.join("strategies/custom"), b"keep").unwrap();
    fs::write(old.join("secrets.json"), b"private").unwrap();
    assert_eq!(adopt_directory(&old, new.clone()), new);
    assert!(!old.exists());
    assert_eq!(fs::read(new.join("strategies/custom")).unwrap(), b"keep");
    fs::create_dir(&old).unwrap();
    fs::write(old.join("secrets.json"), b"other").unwrap();
    assert_eq!(adopt_directory(&old, new.clone()), new);
    assert_eq!(fs::read(new.join("secrets.json")).unwrap(), b"private");
    assert_eq!(fs::read(old.join("secrets.json")).unwrap(), b"other");
    let blocked = new.join("secrets.json/config");
    assert_eq!(adopt_directory(&old, blocked), old);
}

impl AppPaths {
    pub fn discover() -> Self {
        let elevated = is_elevated();

        let env_path = |key: &str| -> Option<PathBuf> {
            if elevated {
                return None;
            }
            std::env::var_os(key).and_then(|v| {
                let s = v.to_string_lossy().trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(PathBuf::from(s))
                }
            })
        };

        let custom = env_path("ZHUB_CONFIG_DIR").is_some() || env_path("ZHUB_DATA_DIR").is_some();
        #[cfg(windows)]
        let (base_cfg, base_data, zapret_dir) = {
            let cfg = env_path("ZHUB_CONFIG_DIR").unwrap_or_else(|| {
                std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .or_else(dirs::config_dir)
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("zhub")
            });
            let data = env_path("ZHUB_DATA_DIR").unwrap_or_else(|| {
                std::env::var_os("LOCALAPPDATA")
                    .map(PathBuf::from)
                    .or_else(dirs::data_local_dir)
                    .unwrap_or_else(|| cfg.clone())
                    .join("zhub")
            });
            #[cfg(windows)]
            let data = if custom || cfg!(test) || !data.is_absolute() {
                data
            } else {
                adopt_directory(&data, data.with_file_name("Programs").join("ZHub/data"))
            };
            let cfg = if custom || cfg!(test) || !data.is_absolute() || data == cfg {
                cfg
            } else {
                adopt_directory(&cfg, data.join("config"))
            };
            let zapret = env_path("ZHUB_ZAPRET_DIR").unwrap_or_else(|| data.join("zapret"));
            (cfg, data, zapret)
        };

        #[cfg(not(windows))]
        let (base_cfg, base_data, zapret_dir) = if elevated {
            // Root daemon must ignore all user/env overrides and use canonical FHS paths.
            // Never mutate /opt/zapret — treat /opt/zapret* as read-only detection fallbacks only.
            let cfg = PathBuf::from("/etc/zhub");
            let data = PathBuf::from("/var/lib/zhub");
            let zapret = data.join("zapret");
            (cfg, data, zapret)
        } else {
            let cfg = env_path("ZHUB_CONFIG_DIR").unwrap_or_else(|| {
                std::env::var_os("XDG_CONFIG_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(dirs::config_dir)
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join("zhub")
            });
            let data = env_path("ZHUB_DATA_DIR").unwrap_or_else(|| {
                std::env::var_os("XDG_DATA_HOME")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(dirs::data_local_dir)
                    .unwrap_or_else(|| cfg.clone())
                    .join("zhub")
            });
            let cfg = if custom || cfg!(test) || !data.is_absolute() || data == cfg {
                cfg
            } else {
                adopt_directory(&cfg, data.join("config"))
            };
            let zapret = env_path("ZHUB_ZAPRET_DIR").unwrap_or_else(|| data.join("zapret"));
            (cfg, data, zapret)
        };

        let zapret2_dir =
            env_path("ZHUB_ZAPRET2_DIR").unwrap_or_else(|| base_data.join("zapret2"));
        let lua_dir = zapret2_dir.join("lua");

        Self {
            state_file: base_cfg.join("state.json"),
            secrets_file: base_cfg.join("secrets.json"),
            custom_strategies_dir: base_cfg.join("strategies"),
            zapret_dir,
            zapret2_dir,
            lua_dir,
            lists_dir: base_data.join("lists"),
            fake_dir: base_data.join("fake"),
            backup_dir: base_data.join("backups"),
            config_dir: base_cfg,
            data_dir: base_data,
        }
    }

    #[cfg(windows)]
    pub fn webview_dir(&self, legacy: &Path) -> PathBuf {
        adopt_directory(legacy, self.data_dir.join("webview"))
    }

    pub fn ensure_dirs(&self) -> ZhubResult<()> {
        for dir in [
            &self.config_dir,
            &self.data_dir,
            &self.custom_strategies_dir,
            &self.zapret_dir,
            &self.zapret2_dir,
            &self.lua_dir,
            &self.lists_dir,
            &self.fake_dir,
            &self.backup_dir,
        ] {
            fs::create_dir_all(dir)?;
        }
        Ok(())
    }
}

#[cfg(not(windows))]
const SAFE_UNIX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

#[cfg(any(unix, test))]
fn signal_owned_child(child: &mut std::process::Child, send: impl FnOnce(u32)) -> bool {
    // exited() may have already reaped the process; its numeric PID is then reusable.
    loop {
        match child.try_wait() {
            Ok(None) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Ok(Some(_)) | Err(_) => return false,
        }
    }
    let pid = child.id();
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    send(pid);
    true
}

#[cfg(not(windows))]
fn terminate_child_gracefully(child: &mut std::process::Child, timeout: Duration) {
    #[cfg(unix)]
    {
        if !signal_owned_child(child, |pid| unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }) {
            return;
        }
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                // On an unknown wait failure we cannot prove this PID is still ours.
                Err(_) => return,
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = timeout;
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(target_os = "linux")]
fn apply_linux_pdeathsig(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    let parent_pid = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::getppid() != parent_pid {
                libc::raise(libc::SIGTERM);
            }
            Ok(())
        });
    }
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn apply_linux_pdeathsig(_cmd: &mut Command) {}

/// Returns the software loopback adapter alias on Windows (e.g.
/// `"Loopback Pseudo-Interface 1"`), queried via IP Helper so localized
/// Windows installs work without hardcoding.
#[cfg(windows)]
pub(crate) fn windows_loopback_interface_name() -> String {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
    const IF_OPER_STATUS_UP: i32 = 1;

    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) != 0 || table.is_null() {
            return "Loopback Pseudo-Interface 1".to_string();
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let picked = rows
            .iter()
            .find(|r| r.Type == IF_TYPE_SOFTWARE_LOOPBACK && r.OperStatus == IF_OPER_STATUS_UP)
            .or_else(|| rows.iter().find(|r| r.Type == IF_TYPE_SOFTWARE_LOOPBACK))
            .map(|r| {
                String::from_utf16_lossy(&r.Alias)
                    .trim_end_matches('\0')
                    .trim()
                    .to_string()
            })
            .filter(|s| !s.is_empty());
        FreeMibTable(table.cast());
        picked.unwrap_or_else(|| "Loopback Pseudo-Interface 1".to_string())
    }
}

/// Returns true if the Windows host currently has a non-TUN default IPv6 route.
#[cfg(windows)]
pub(crate) fn windows_has_ipv6_default_route() -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfEntry2, GetIpForwardTable2, MIB_IF_ROW2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;
    const IF_OPER_STATUS_UP: i32 = 1;

    unsafe {
        let mut table = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET6, &mut table) != 0 || table.is_null() {
            return false;
        }
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let has_v6 = rows.iter().any(|r| {
            if r.DestinationPrefix.PrefixLength != 0 {
                return false;
            }
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            row.InterfaceIndex = r.InterfaceIndex;
            if GetIfEntry2(&mut row) != 0 || row.OperStatus != IF_OPER_STATUS_UP {
                return false;
            }
            let alias = String::from_utf16_lossy(&row.Alias);
            !alias.trim_end_matches('\0').trim().eq_ignore_ascii_case("zh-tun")
        });
        FreeMibTable(table.cast());
        has_v6
    }
}

#[cfg(all(windows, test))]
std::thread_local! {
    static TUN_RELEASE_WAIT_CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(all(windows, test))]
fn wait_for_interface_removed(_: &str, _: Duration) {
    // Drop-path tests must not inspect the machine's network interfaces.
    TUN_RELEASE_WAIT_CALLS.with(|calls| calls.set(calls.get() + 1));
}

/// Wait briefly for a Wintun interface alias (e.g. "zh-tun") to disappear after
/// killing sing-box so an immediate reconnect doesn't hit "interface already exists".
#[cfg(all(windows, not(test)))]
fn wait_for_interface_removed(alias_target: &str, max_wait: Duration) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};

    let present = || -> bool {
        unsafe {
            let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
            if GetIfTable2(&mut table) != 0 || table.is_null() {
                return false;
            }
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            let found = rows.iter().any(|r| {
                let alias = String::from_utf16_lossy(&r.Alias);
                alias.trim_end_matches('\0').trim().eq_ignore_ascii_case(alias_target)
            });
            FreeMibTable(table.cast());
            found
        }
    };

    if !present() {
        return;
    }
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(75));
        if !present() {
            // Give Wintun a short grace window to finish releasing its kernel handle.
            std::thread::sleep(Duration::from_millis(150));
            return;
        }
    }
}

/// Returns the OS loopback interface name for sing-box `bind_interface` so
/// local `127.0.0.1` outbounds/endpoints bypass `auto_detect_interface`.
pub(crate) fn loopback_interface_name() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        return Some("lo".to_string());
    }
    #[cfg(windows)]
    {
        return Some(windows_loopback_interface_name());
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignZapretProcess {
    pub pid: u32,
    pub name: String,
}

fn is_zapret_process_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.trim_end_matches(".exe"),
        "nfqws" | "nfqws2" | "tpws" | "tpws2" | "winws" | "winws2"
    )
}

fn foreign_zapret_processes_from_entries<'a>(
    entries: impl IntoIterator<Item = (u32, &'a str, bool)>,
    own_pid: Option<u32>,
) -> Vec<ForeignZapretProcess> {
    let mut processes: Vec<ForeignZapretProcess> = entries
        .into_iter()
        .filter(|(pid, name, zombie)| {
            Some(*pid) != own_pid && !zombie && is_zapret_process_name(name)
        })
        .map(|(pid, name, _)| ForeignZapretProcess {
            pid,
            name: name.trim().to_string(),
        })
        .collect();
    processes.sort_by_key(|process| process.pid);
    processes.dedup_by_key(|process| process.pid);
    processes
}

fn zapret_conflict_message(processes: &[ForeignZapretProcess]) -> String {
    let list = processes
        .iter()
        .map(|process| format!("{} (PID {})", process.name, process.pid))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Zapret is already running outside ZHub ({list}). Stop the other Zapret service/process before enabling Zapret in ZHub; ZHub will not run a second copy."
    )
}

/// List Zapret processes that do not belong to the caller.
///
/// The check covers both engines and capture modes on Linux
/// (`nfqws`/`nfqws2`/`tpws`/`tpws2`) and Windows (`winws.exe`/`winws2.exe`).
#[allow(unreachable_code)]
pub fn foreign_zapret_processes(exclude_pid: Option<u32>) -> Vec<ForeignZapretProcess> {
    #[cfg(test)]
    {
        let _ = exclude_pid;
        return Vec::new();
    }
    #[cfg(target_os = "linux")]
    {
        let mut entries: Vec<(u32, String, bool)> = Vec::new();
        if let Ok(read_dir) = fs::read_dir("/proc") {
            for entry in read_dir.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                else {
                    continue;
                };
                if Some(pid) == exclude_pid || pid == std::process::id() {
                    continue;
                }
                let base = entry.path();
                let comm = fs::read_to_string(base.join("comm")).unwrap_or_default();
                let mut name = comm.trim().to_string();
                if !is_zapret_process_name(&name) {
                    if let Ok(exe) = fs::read_link(base.join("exe")) {
                        if let Some(file_name) = exe.file_name().and_then(|value| value.to_str()) {
                            if is_zapret_process_name(file_name) {
                                name = file_name.to_string();
                            }
                        }
                    }
                }
                if !is_zapret_process_name(&name) {
                    if let Ok(cmdline) = fs::read(base.join("cmdline")) {
                        if let Some(argv0) = cmdline.split(|byte| *byte == 0).next() {
                            let argv0 = String::from_utf8_lossy(argv0);
                            if let Some(file_name) = Path::new(argv0.as_ref())
                                .file_name()
                                .and_then(|value| value.to_str())
                            {
                                if is_zapret_process_name(file_name) {
                                    name = file_name.to_string();
                                }
                            }
                        }
                    }
                }
                if !is_zapret_process_name(&name) {
                    continue;
                }
                let zombie = fs::read_to_string(base.join("stat"))
                    .map(|stat| {
                        stat.rsplit(") ")
                            .next()
                            .and_then(|rest| rest.chars().next())
                            == Some('Z')
                    })
                    .unwrap_or(false);
                entries.push((pid, name, zombie));
            }
        }
        return foreign_zapret_processes_from_entries(
            entries
                .iter()
                .map(|(pid, name, zombie)| (*pid, name.as_str(), *zombie)),
            exclude_pid,
        );
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        };
        let mut entries: Vec<(u32, String, bool)> = Vec::new();
        let my_pid = std::process::id();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
                let mut entry: PROCESSENTRY32W = std::mem::zeroed();
                entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
                if Process32FirstW(snap, &mut entry) != 0 {
                    loop {
                        let pid = entry.th32ProcessID;
                        if Some(pid) != exclude_pid && pid != my_pid {
                            let len = entry
                                .szExeFile
                                .iter()
                                .position(|&c| c == 0)
                                .unwrap_or(entry.szExeFile.len());
                            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                            if is_zapret_process_name(&name) {
                                entries.push((pid, name, false));
                            }
                        }
                        if Process32NextW(snap, &mut entry) == 0 {
                            break;
                        }
                    }
                }
                CloseHandle(snap);
            }
        }
        return foreign_zapret_processes_from_entries(
            entries
                .iter()
                .map(|(pid, name, zombie)| (*pid, name.as_str(), *zombie)),
            exclude_pid,
        );
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = exclude_pid;
        Vec::new()
    }
}

pub fn has_foreign_zapret(exclude_pid: Option<u32>) -> bool {
    !foreign_zapret_processes(exclude_pid).is_empty()
}

pub(crate) fn ensure_no_foreign_zapret(exclude_pid: Option<u32>) -> ZhubResult<()> {
    let processes = foreign_zapret_processes(exclude_pid);
    if processes.is_empty() {
        Ok(())
    } else {
        Err(ZhubError::Platform(zapret_conflict_message(&processes)))
    }
}

#[cfg(target_os = "linux")]
fn process_start_time(pid: u32) -> Option<String> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rest = stat.rsplit(") ").next()?;
    rest.split_whitespace()
        .nth(19)
        .map(|value| value.to_string())
}

// Shared by the Linux guard (reaping) and its conflict monitor (notification).
// The cached PID is diagnostic; only the held Child authorizes a signal.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone)]
struct SharedWinwsChild {
    pid: u32,
    slot: Arc<std::sync::Mutex<Option<std::process::Child>>>,
}

#[cfg(any(target_os = "linux", test))]
impl SharedWinwsChild {
    fn new(child: std::process::Child) -> Self {
        Self { pid: child.id(), slot: Arc::new(std::sync::Mutex::new(Some(child))) }
    }

    fn id(&self) -> u32 { self.pid }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<std::process::Child>> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.lock().as_mut().ok_or_else(|| std::io::Error::other("child released"))?.try_wait()
    }

    fn notify_if_owned(&self, stopped: &AtomicBool, send: impl FnOnce(u32)) -> bool {
        let mut slot = self.lock();
        !stopped.load(Ordering::SeqCst) && slot.as_mut().is_some_and(|c| signal_owned_child(c, send))
    }

    fn take(self) -> Option<std::process::Child> { self.lock().take() }
}

#[cfg(target_os = "linux")]
type WinwsChild = SharedWinwsChild;
#[cfg(not(target_os = "linux"))]
type WinwsChild = std::process::Child;

#[cfg(target_os = "linux")]
fn start_foreign_zapret_monitor(
    child: WinwsChild,
) -> (Arc<AtomicBool>, std::thread::JoinHandle<()>) {
    let child_pid = child.id();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let start_time = process_start_time(child_pid);
    let thread = std::thread::spawn(move || {
        while !thread_stop.load(Ordering::SeqCst) {
            for _ in 0..13 {
                if thread_stop.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            if thread_stop.load(Ordering::SeqCst) {
                return;
            }
            match process_start_time(child_pid) {
                Some(current) if Some(&current) == start_time.as_ref() => {}
                _ => return,
            }
            let foreign = foreign_zapret_processes(Some(child_pid));
            if !foreign.is_empty() && !thread_stop.load(Ordering::SeqCst) {
                let requested = child.notify_if_owned(&thread_stop, |pid| unsafe {
                    libc::kill(pid as libc::pid_t, libc::SIGTERM);
                });
                if requested {
                    tracing::warn!(
                        child_pid,
                        foreign = ?foreign,
                        "another Zapret appeared; requested stop of the managed child"
                    );
                }
                return;
            }
        }
    });
    (stop, thread)
}

pub struct WinwsProcessGuard {
    child: Option<WinwsChild>,
    #[cfg(windows)]
    job_handle: isize,
    #[cfg(not(windows))]
    fw_guard: Option<crate::linux_fw::LinuxFirewallGuard>,
    #[cfg(target_os = "linux")]
    monitor_stop: Option<Arc<AtomicBool>>,
    #[cfg(target_os = "linux")]
    monitor_thread: Option<std::thread::JoinHandle<()>>,
}

impl WinwsProcessGuard {
    pub(crate) fn pid(&self) -> Option<u32> {
        self.child.as_ref().map(|child| child.id())
    }

    pub(crate) fn exited(&mut self) -> bool {
        self.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }
}

impl Drop for WinwsProcessGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            if let Some(stop) = self.monitor_stop.take() {
                stop.store(true, Ordering::SeqCst);
            }
            if let Some(thread) = self.monitor_thread.take() {
                let _ = thread.join();
            }
        }
        #[cfg(windows)]
        {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.job_handle != 0 {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        self.job_handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
                self.job_handle = 0;
            }
            // Winws does not own the VPN adapter; its guard must not wait for it.
        }
        #[cfg(not(windows))]
        {
            #[cfg(target_os = "linux")]
            let child = self.child.take().and_then(SharedWinwsChild::take);
            #[cfg(not(target_os = "linux"))]
            let child = self.child.take();
            if let Some(mut child) = child {
                terminate_child_gracefully(&mut child, Duration::from_secs(2));
            }
            if let Some(mut fw) = self.fw_guard.take() {
                fw.teardown();
            }
        }
    }
}

#[cfg(windows)]
#[path = "awg_service_status.rs"]
mod awg_service_status;

pub struct VpnProcessGuard {
    child: Option<std::process::Child>,
    #[cfg(windows)]
    job_handle: isize,
    awg_binary: Option<PathBuf>,
    awg_tunnel: Option<String>,
}

impl VpnProcessGuard {
    pub(crate) fn live_pid(&mut self) -> Option<u32> {
        let child = self.child.as_mut()?;
        matches!(child.try_wait(), Ok(None)).then(|| child.id())
    }

    pub(crate) fn exited(&mut self) -> bool {
        #[cfg(windows)]
        if let Some(tunnel) = self.awg_tunnel.as_deref() {
            return awg_service_status::query(tunnel).verified_exit();
        }
        self.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }
}

impl Drop for VpnProcessGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            if self.job_handle != 0 {
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(
                        self.job_handle as windows_sys::Win32::Foundation::HANDLE,
                    );
                }
                self.job_handle = 0;
            }
            // The native AWG service owns its own adapter, not sing-box's zh-tun.
            if self.awg_tunnel.is_none() {
                wait_for_interface_removed("zh-tun", Duration::from_millis(1500));
            }
        }
        #[cfg(not(windows))]
        {
            if let Some(mut child) = self.child.take() {
                terminate_child_gracefully(&mut child, Duration::from_secs(3));
            }
        }
        if let (Some(bin), Some(tunnel)) = (self.awg_binary.take(), self.awg_tunnel.take()) {
            #[cfg(windows)]
            {
                let _ = Command::new(&bin)
                    .args(["/uninstalltunnelservice", &tunnel])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            #[cfg(not(windows))]
            {
                let _ = Command::new(&bin)
                    .args(["down", &tunnel])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
}

#[cfg(windows)]
fn replace_staged_file(tmp_path: &Path, path: &Path) -> std::io::Result<()> {
    // A scanner can temporarily block a rename. Retry the atomic operation,
    // but never remove the previous version to make room for the new one.
    for delay_ms in [30, 60, 90, 120] {
        if fs::rename(tmp_path, path).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(delay_ms));
    }
    fs::rename(tmp_path, path)
}

fn atomic_write_bytes_inner(
    path: &Path,
    bytes: &[u8],
    unix_mode: u32,
    strict_chmod: bool,
) -> ZhubResult<()> {
    #[cfg(not(unix))]
    let _ = (unix_mode, strict_chmod);

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zhub-file");
    let pid = std::process::id();
    let rand_id: u64 = rand::thread_rng().gen();
    let tmp_path = parent.join(format!("{file_name}.tmp.{pid}.{rand_id:016x}"));

    let write_res = (|| -> ZhubResult<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);

        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(unix_mode);
        }

        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm_res = file.set_permissions(fs::Permissions::from_mode(unix_mode));
            if strict_chmod {
                perm_res?;
            }
        }

        drop(file);

        #[cfg(windows)]
        replace_staged_file(&tmp_path, path)?;

        #[cfg(not(windows))]
        {
            fs::rename(&tmp_path, path)?;
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }

    write_res
}

pub fn atomic_write_bytes(path: &Path, bytes: &[u8], secret: bool) -> ZhubResult<()> {
    let mode = if secret { 0o600 } else { 0o644 };
    atomic_write_bytes_inner(path, bytes, mode, false)
}

pub fn atomic_write_executable_bytes(path: &Path, bytes: &[u8]) -> ZhubResult<()> {
    atomic_write_bytes_inner(path, bytes, 0o755, true)
}

pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 || token.is_null()
            {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut return_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    #[cfg(unix)]
    {
        unsafe { libc::geteuid() == 0 }
    }

    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}

pub fn parse_os_release(content: &str) -> (Option<String>, Option<String>) {
    fn unquote_os_release_value(raw: &str) -> String {
        let trimmed = raw.trim();
        if trimmed.len() >= 2 {
            if trimmed.starts_with('"') && trimmed.ends_with('"') {
                let inner = &trimmed[1..trimmed.len() - 1];
                let mut out = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(ch) = chars.next() {
                    if ch == '\\' {
                        if let Some(next) = chars.next() {
                            out.push(next);
                        }
                    } else {
                        out.push(ch);
                    }
                }
                return out;
            }
            if trimmed.starts_with('\'') && trimmed.ends_with('\'') {
                return trimmed[1..trimmed.len() - 1].to_string();
            }
        }
        trimmed.to_string()
    }

    let mut id: Option<String> = None;
    let mut pretty_name: Option<String> = None;

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ID" => {
                let cleaned = unquote_os_release_value(val).trim().to_ascii_lowercase();
                if !cleaned.is_empty() {
                    id = Some(cleaned);
                }
            }
            "PRETTY_NAME" => {
                let cleaned = unquote_os_release_value(val).trim().to_string();
                if !cleaned.is_empty() {
                    pretty_name = Some(cleaned);
                }
            }
            _ => {}
        }
    }

    (id, pretty_name)
}

pub fn detect_linux_distro() -> (Option<String>, Option<String>) {
    #[cfg(windows)]
    {
        (None, None)
    }

    #[cfg(not(windows))]
    {
        for path in ["/etc/os-release", "/usr/lib/os-release"] {
            if let Ok(content) = fs::read_to_string(path) {
                let parsed = parse_os_release(&content);
                if parsed.0.is_some() || parsed.1.is_some() {
                    return parsed;
                }
            }
        }
        (None, None)
    }
}

#[allow(dead_code)]
fn format_autostart_desktop_entry(exe_path: &str, minimized: bool) -> String {
    let trimmed: String = exe_path
        .trim()
        .chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect();
    let needs_quoting = trimmed.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '\\' | '$' | '`' | '>' | '<' | '~' | '|' | '&' | ';' | '*' | '?' | '#'
                    | '(' | ')'
            )
    });
    let exec_bin = if needs_quoting {
        let mut escaped = String::with_capacity(trimmed.len() + 4);
        escaped.push('"');
        for ch in trimmed.chars() {
            if matches!(ch, '\\' | '"' | '$' | '`') {
                escaped.push('\\');
            }
            escaped.push(ch);
        }
        escaped.push('"');
        escaped
    } else {
        trimmed
    };
    let exec_line = if minimized {
        format!("{exec_bin} --minimized")
    } else {
        exec_bin
    };
    format!(
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=zhub\nComment=Zapret & VPN Control Center\nExec={exec_line}\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    )
}

#[allow(dead_code)]
fn parse_autostart_desktop_entry(content: &str) -> (bool, bool) {
    let exec_line = content
        .lines()
        .map(str::trim)
        .find(|line| !line.starts_with('#') && line.starts_with("Exec="));
    match exec_line {
        Some(line) if !line["Exec=".len()..].trim().is_empty() => {
            (true, line.contains("--minimized"))
        }
        _ => (false, false),
    }
}

#[cfg(not(windows))]
fn autostart_config_home() -> ZhubResult<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::config_dir)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or_else(|| {
            ZhubError::Platform("Unable to determine XDG config directory for autostart".to_string())
        })
}

#[cfg(not(windows))]
fn linux_autostart_desktop_path() -> ZhubResult<PathBuf> {
    Ok(autostart_config_home()?
        .join("autostart")
        .join("zhub.desktop"))
}

pub fn get_autostart_status() -> (bool, bool) {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let Ok(run_key) = hkcu.open_subkey_with_flags(
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            KEY_READ,
        ) else {
            return (false, false);
        };
        match run_key.get_value::<String, _>("zhub") {
            Ok(val) if !val.trim().is_empty() => (true, val.contains("--minimized")),
            _ => (false, false),
        }
    }

    #[cfg(not(windows))]
    {
        match detect_autostart_env() {
            Ok(env) => autostart_status_with_env(&env),
            Err(_) => (false, false),
        }
    }
}

#[cfg(not(windows))]
const AUTOSTART_BEGIN: &str = ">>> zhub autostart >>>";
#[cfg(not(windows))]
const AUTOSTART_END: &str = "<<< zhub autostart <<<";
#[cfg(not(windows))]
const AUTOSTART_SYSTEMD_UNIT: &str = "zhub-autostart.service";

#[cfg(not(windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct AutostartEnv {
    config_home: PathBuf,
    exe_path: PathBuf,
    current_desktop: String,
    session_desktop: String,
    hyprland: bool,
    sway: bool,
    niri: bool,
    graphical_session: bool,
}

#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AutostartKind {
    Ryoku,
    Hyprland,
    SystemdUser,
    Sway,
    Niri,
    Xdg,
}

#[cfg(not(windows))]
impl AutostartKind {
    fn environment(self) -> &'static str {
        match self {
            Self::Ryoku => "hyprland-ryoku",
            Self::Hyprland => "hyprland",
            Self::SystemdUser => "systemd-user",
            Self::Sway => "sway",
            Self::Niri => "niri",
            Self::Xdg => "xdg",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ryoku => "Ryoku Hyprland",
            Self::Hyprland => "Hyprland",
            Self::SystemdUser => "systemd user",
            Self::Sway => "Sway",
            Self::Niri => "niri",
            Self::Xdg => "XDG",
        }
    }
}

#[cfg(not(windows))]
fn autostart_exe_path() -> ZhubResult<PathBuf> {
    std::env::var_os("APPIMAGE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .map(Ok)
        .unwrap_or_else(std::env::current_exe)
        .map_err(|e| {
            ZhubError::Platform(format!("Failed to resolve current executable path: {e}"))
        })
}

#[cfg(not(windows))]
fn systemd_graphical_session_active() -> bool {
    Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "graphical-session.target"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn detect_autostart_env() -> ZhubResult<AutostartEnv> {
    let current_desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let session_desktop = std::env::var("XDG_SESSION_DESKTOP").unwrap_or_default();
    let desktop = format!("{current_desktop} {session_desktop}").to_ascii_lowercase();
    let env_nonempty = |key: &str| {
        std::env::var_os(key)
            .map(|value| !value.is_empty())
            .unwrap_or(false)
    };
    Ok(AutostartEnv {
        config_home: autostart_config_home()?,
        exe_path: autostart_exe_path()?,
        hyprland: env_nonempty("HYPRLAND_INSTANCE_SIGNATURE") || desktop.contains("hyprland"),
        sway: env_nonempty("SWAYSOCK") || desktop.contains("sway"),
        niri: env_nonempty("NIRI_SOCKET") || desktop.contains("niri"),
        graphical_session: systemd_graphical_session_active(),
        current_desktop,
        session_desktop,
    })
}

#[cfg(not(windows))]
fn autostart_kind(env: &AutostartEnv) -> AutostartKind {
    let desktop = format!("{} {}", env.current_desktop, env.session_desktop).to_ascii_lowercase();
    let xdg_only = desktop.contains("gnome")
        || desktop.contains("kde")
        || desktop.contains("plasma")
        || desktop.contains("xfce");
    // A native compositor mechanism wins over a merely active
    // graphical-session.target: Ryoku/Hyprland, Sway and niri sessions can
    // have that target active without being uwsm-managed, and picking
    // systemd there would duplicate the compositor entry.
    if env.hyprland {
        if env.config_home.join("hypr").join("user.lua").is_file()
            || env
                .config_home
                .join("hypr")
                .join("modules")
                .join("autostart.lua")
                .is_file()
        {
            AutostartKind::Ryoku
        } else {
            AutostartKind::Hyprland
        }
    } else if env.sway {
        AutostartKind::Sway
    } else if env.niri {
        AutostartKind::Niri
    } else if env.graphical_session && !xdg_only {
        AutostartKind::SystemdUser
    } else {
        AutostartKind::Xdg
    }
}

#[cfg(not(windows))]
fn autostart_xdg_path(env: &AutostartEnv) -> PathBuf {
    env.config_home.join("autostart").join("zhub.desktop")
}

#[cfg(not(windows))]
fn autostart_session_path(env: &AutostartEnv, kind: AutostartKind) -> Option<PathBuf> {
    match kind {
        AutostartKind::Ryoku => Some(env.config_home.join("hypr").join("user.lua")),
        AutostartKind::Hyprland => Some(env.config_home.join("hypr").join("hyprland.conf")),
        AutostartKind::SystemdUser => Some(systemd_unit_path(env)),
        AutostartKind::Sway => Some(env.config_home.join("sway").join("config")),
        AutostartKind::Niri => Some(env.config_home.join("niri").join("config.kdl")),
        AutostartKind::Xdg => None,
    }
}

#[cfg(not(windows))]
fn systemd_unit_path(env: &AutostartEnv) -> PathBuf {
    env.config_home
        .join("systemd")
        .join("user")
        .join(AUTOSTART_SYSTEMD_UNIT)
}

#[cfg(not(windows))]
fn systemd_wants_path(env: &AutostartEnv) -> PathBuf {
    env.config_home
        .join("systemd")
        .join("user")
        .join("graphical-session.target.wants")
        .join(AUTOSTART_SYSTEMD_UNIT)
}

#[cfg(not(windows))]
fn comment_prefix(kind: AutostartKind) -> &'static str {
    match kind {
        AutostartKind::Ryoku => "--",
        AutostartKind::Niri => "//",
        _ => "#",
    }
}

#[cfg(not(windows))]
fn read_autostart_file(path: &Path) -> ZhubResult<Option<String>> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ZhubError::Platform(format!(
            "Failed to read autostart config {}: {error}",
            path.display()
        ))),
    }
}

#[cfg(not(windows))]
fn validate_managed_block(content: &str, path: &Path) -> ZhubResult<()> {
    if content.contains(AUTOSTART_BEGIN) != content.contains(AUTOSTART_END) {
        return Err(ZhubError::Platform(format!(
            "Malformed zhub autostart block in {}",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
fn read_managed_candidate(path: &Path) -> ZhubResult<Option<String>> {
    let content = read_autostart_file(path)?;
    if let Some(text) = &content {
        validate_managed_block(text, path)?;
    }
    Ok(content)
}

#[cfg(not(windows))]
fn managed_block_range(content: &str, prefix: &str) -> Option<(usize, usize)> {
    let begin = format!("{prefix} {AUTOSTART_BEGIN}");
    let end_marker = format!("{prefix} {AUTOSTART_END}");
    let begin_pos = content.find(&begin)?;
    let line_start = content[..begin_pos]
        .rfind('\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    let end_pos = content[begin_pos..].find(&end_marker)? + begin_pos + end_marker.len();
    let line_end = content[end_pos..]
        .find('\n')
        .map(|index| end_pos + index + 1)
        .unwrap_or(content.len());
    Some((line_start, line_end))
}

#[cfg(not(windows))]
fn upsert_managed_block(content: &str, prefix: &str, body: &str) -> String {
    let block = format!("{prefix} {AUTOSTART_BEGIN}\n{body}\n{prefix} {AUTOSTART_END}\n");
    if let Some((start, end)) = managed_block_range(content, prefix) {
        let mut updated = String::with_capacity(content.len() + block.len());
        updated.push_str(&content[..start]);
        updated.push_str(&block);
        updated.push_str(&content[end..]);
        updated
    } else {
        let mut updated = content.to_string();
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        updated.push_str(&block);
        updated
    }
}

#[cfg(not(windows))]
fn remove_managed_block(content: &str, prefix: &str) -> String {
    match managed_block_range(content, prefix) {
        Some((start, end)) => format!("{}{}", &content[..start], &content[end..]),
        None => content.to_string(),
    }
}

#[cfg(not(windows))]
fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || "_@%+=:,./-".contains(ch))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(not(windows))]
fn autostart_command(env: &AutostartEnv, minimized: bool) -> String {
    let mut command = shell_quote(&env.exe_path.to_string_lossy());
    if minimized {
        command.push_str(" --minimized");
    }
    command
}

#[cfg(not(windows))]
fn lua_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('\"', "\\\""))
}

#[cfg(not(windows))]
fn kdl_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('\"', "\\\""))
}

#[cfg(not(windows))]
fn session_body(env: &AutostartEnv, kind: AutostartKind, minimized: bool) -> String {
    match kind {
        AutostartKind::Ryoku => format!(
            "hl.on(\"hyprland.start\", function()\n    hl.exec_cmd({})\nend)",
            lua_string(&autostart_command(env, minimized))
        ),
        AutostartKind::Hyprland => format!("exec-once = {}", autostart_command(env, minimized)),
        AutostartKind::Sway => format!("exec {}", autostart_command(env, minimized)),
        AutostartKind::Niri => {
            let exe = kdl_string(&env.exe_path.to_string_lossy());
            if minimized {
                format!("spawn-at-startup {exe} \"--minimized\"")
            } else {
                format!("spawn-at-startup {exe}")
            }
        }
        AutostartKind::SystemdUser | AutostartKind::Xdg => String::new(),
    }
}

#[cfg(not(windows))]
fn contains_manual_autostart(content: &str, kind: AutostartKind, exe: &str) -> bool {
    let unmanaged = remove_managed_block(content, comment_prefix(kind));
    match kind {
        AutostartKind::Ryoku => {
            unmanaged.contains("hyprland.start")
                && unmanaged.contains("hl.exec_cmd")
                && unmanaged.contains(exe)
        }
        AutostartKind::Hyprland => unmanaged.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.starts_with("exec-once") && trimmed.contains(exe)
        }),
        AutostartKind::Sway => unmanaged.lines().any(|line| {
            let trimmed = line.trim();
            (trimmed.starts_with("exec ") || trimmed.starts_with("exec\t"))
                && trimmed.contains(exe)
        }),
        AutostartKind::Niri => unmanaged.contains("spawn-at-startup") && unmanaged.contains(exe),
        AutostartKind::SystemdUser | AutostartKind::Xdg => false,
    }
}

#[cfg(not(windows))]
fn systemd_exec_start(env: &AutostartEnv, minimized: bool) -> String {
    let exe = env.exe_path.to_string_lossy();
    let quoted = format!(
        "\"{}\"",
        exe.replace('\\', "\\\\")
            .replace('\"', "\\\"")
            .replace('%', "%%")
    );
    if minimized {
        format!("{quoted} --minimized")
    } else {
        quoted
    }
}

#[cfg(not(windows))]
fn systemd_unit_content(env: &AutostartEnv, minimized: bool) -> String {
    format!(
        "# Managed by zhub autostart\n[Unit]\nDescription=zhub autostart\nAfter=graphical-session.target\nPartOf=graphical-session.target\n\n[Service]\nType=simple\nExecStart={}\nRestart=no\n\n[Install]\nWantedBy=graphical-session.target\n",
        systemd_exec_start(env, minimized)
    )
}

#[cfg(not(windows))]
fn validate_systemd_autostart(env: &AutostartEnv) -> ZhubResult<()> {
    let unit = systemd_unit_path(env);
    if unit.exists() && !unit.is_file() {
        return Err(ZhubError::Platform(format!(
            "Autostart unit path is not a file: {}",
            unit.display()
        )));
    }
    let wants = systemd_wants_path(env);
    match fs::symlink_metadata(&wants) {
        Ok(metadata) if metadata.file_type().is_symlink() => Ok(()),
        Ok(_) => Err(ZhubError::Platform(format!(
            "Refusing to replace foreign autostart enablement file: {}",
            wants.display()
        ))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(not(windows))]
fn write_systemd_autostart(env: &AutostartEnv, minimized: bool) -> ZhubResult<()> {
    validate_systemd_autostart(env)?;
    let unit = systemd_unit_path(env);
    atomic_write_bytes(&unit, systemd_unit_content(env, minimized).as_bytes(), false)?;
    let wants = systemd_wants_path(env);
    if let Some(parent) = wants.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(&wants) {
        Ok(metadata) if metadata.file_type().is_symlink() => fs::remove_file(&wants)?,
        Ok(_) => {
            return Err(ZhubError::Platform(format!(
                "Refusing to replace foreign autostart enablement file: {}",
                wants.display()
            )))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("../zhub-autostart.service", &wants)?;
    Ok(())
}

#[cfg(not(windows))]
fn remove_systemd_autostart(env: &AutostartEnv) -> ZhubResult<()> {
    for path in [systemd_wants_path(env), systemd_unit_path(env)] {
        match fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn systemd_autostart_present(env: &AutostartEnv) -> bool {
    systemd_unit_path(env).is_file()
        && fs::symlink_metadata(systemd_wants_path(env))
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
}

#[cfg(not(windows))]
fn autostart_candidate_paths(env: &AutostartEnv) -> Vec<PathBuf> {
    vec![
        env.config_home.join("hypr").join("user.lua"),
        env.config_home.join("hypr").join("hyprland.conf"),
        env.config_home.join("sway").join("config"),
        env.config_home.join("niri").join("config.kdl"),
    ]
}

#[cfg(not(windows))]
fn validate_managed_candidates(env: &AutostartEnv) -> ZhubResult<()> {
    for path in autostart_candidate_paths(env) {
        read_managed_candidate(&path)?;
    }
    validate_systemd_autostart(env)
}

#[cfg(not(windows))]
fn validate_autostart_target(
    env: &AutostartEnv,
    kind: AutostartKind,
) -> ZhubResult<Option<String>> {
    match kind {
        AutostartKind::Xdg | AutostartKind::SystemdUser => Ok(None),
        AutostartKind::Ryoku => {
            let path = autostart_session_path(env, kind).expect("ryoku path");
            match read_managed_candidate(&path)? {
                Some(content) => Ok(Some(content)),
                None if env
                    .config_home
                    .join("hypr")
                    .join("modules")
                    .join("autostart.lua")
                    .is_file() =>
                {
                    Ok(None)
                }
                None => Err(ZhubError::Platform(format!(
                    "Ryoku Hyprland user config not found: {}",
                    path.display()
                ))),
            }
        }
        AutostartKind::Hyprland | AutostartKind::Sway | AutostartKind::Niri => {
            let path = autostart_session_path(env, kind).expect("session path");
            read_managed_candidate(&path)?.ok_or_else(|| {
                ZhubError::Platform(format!(
                    "{} config not found: {}",
                    kind.label(),
                    path.display()
                ))
            }).map(Some)
        }
    }
}

#[cfg(not(windows))]
fn remove_managed_session_entries(
    env: &AutostartEnv,
    except: Option<AutostartKind>,
) -> ZhubResult<()> {
    let candidates = [
        (AutostartKind::Ryoku, env.config_home.join("hypr").join("user.lua")),
        (AutostartKind::Hyprland, env.config_home.join("hypr").join("hyprland.conf")),
        (AutostartKind::Sway, env.config_home.join("sway").join("config")),
        (AutostartKind::Niri, env.config_home.join("niri").join("config.kdl")),
    ];
    for (candidate_kind, path) in candidates {
        if Some(candidate_kind) == except {
            continue;
        }
        if let Some(content) = read_managed_candidate(&path)? {
            let cleaned = remove_managed_block(&content, comment_prefix(candidate_kind));
            if cleaned != content {
                atomic_write_bytes(&path, cleaned.as_bytes(), false)?;
            }
        }
    }
    if except != Some(AutostartKind::SystemdUser) {
        remove_systemd_autostart(env)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn session_entry_status(
    env: &AutostartEnv,
    kind: AutostartKind,
) -> (Option<String>, bool, Option<String>) {
    match kind {
        AutostartKind::Xdg => (None, false, None),
        AutostartKind::SystemdUser => {
            if systemd_autostart_present(env) {
                (Some(systemd_unit_path(env).to_string_lossy().to_string()), false, None)
            } else {
                (None, false, None)
            }
        }
        AutostartKind::Ryoku | AutostartKind::Hyprland | AutostartKind::Sway | AutostartKind::Niri => {
            let path = autostart_session_path(env, kind).expect("session path");
            match read_managed_candidate(&path) {
                Ok(Some(content)) => {
                    let exe = env.exe_path.to_string_lossy().into_owned();
                    let manual = contains_manual_autostart(&content, kind, &exe);
                    if content.contains(AUTOSTART_BEGIN) || manual {
                        (Some(path.to_string_lossy().to_string()), manual, None)
                    } else {
                        (None, false, None)
                    }
                }
                Ok(None) => (None, false, None),
                Err(error) => (None, false, Some(error.to_string())),
            }
        }
    }
}

#[cfg(not(windows))]
fn autostart_report_with_env(env: &AutostartEnv) -> AutostartReport {
    let kind = autostart_kind(env);
    let xdg_entry = read_autostart_file(&autostart_xdg_path(env))
        .ok()
        .flatten()
        .map(|content| parse_autostart_desktop_entry(&content).0)
        .unwrap_or(false);
    let (session_entry, manual, session_error) = session_entry_status(env, kind);
    let detail = if let Some(error) = session_error {
        format!("Could not read session autostart config: {error}")
    } else if manual {
        format!(
            "Manual zhub autostart entry found in {}; zhub will not rewrite it",
            session_entry.as_deref().unwrap_or_default()
        )
    } else if xdg_entry && session_entry.is_some() {
        format!(
            "XDG autostart entry and {} session entry are present",
            kind.label()
        )
    } else if xdg_entry && kind == AutostartKind::Xdg {
        "XDG autostart entry is present".to_string()
    } else if xdg_entry {
        "XDG autostart entry is present, but the current session entry is missing".to_string()
    } else if session_entry.is_some() {
        "Session autostart entry is present, but the XDG entry is missing".to_string()
    } else {
        "Autostart is disabled".to_string()
    };
    AutostartReport {
        environment: kind.environment().to_string(),
        xdg_entry,
        session_entry,
        detail,
    }
}

#[cfg(not(windows))]
fn autostart_status_with_env(env: &AutostartEnv) -> (bool, bool) {
    let report = autostart_report_with_env(env);
    let enabled = report.xdg_entry || report.session_entry.is_some();
    let mut minimized = read_autostart_file(&autostart_xdg_path(env))
        .ok()
        .flatten()
        .map(|content| parse_autostart_desktop_entry(&content).1)
        .unwrap_or(false);
    if !minimized {
        if let Some(path) = &report.session_entry {
            minimized = read_autostart_file(Path::new(path))
                .ok()
                .flatten()
                .map(|content| content.contains("--minimized"))
                .unwrap_or(false);
        }
    }
    (enabled, minimized)
}

#[cfg(not(windows))]
fn reconcile_autostart_with_env(
    enabled: bool,
    minimized: bool,
    env: &AutostartEnv,
) -> ZhubResult<AutostartReport> {
    let kind = autostart_kind(env);
    validate_managed_candidates(env)?;
    if enabled {
        let target_content = validate_autostart_target(env, kind)?;
        let exe = env.exe_path.to_string_lossy().into_owned();
        let manual = target_content
            .as_deref()
            .map(|content| contains_manual_autostart(content, kind, &exe))
            .unwrap_or(false);
        match kind {
            AutostartKind::Xdg => {}
            AutostartKind::SystemdUser => write_systemd_autostart(env, minimized)?,
            AutostartKind::Ryoku
            | AutostartKind::Hyprland
            | AutostartKind::Sway
            | AutostartKind::Niri => {
                if !manual {
                    let path = autostart_session_path(env, kind).expect("session path");
                    let existing = target_content.clone().unwrap_or_default();
                    let updated = upsert_managed_block(
                        &existing,
                        comment_prefix(kind),
                        &session_body(env, kind, minimized),
                    );
                    atomic_write_bytes(&path, updated.as_bytes(), false)?;
                }
            }
        }
        remove_managed_session_entries(env, Some(kind))?;
        let entry = format_autostart_desktop_entry(&env.exe_path.to_string_lossy(), minimized);
        atomic_write_bytes(&autostart_xdg_path(env), entry.as_bytes(), false)?;
    } else {
        remove_managed_session_entries(env, None)?;
        match fs::remove_file(autostart_xdg_path(env)) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(autostart_report_with_env(env))
}

pub fn autostart_report() -> AutostartReport {
    #[cfg(windows)]
    {
        let (enabled, _) = get_autostart_status();
        AutostartReport {
            environment: "windows".to_string(),
            xdg_entry: false,
            session_entry: None,
            detail: if enabled {
                "Windows Run registry autostart is enabled".to_string()
            } else {
                "Autostart is disabled".to_string()
            },
        }
    }
    #[cfg(not(windows))]
    {
        match detect_autostart_env() {
            Ok(env) => autostart_report_with_env(&env),
            Err(error) => AutostartReport {
                environment: "unknown".to_string(),
                xdg_entry: false,
                session_entry: None,
                detail: error.to_string(),
            },
        }
    }
}

pub fn reconcile_autostart(enabled: bool, minimized: bool) -> ZhubResult<AutostartReport> {
    #[cfg(windows)]
    {
        set_autostart_legacy(enabled, minimized)?;
        Ok(autostart_report())
    }
    #[cfg(not(windows))]
    {
        let env = detect_autostart_env()?;
        reconcile_autostart_with_env(enabled, minimized, &env)
    }
}

pub fn set_autostart(enabled: bool, minimized: bool) -> ZhubResult<()> {
    reconcile_autostart(enabled, minimized).map(|_| ())
}

#[allow(dead_code)]
fn set_autostart_legacy(enabled: bool, minimized: bool) -> ZhubResult<()> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, KEY_WRITE};
        use winreg::RegKey;

        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let (run_key, _) = hkcu
            .create_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Run",
                KEY_WRITE,
            )
            .map_err(|e| ZhubError::Platform(format!("Failed to open HKCU Run registry key: {e}")))?;

        if enabled {
            let exe = std::env::current_exe().map_err(|e| {
                ZhubError::Platform(format!("Failed to resolve current executable path: {e}"))
            })?;
            let launcher = exe.with_file_name("zhub-startup.exe");
            let exe = if launcher.is_file() { launcher } else { exe };
            let suffix = if minimized { " --minimized" } else { "" };
            let cmd = format!("\"{}\"{}", exe.display(), suffix);
            run_key.set_value("zhub", &cmd).map_err(|e| {
                ZhubError::Platform(format!("Failed to write HKCU Run autostart value: {e}"))
            })?;
        } else if let Err(e) = run_key.delete_value("zhub") {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(ZhubError::Platform(format!(
                    "Failed to delete HKCU Run autostart value: {e}"
                )));
            }
        }
        Ok(())
    }

    #[cfg(not(windows))]
    {
        let path = linux_autostart_desktop_path()?;
        if enabled {
            let exe = std::env::var_os("APPIMAGE")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .map(Ok)
                .unwrap_or_else(std::env::current_exe)
                .map_err(|e| {
                    ZhubError::Platform(format!("Failed to resolve current executable path: {e}"))
                })?;
            let entry = format_autostart_desktop_entry(&exe.to_string_lossy(), minimized);
            atomic_write_bytes(&path, entry.as_bytes(), false)?;
        } else if let Err(e) = fs::remove_file(&path) {
            if e.kind() != std::io::ErrorKind::NotFound {
                return Err(e.into());
            }
        }
        Ok(())
    }
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

fn is_nonempty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

fn read_named_version_file(dir: &Path, filename: &str) -> Option<String> {
    let path = dir.join(filename);
    if !is_regular_file(&path) {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn read_version_file(dir: &Path) -> Option<String> {
    read_named_version_file(dir, "zapret_version.txt")
}

fn read_zapret2_version_file(dir: &Path) -> Option<String> {
    read_named_version_file(dir, "zapret2_version.txt")
}

fn check_lua_ready(paths: &AppPaths) -> (bool, Vec<String>) {
    check_lua_ready_with_system(paths, true)
}

fn check_lua_ready_with_system(
    paths: &AppPaths,
    include_system_paths: bool,
) -> (bool, Vec<String>) {
    let _ = include_system_paths;
    let mut missing = Vec::new();
    for &file in REQUIRED_LUA_FILES {
        let in_local = is_regular_file(&paths.lua_dir.join(file));
        #[cfg(not(windows))]
        let in_system =
            include_system_paths && is_regular_file(&Path::new("/opt/zapret2/lua").join(file));
        #[cfg(windows)]
        let in_system = false;

        if !in_local && !in_system {
            missing.push(file.to_string());
        }
    }
    (missing.is_empty(), missing)
}

#[cfg(windows)]
#[allow(dead_code)]
fn is_image_running(image_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {image_name}");
    let output = Command::new("tasklist")
        .args(["/FI", &filter, "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output();
    match output {
        Ok(out) if out.status.success() => {
            let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
            stdout.contains(&image_name.to_ascii_lowercase())
        }
        _ => false,
    }
}

#[cfg(windows)]
#[allow(dead_code)]
fn is_winws_running() -> bool {
    is_image_running("winws.exe")
}

#[cfg(windows)]
#[allow(dead_code)]
fn is_winws2_running() -> bool {
    is_image_running("winws2.exe")
}

#[cfg(windows)]
fn vendor_zapret_hint_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        let v = cwd.join("vendor").join("zapret");
        dirs.push(v.clone());
        dirs.push(v.join("binaries").join("windows-x86_64"));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let v = parent.join("vendor").join("zapret");
            dirs.push(v.clone());
            dirs.push(v.join("binaries").join("windows-x86_64"));
        }
    }
    dirs
}

pub fn detect_zapret_install(paths: &AppPaths) -> ZapretInstallStatus {
    detect_zapret_install_for_engine(paths, "zapret2")
}

pub fn detect_zapret_install_for_engine(paths: &AppPaths, engine: &str) -> ZapretInstallStatus {
    detect_zapret_install_for_engine_with_system(paths, engine, true)
}

fn detect_zapret_install_for_engine_with_system(
    paths: &AppPaths,
    engine: &str,
    include_system_paths: bool,
) -> ZapretInstallStatus {
    let active_engine = if engine == "zapret1" {
        "zapret1"
    } else {
        "zapret2"
    };
    let (lua_ready, missing_lua) = check_lua_ready_with_system(paths, include_system_paths);

    #[cfg(windows)]
    {
        // --- Zapret v1 detection ---
        let mut v1_candidates = vec![
            paths.zapret_dir.clone(),
            paths
                .zapret_dir
                .join("binaries")
                .join("windows-x86_64"),
        ];
        let has_writable_winws = v1_candidates
            .iter()
            .any(|d| is_regular_file(&d.join("winws.exe")));
        if include_system_paths && !has_writable_winws {
            v1_candidates.extend(vendor_zapret_hint_dirs());
        }
        let v1_chosen_dir = v1_candidates
            .iter()
            .find(|d| is_regular_file(&d.join("winws.exe")))
            .cloned()
            .unwrap_or_else(|| paths.zapret_dir.clone());

        let mut v1_missing = Vec::new();
        for &file in REQUIRED_WINDOWS_FILES {
            if !is_regular_file(&v1_chosen_dir.join(file)) {
                v1_missing.push(file.to_string());
            }
        }
        let v1_bin = v1_chosen_dir.join("winws.exe");
        let v1_binary_path = if is_regular_file(&v1_bin) {
            v1_bin.to_string_lossy().to_string()
        } else {
            String::new()
        };
        let v1_windivert = is_regular_file(&v1_chosen_dir.join("WinDivert.dll"))
            && is_regular_file(&v1_chosen_dir.join("WinDivert64.sys"));
        let v1_cygwin = is_regular_file(&v1_chosen_dir.join("cygwin1.dll"));
        let v1_installed = v1_missing.is_empty();
        let v1_version = read_version_file(&paths.zapret_dir)
            .or_else(|| read_version_file(&v1_chosen_dir));

        // --- Zapret v2 detection ---
        let v2_candidates = [
            paths.zapret2_dir.clone(),
            paths
                .zapret2_dir
                .join("binaries")
                .join("windows-x86_64"),
        ];
        let v2_chosen_dir = v2_candidates
            .iter()
            .find(|d| is_regular_file(&d.join("winws2.exe")))
            .cloned()
            .unwrap_or_else(|| paths.zapret2_dir.clone());

        let mut v2_missing = Vec::new();
        for &file in REQUIRED_WINDOWS_V2_FILES {
            if !is_regular_file(&v2_chosen_dir.join(file)) {
                v2_missing.push(file.to_string());
            }
        }
        for lua_file in &missing_lua {
            v2_missing.push(format!("lua/{lua_file}"));
        }
        let v2_bin = v2_chosen_dir.join("winws2.exe");
        let v2_binary_path = if is_regular_file(&v2_bin) {
            v2_bin.to_string_lossy().to_string()
        } else {
            String::new()
        };
        let v2_windivert = is_regular_file(&v2_chosen_dir.join("WinDivert.dll"))
            && is_regular_file(&v2_chosen_dir.join("WinDivert64.sys"));
        let v2_cygwin = is_regular_file(&v2_chosen_dir.join("cygwin1.dll"));
        let v2_installed = v2_missing.is_empty() && lua_ready;
        let v2_version = read_zapret2_version_file(&paths.zapret2_dir)
            .or_else(|| read_zapret2_version_file(&v2_chosen_dir));

        let config_exists = is_nonempty_regular_file(&paths.zapret_dir.join("config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret.config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret.conf"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret2.preset"));
        let hostlist_exists = is_regular_file(&paths.lists_dir.join("zapret-hosts-user.txt"))
            || is_regular_file(&paths.lists_dir.join("list-general.txt"))
            || is_regular_file(
                &paths
                    .zapret_dir
                    .join("lists")
                    .join("zapret-hosts-user.txt"),
            );

        let service_active = include_system_paths && has_foreign_zapret(None);

        if active_engine == "zapret2" {
            ZapretInstallStatus {
                engine: "zapret2".to_string(),
                installed: v2_installed,
                installed_version: v2_version.clone(),
                binary_path: v2_binary_path,
                install_dir: paths.zapret2_dir.to_string_lossy().to_string(),
                windivert_found: v2_windivert,
                cygwin_found: v2_cygwin,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v2_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        } else {
            ZapretInstallStatus {
                engine: "zapret1".to_string(),
                installed: v1_installed,
                installed_version: v1_version.clone(),
                binary_path: v1_binary_path,
                install_dir: paths.zapret_dir.to_string_lossy().to_string(),
                windivert_found: v1_windivert,
                cygwin_found: v1_cygwin,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v1_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        }
    }

    #[cfg(not(windows))]
    {
        // --- Zapret v1 detection ---
        let mut v1_candidates = vec![
            paths.zapret_dir.join("nfqws"),
            paths.zapret_dir.join("nfq").join("nfqws"),
        ];
        if include_system_paths {
            v1_candidates.extend([
                PathBuf::from("/opt/zapret/nfq/nfqws"),
                PathBuf::from("/usr/bin/nfqws"),
                PathBuf::from("/usr/local/bin/nfqws"),
            ]);
        }
        let v1_found_bin = v1_candidates
            .iter()
            .find(|p| is_executable_file(p))
            .cloned();
        let v1_missing = if v1_found_bin.is_some() {
            Vec::new()
        } else {
            vec!["nfqws".to_string()]
        };
        let v1_installed = v1_missing.is_empty();
        let v1_binary_path = v1_found_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let v1_version = read_version_file(&paths.zapret_dir).or_else(|| {
            if include_system_paths {
                read_version_file(Path::new("/opt/zapret"))
            } else {
                None
            }
        });

        // --- Zapret v2 detection ---
        let mut v2_candidates = vec![
            paths.zapret2_dir.join("nfqws2"),
            paths.zapret2_dir.join("nfq2").join("nfqws2"),
        ];
        if include_system_paths {
            v2_candidates.extend([
                PathBuf::from("/opt/zapret2/nfq2/nfqws2"),
                PathBuf::from("/usr/bin/nfqws2"),
                PathBuf::from("/usr/local/bin/nfqws2"),
            ]);
        }
        let v2_found_bin = v2_candidates
            .iter()
            .find(|p| is_executable_file(p))
            .cloned();
        let mut v2_missing = Vec::new();
        if v2_found_bin.is_none() {
            v2_missing.push("nfqws2".to_string());
        }
        for lua_file in &missing_lua {
            v2_missing.push(format!("lua/{lua_file}"));
        }
        let v2_installed = v2_missing.is_empty() && lua_ready;
        let v2_binary_path = v2_found_bin
            .as_ref()
            .map(|p| p.to_string_lossy().to_string())
            .unwrap_or_default();
        let v2_version = read_zapret2_version_file(&paths.zapret2_dir).or_else(|| {
            if include_system_paths {
                read_zapret2_version_file(Path::new("/opt/zapret2"))
            } else {
                None
            }
        });

        let config_exists = (include_system_paths
            && is_nonempty_regular_file(Path::new("/opt/zapret/config")))
            || is_nonempty_regular_file(&paths.zapret_dir.join("config"))
            || is_nonempty_regular_file(&paths.zapret2_dir.join("config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret.config"))
            || is_nonempty_regular_file(&paths.config_dir.join("zapret2.preset"));
        let hostlist_exists = is_regular_file(&paths.lists_dir.join("zapret-hosts-user.txt"))
            || is_regular_file(&paths.lists_dir.join("list-general.txt"))
            || (include_system_paths
                && is_regular_file(Path::new("/opt/zapret/ipset/zapret-hosts-user.txt")));

        // Cover both engines and tpws mode, not just the selected engine's
        // systemd unit. Checking only zapret2/nfqws2 is how a system
        // zapret.service running nfqws stayed invisible to ZHub.
        let service_active = include_system_paths && has_foreign_zapret(None);

        if active_engine == "zapret2" {
            ZapretInstallStatus {
                engine: "zapret2".to_string(),
                installed: v2_installed,
                installed_version: v2_version.clone(),
                binary_path: v2_binary_path,
                install_dir: paths.zapret2_dir.to_string_lossy().to_string(),
                windivert_found: v2_found_bin.is_some(),
                cygwin_found: true,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v2_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        } else {
            ZapretInstallStatus {
                engine: "zapret1".to_string(),
                installed: v1_installed,
                installed_version: v1_version.clone(),
                binary_path: v1_binary_path,
                install_dir: paths.zapret_dir.to_string_lossy().to_string(),
                windivert_found: v1_installed,
                cygwin_found: true,
                config_exists,
                hostlist_exists,
                service_active,
                missing_files: v1_missing,
                v2_installed,
                v2_version,
                v1_installed,
                v1_version,
                lua_ready,
            }
        }
    }
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    #[cfg(windows)]
    let names: Vec<String> = if binary.to_ascii_lowercase().ends_with(".exe") {
        vec![binary.to_string()]
    } else {
        vec![format!("{binary}.exe"), binary.to_string()]
    };
    #[cfg(not(windows))]
    let names: Vec<String> = vec![binary.to_string()];

    for dir in std::env::split_paths(&path_var) {
        for name in &names {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

pub fn parse_singbox_version_is_supported(version_output: &str) -> bool {
    for line in version_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("sing-box version ") {
            let ver_tok = rest.split_whitespace().next().unwrap_or("");
            let core = ver_tok.split('-').next().unwrap_or(ver_tok);
            let mut parts = core.split('.');
            let major = parts.next().and_then(|s| s.parse::<u32>().ok());
            let minor = parts.next().and_then(|s| s.parse::<u32>().ok());
            if let (Some(maj), Some(min)) = (major, minor) {
                return maj > 1 || (maj == 1 && min >= 12);
            }
        }
    }
    false
}

pub fn parse_singbox_has_native_awg(version_output: &str) -> bool {
    version_output.contains("with_awg") || version_output.contains("-lx.")
}

pub fn singbox_supports_native_awg(bin: &Path) -> bool {
    let mut cmd = Command::new(bin);
    cmd.arg("version").stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_singbox_has_native_awg(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or(false)
}

#[cfg(not(windows))]
fn system_singbox_is_supported(bin: &Path) -> bool {
    Command::new(bin)
        .arg("version")
        .stdin(Stdio::null())
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_singbox_version_is_supported(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or(false)
}

#[cfg(windows)]
fn component_in(root: &Path, exe: &str) -> Option<PathBuf> {
    if !matches!(root.components().next(), Some(std::path::Component::Prefix(prefix))
        if matches!(prefix.kind(), std::path::Prefix::Disk(_))) || !root.is_absolute() {
        return None;
    }
    [root.join(exe), root.join("bin").join(exe)]
        .into_iter().find(|p| is_executable_file(p))
}

#[cfg(windows)]
fn registered_icon_path(value: &str) -> Option<&Path> {
    // DisplayIcon is either a path or a path followed by a numeric resource
    // index. A comma inside a directory or a filename is not a delimiter.
    let text = value.trim();
    let path = match text.rsplit_once(',') {
        Some((path, index)) if index.trim().parse::<i32>().is_ok() => path.trim(),
        _ => text,
    };
    let path = if let Some(quoted) = path.strip_prefix('"') {
        quoted.strip_suffix('"')?
    } else {
        path
    };
    let path = Path::new(path);
    path.is_absolute().then_some(path)
}

#[cfg(windows)]
fn windows_component(product: &str, exe: &str, service: &str) -> Option<PathBuf> {
    use winreg::{enums::*, RegKey};
    let machine = RegKey::predef(HKEY_LOCAL_MACHINE);
    for root in ["ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"]
        .into_iter().filter_map(std::env::var_os).map(PathBuf::from)
    {
        if let Some(path) = component_in(&root.join(product), exe) { return Some(path); }
    }
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let open = |key: &str| machine.open_subkey_with_flags(key, KEY_READ | view);
        for (key, value) in [
            (format!(r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe}"), ""),
            (format!(r"SYSTEM\CurrentControlSet\Services\{service}"), "ImagePath"),
            (format!(r"SOFTWARE\{product}"), ""),
        ] {
            if let Ok(raw) = open(&key).and_then(|k| k.get_value::<String,_>(value)) {
                let text = raw.trim();
                let path = Path::new(text.strip_prefix('"').and_then(|s| s.split('"').next()).unwrap_or(text));
                if let Some(parent) = path.parent().filter(|_| path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe"))) {
                    if let Some(file) = component_in(parent, exe) { return Some(file); }
                }
                if let Some(file) = component_in(path, exe) { return Some(file); }
            }
        }
        let Ok(uninstall) = open(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall") else { continue };
        for key in uninstall.enum_keys().flatten() {
            let Ok(item) = uninstall.open_subkey(&key) else { continue };
            let Ok(label) = item.get_value::<String,_>("DisplayName") else { continue };
            if !label.to_ascii_lowercase().starts_with(&product.to_ascii_lowercase()) { continue; }
            if let Ok(dir) = item.get_value::<String,_>("InstallLocation") {
                if let Some(file) = component_in(Path::new(dir.trim_matches('"')), exe) { return Some(file); }
            }
            if let Ok(icon) = item.get_value::<String,_>("DisplayIcon") {
                if let Some(file) = registered_icon_path(&icon).and_then(Path::parent).and_then(|dir| component_in(dir, exe)) { return Some(file); }
            }
        }
    }
    None
}

#[cfg(all(test, windows))]
#[test]
fn detect_component_by_binary_not_display_name() {
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("Custom VPN");
    fs::create_dir_all(custom.join("bin")).unwrap();
    fs::write(custom.join("awg.exe"), b"cli").unwrap();
    assert!(component_in(&custom, "amneziawg.exe").is_none());
    for name in ["amneziawg.exe", "openvpn.exe", "sing-box.exe"] {
        let bin = custom.join("bin").join(name);
        fs::write(&bin, b"test").unwrap();
        assert_eq!(component_in(&custom, name), Some(bin));
    }
}

pub fn find_singbox(paths: &AppPaths) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let bin = "sing-box.exe";
        for candidate in [
            paths.data_dir.join("bin").join(bin),
            paths.data_dir.join(bin),
            paths.zapret_dir.join(bin),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        windows_component("sing-box", bin, "sing-box").or_else(|| find_in_path("sing-box"))
    }

    #[cfg(not(windows))]
    {
        let bin = "sing-box";
        for candidate in [
            paths.data_dir.join("bin").join(bin),
            paths.data_dir.join(bin),
            paths.zapret_dir.join(bin),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }

        let mut system_candidates = Vec::new();
        if let Some(in_path) = find_in_path(bin) {
            system_candidates.push(in_path);
        }
        for fixed in ["/usr/local/bin/sing-box", "/usr/bin/sing-box"] {
            let p = PathBuf::from(fixed);
            if !system_candidates.iter().any(|existing| existing == &p) {
                system_candidates.push(p);
            }
        }
        for candidate in system_candidates {
            if is_executable_file(&candidate) && system_singbox_is_supported(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

pub fn find_openvpn(paths: &AppPaths) -> Option<PathBuf> {
    let bin = if cfg!(windows) {
        "openvpn.exe"
    } else {
        "openvpn"
    };
    for candidate in [
        paths.data_dir.join("bin").join(bin),
        paths.data_dir.join(bin),
    ] {
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    #[cfg(windows)]
    for installed in [r"C:\Program Files\OpenVPN\bin\openvpn.exe",r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"] {
        if is_executable_file(Path::new(installed)) { return Some(PathBuf::from(installed)); }
    }
    #[cfg(windows)]
    if let Some(path) = windows_component("OpenVPN", bin, "OpenVPNService") { return Some(path); }
    #[cfg(not(windows))]
    for fixed in ["/usr/sbin/openvpn", "/usr/local/sbin/openvpn", "/usr/bin/openvpn", "/usr/local/bin/openvpn"] {
        if is_executable_file(Path::new(fixed)) { return Some(fixed.into()); }
    }
    find_in_path("openvpn")
}

pub fn find_amneziawg(paths: &AppPaths) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        for candidate in [
            paths.data_dir.join("bin").join("amneziawg.exe"),
            paths.data_dir.join("amneziawg.exe"),
            PathBuf::from(r"C:\Program Files\AmneziaWG\amneziawg.exe"),
            PathBuf::from(r"C:\Program Files (x86)\AmneziaWG\amneziawg.exe"),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        windows_component("AmneziaWG", "amneziawg.exe", "AmneziaWGManager")
            .or_else(|| find_in_path("amneziawg"))
    }
    #[cfg(not(windows))]
    {
        for candidate in [
            paths.data_dir.join("bin").join("awg-quick"),
            PathBuf::from("/usr/bin/awg-quick"),
            PathBuf::from("/usr/local/bin/awg-quick"),
            PathBuf::from("/usr/sbin/awg-quick"),
            PathBuf::from("/usr/local/sbin/awg-quick"),
        ] {
            if is_executable_file(&candidate) {
                return Some(candidate);
            }
        }
        find_in_path("awg-quick")
    }
}

pub fn detect_capabilities(paths: &AppPaths) -> Capabilities {
    let install = detect_zapret_install(paths);
    let singbox_found = find_singbox(paths).is_some();
    let openvpn_found = find_openvpn(paths).is_some();
    let amneziawg_found = find_amneziawg(paths).is_some();
    let is_admin = is_elevated();
    let firewall_backend = crate::linux_fw::detect_firewall_backend();

    Capabilities {
        app_update_method: crate::app_update::local_install_method(),
        zapret: install.v2_installed || install.v1_installed,
        vpn: singbox_found || openvpn_found || amneziawg_found,
        is_admin,
        daemon_connected: false,
        singbox_found,
        openvpn_found,
        amneziawg_found,
        firewall_backend,
    }
}

#[cfg(windows)]
fn create_kill_on_close_job() -> ZhubResult<isize> {
    use std::mem::{size_of, zeroed};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            return Err(ZhubError::Platform(
                "CreateJobObjectW failed for winws.exe guard".to_string(),
            ));
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ok = SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );
        if ok == 0 {
            CloseHandle(job);
            return Err(ZhubError::Platform(
                "SetInformationJobObject(KILL_ON_JOB_CLOSE) failed".to_string(),
            ));
        }

        Ok(job as isize)
    }
}

#[path = "profile_preflight.rs"]
mod profile_preflight;

/// Check via stdin; reject invalid profiles before replacing the running tunnel.
#[cfg(not(test))]
pub(crate) async fn check_singbox(paths: &AppPaths, config: &[u8]) -> ZhubResult<()> {
    let bin = find_singbox(paths).ok_or_else(|| ZhubError::NotFound("sing-box".into()))?;
    let mut command = tokio::process::Command::new(bin);
    command.args(["check", "-c", "stdin"]);
    // Leave room under the desktop's default 30s RPC budget for cleanup and response.
    profile_preflight::validate(&mut command, config, Duration::from_secs(25)).await
}

#[cfg(windows)]
fn scoped_winws_args(
    paths: &AppPaths,
    bin: &Path,
    mut args: Vec<String>,
    scope: Option<&crate::combined::CaptureScope>,
) -> ZhubResult<Vec<String>> {
    let Some(scope) = scope else { return Ok(args) };
    // Ask the installed engine to generate its own filter. --wf-save exits
    // without attaching WinDivert. Both v1 and v2 support --wf-raw.
    let file = paths.config_dir.join(format!("capture-{}.txt", uuid::Uuid::new_v4()));
    let result = Command::new(bin)
        .args(args.iter().filter(|a| a.starts_with("--wf-")))
        .arg(format!("--wf-save={}", file.display()))
        .current_dir(&paths.fake_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status()?;
    let native = fs::read_to_string(&file);
    let _ = fs::remove_file(file);
    let native = native?;
    if !result.success() || native.trim().is_empty() {
        return Err(ZhubError::Platform("Cannot isolate the VPN adapter from Zapret".into()));
    }
    let raw = scope.windows_filter(&native.replace(['\r', '\n'], " "));
    args.retain(|a| !a.starts_with("--wf-"));
    args.insert(0, format!("--wf-raw={raw}"));
    Ok(args)
}

pub(crate) fn args_use_tcp_timestamps(args: &[String]) -> bool {
    args.iter().any(|arg| {
        if arg.contains("tcp_ts=") {
            return true;
        }
        if let Some(val) = arg
            .strip_prefix("--dpi-desync-fooling=")
            .or_else(|| arg.strip_prefix("--dup-fooling="))
        {
            return val.split(',').any(|t| t.trim() == "ts");
        }
        false
    })
}

#[cfg(windows)]
pub fn decode_windows_oem(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::{MultiByteToWideChar, CP_OEMCP};
    if bytes.is_empty() {
        return String::new();
    }
    let len_i32 = i32::try_from(bytes.len()).unwrap_or(i32::MAX);
    // SAFETY: MultiByteToWideChar with cchWideChar=0 returns the required UTF-16 length.
    let needed = unsafe { MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len_i32, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; needed as usize];
    // SAFETY: wide has exactly `needed` UTF-16 elements allocated.
    let written = unsafe {
        MultiByteToWideChar(CP_OEMCP, 0, bytes.as_ptr(), len_i32, wide.as_mut_ptr(), needed)
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    wide.truncate(written as usize);
    String::from_utf16_lossy(&wide)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct WindowsServiceInfo {
    exists: bool,
    state: u32,
    binary_path: Option<String>,
}

#[cfg(any(windows, test))]
fn normalize_windows_driver_path(raw: &str) -> String {
    let mut s = raw.trim().trim_matches('"').trim().replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\??\") {
        s = rest.to_string();
    }
    let lower = s.to_ascii_lowercase();
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    if let Some(rest) = lower.strip_prefix(r"\systemroot\") {
        s = format!("{}\\{}", sys_root.trim_end_matches('\\'), &s[r"\systemroot\".len()..]);
        let _ = rest;
    } else if let Some(rest) = lower.strip_prefix(r"systemroot\") {
        s = format!("{}\\{}", sys_root.trim_end_matches('\\'), &s[r"systemroot\".len()..]);
        let _ = rest;
    }
    s.to_lowercase()
}

vstd::prelude::verus! {

#[cfg(any(windows, test))]
pub(crate) fn windivert_reset_action(
    exists: bool,
    state: u32,
    has_binary_path: bool,
    path_exists_on_disk: bool,
    paths_match: bool,
) -> (r: u8)
    ensures
        !exists ==> r == 0u8,
        (exists && state != 3u32 && has_binary_path && path_exists_on_disk && paths_match) ==> r == 0u8,
        (exists && state == 3u32) ==> r == 1u8,
        (exists && state != 3u32 && (!has_binary_path || !path_exists_on_disk)) ==> r == 2u8,
        (exists && state != 3u32 && has_binary_path && path_exists_on_disk && !paths_match) ==> r == 3u8,
{
    if !exists {
        0
    } else if state == 3 {
        1
    } else if !has_binary_path || !path_exists_on_disk {
        2
    } else if !paths_match {
        3
    } else {
        0
    }
}

#[cfg(any(windows, test))]
pub(crate) fn is_windivert_retry_code(code: Option<i32>, retried: bool) -> (r: bool)
    ensures
        retried ==> !r,
        !retried ==> (r <==> (code == Some(2i32) || code == Some(3i32) || code == Some(34i32) || code == Some(1072i32))),
{
    if retried {
        false
    } else {
        matches!(code, Some(2i32) | Some(3i32) | Some(34i32) | Some(1072i32))
    }
}

#[cfg(any(windows, test))]
pub(crate) fn retry_winws2_start(code: Option<i32>, retried: bool) -> (r: bool)
    ensures
        r <==> (code == Some(34i32) && !retried),
{
    matches!(code, Some(34i32)) && !retried
}

} // verus!

#[cfg(any(windows, test))]
fn windivert_reset_reason(
    exists: bool,
    state: u32,
    binary_path: Option<&str>,
    expected_sys: &Path,
    path_exists_on_disk: bool,
) -> Option<&'static str> {
    let (has_binary_path, paths_match) = match binary_path {
        Some(bp) if !bp.trim().is_empty() => (
            true,
            normalize_windows_driver_path(bp)
                == normalize_windows_driver_path(&expected_sys.to_string_lossy()),
        ),
        _ => (false, false),
    };
    // NOTE: Do NOT reset merely because START_TYPE == SERVICE_DISABLED;
    // WinDivert 2.2 normally sets itself DISABLED after loading.
    match windivert_reset_action(exists, state, has_binary_path, path_exists_on_disk, paths_match) {
        1 => Some("stuck in STOP_PENDING"),
        2 => Some("driver binary missing on disk"),
        3 => Some("points to another WinDivert64.sys"),
        _ => None,
    }
}

#[cfg(any(windows, test))]
fn should_retry_winws_start(code: Option<i32>, detail: &str, retried: bool) -> bool {
    if retried {
        return false;
    }
    if is_windivert_retry_code(code, retried) {
        return true;
    }
    let lower = detail.to_ascii_lowercase();
    lower.contains("cannot find the path") || lower.contains("marked for deletion")
}

#[cfg(any(windows, test))]
fn windivert_error_hint(code: Option<i32>, detail: &str) -> Option<&'static str> {
    let lower = detail.to_lowercase();
    if matches!(code, Some(5 | 577 | 1275))
        || lower.contains("access is denied")
        || lower.contains("отказано в доступе")
        || lower.contains("signature")
        || lower.contains("blocked")
        || lower.contains("577")
        || lower.contains("1275")
    {
        return Some("Антивирус (Defender/Kaspersky/ESET/Dr.Web), «Целостность памяти» (HVCI) или античит (FACEIT AC / Vanguard / BattlEye) заблокировал драйвер WinDivert64.sys.");
    }
    if matches!(code, Some(2 | 3))
        || lower.contains("cannot find the path")
        || lower.contains("cannot find the file")
        || lower.contains("не удается найти")
    {
        return Some("Застряла старая служба WinDivert или антивирус удалил WinDivert64.sys в карантин.");
    }
    if matches!(code, Some(1060 | 1062)) || lower.contains("bfe") {
        return Some("Служба фильтрации Windows Base Filtering Engine (BFE) остановлена или отключена.");
    }
    None
}

#[cfg(windows)]
fn query_windows_service_info(name: &str) -> Option<WindowsServiceInfo> {
    use std::mem::MaybeUninit;
    use std::ptr::null;
    use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QueryServiceStatusEx, QUERY_SERVICE_CONFIGW, SC_HANDLE, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
        SERVICE_STATUS_PROCESS,
    };

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return None;
    }
    let manager = Handle(manager);
    let wide_name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let svc = unsafe {
        OpenServiceW(manager.0, wide_name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)
    };
    if svc.is_null() {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if code == ERROR_SERVICE_DOES_NOT_EXIST as i32 {
            return Some(WindowsServiceInfo {
                exists: false,
                state: 0,
                binary_path: None,
            });
        }
        return None;
    }
    let svc = Handle(svc);
    let mut status = MaybeUninit::<SERVICE_STATUS_PROCESS>::uninit();
    let mut needed = 0u32;
    let ok = unsafe {
        QueryServiceStatusEx(
            svc.0,
            SC_STATUS_PROCESS_INFO,
            status.as_mut_ptr().cast(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    let state = if ok != 0 {
        unsafe { status.assume_init() }.dwCurrentState
    } else {
        0
    };

    let mut cfg_needed = 0u32;
    unsafe {
        QueryServiceConfigW(svc.0, std::ptr::null_mut(), 0, &mut cfg_needed);
    }
    let binary_path = if cfg_needed > 0 && cfg_needed <= 64 * 1024 {
        let mut buf = vec![0u8; cfg_needed as usize];
        let ok_cfg = unsafe {
            QueryServiceConfigW(
                svc.0,
                buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                cfg_needed,
                &mut cfg_needed,
            )
        };
        if ok_cfg != 0 {
            let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
            if cfg.lpBinaryPathName.is_null() {
                None
            } else {
                let mut len = 0usize;
                unsafe {
                    while *cfg.lpBinaryPathName.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(cfg.lpBinaryPathName, len);
                    Some(String::from_utf16_lossy(slice))
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    Some(WindowsServiceInfo {
        exists: true,
        state,
        binary_path,
    })
}

#[cfg(windows)]
fn is_image_running_ci(target_exe: &str) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let mut found = false;
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                    if name.eq_ignore_ascii_case(target_exe) {
                        found = true;
                        break;
                    }
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
    }
    found
}

#[cfg(windows)]
fn stop_and_delete_windows_service(name: &str) -> bool {
    use std::ptr::null;
    use windows_sys::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
        SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS, SERVICE_STATUS,
        SERVICE_STOP, SERVICE_STOPPED,
    };
    const DELETE_ACCESS: u32 = 0x0001_0000;

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
    if manager.is_null() {
        return false;
    }
    let manager = Handle(manager);
    let wide_name: Vec<u16> = name.encode_utf16().chain([0]).collect();
    let svc = unsafe {
        OpenServiceW(
            manager.0,
            wide_name.as_ptr(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE_ACCESS,
        )
    };
    if svc.is_null() {
        let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        return code == ERROR_SERVICE_DOES_NOT_EXIST as i32;
    }
    let svc = Handle(svc);

    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    unsafe {
        ControlService(svc.0, SERVICE_CONTROL_STOP, &mut status);
    }
    let start = std::time::Instant::now();
    while start.elapsed() < Duration::from_millis(1500) {
        if let Some(info) = query_windows_service_info(name) {
            if !info.exists || info.state == SERVICE_STOPPED {
                break;
            }
        } else {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let deleted = unsafe { DeleteService(svc.0) } != 0;
    drop(svc);
    let del_start = std::time::Instant::now();
    while del_start.elapsed() < Duration::from_millis(1500) {
        match query_windows_service_info(name) {
            Some(info) if !info.exists => return true,
            Some(_) => std::thread::sleep(Duration::from_millis(100)),
            None => break,
        }
    }
    deleted
}

#[cfg(windows)]
fn ensure_bfe_service_running() -> ZhubResult<()> {
    use std::ptr::null;
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, StartServiceW, SC_HANDLE,
        SC_MANAGER_CONNECT, SERVICE_RUNNING, SERVICE_START, SERVICE_STOPPED,
    };

    struct Handle(SC_HANDLE);
    impl Drop for Handle {
        fn drop(&mut self) {
            unsafe { CloseServiceHandle(self.0) };
        }
    }

    let Some(info) = query_windows_service_info("BFE") else {
        return Ok(());
    };
    if info.exists && info.state == SERVICE_RUNNING {
        return Ok(());
    }
    if info.exists && info.state == SERVICE_STOPPED {
        let manager = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) };
        if !manager.is_null() {
            let manager = Handle(manager);
            let wide: Vec<u16> = "BFE".encode_utf16().chain([0]).collect();
            let svc = unsafe { OpenServiceW(manager.0, wide.as_ptr(), SERVICE_START) };
            if !svc.is_null() {
                let svc = Handle(svc);
                unsafe {
                    StartServiceW(svc.0, 0, std::ptr::null());
                }
            }
        }
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_millis(2000) {
            if query_windows_service_info("BFE")
                .is_some_and(|s| s.exists && s.state == SERVICE_RUNNING)
            {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Err(ZhubError::Platform(
        "Служба Windows Base Filtering Engine (BFE) остановлена или отключена — драйвер WinDivert без неё не работает. Включите службу BFE в services.msc и повторите запуск.".to_string(),
    ))
}

#[cfg(windows)]
fn prepare_windivert_service(expected_sys: &Path) -> ZhubResult<()> {
    ensure_bfe_service_running()?;
    if is_image_running_ci("goodbyedpi.exe") {
        return Ok(());
    }
    if let Some(wd14) = query_windows_service_info("WinDivert14") {
        if wd14.exists {
            tracing::warn!("Removing legacy WinDivert14 service before starting Zapret");
            stop_and_delete_windows_service("WinDivert14");
        }
    }
    if let Some(wd) = query_windows_service_info("WinDivert") {
        let path_exists = wd
            .binary_path
            .as_deref()
            .map(|bp| {
                let norm = normalize_windows_driver_path(bp);
                !norm.is_empty() && Path::new(&norm).is_file()
            })
            .unwrap_or(false);
        if let Some(reason) = windivert_reset_reason(
            wd.exists,
            wd.state,
            wd.binary_path.as_deref(),
            expected_sys,
            path_exists,
        ) {
            tracing::warn!("Resetting stale WinDivert service: {reason}");
            stop_and_delete_windows_service("WinDivert");
        }
    }
    Ok(())
}

#[cfg(windows)]
fn ensure_windows_tcp_timestamps_enabled() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static TCP_TIMESTAMPS_ENSURED: AtomicBool = AtomicBool::new(false);
    if TCP_TIMESTAMPS_ENSURED.load(Ordering::Relaxed) {
        return;
    }
    let netsh = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("netsh.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\netsh.exe"));
    match Command::new(netsh)
        .args(["interface", "tcp", "set", "global", "timestamps=enabled"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        Ok(out) if out.status.success() => {
            TCP_TIMESTAMPS_ENSURED.store(true, Ordering::Relaxed);
        }
        Ok(out) => {
            let err_text = decode_windows_oem(&out.stderr);
            tracing::warn!(
                "Failed to enable TCP timestamps via netsh ({}): {}",
                out.status,
                err_text.trim()
            );
        }
        Err(e) => {
            tracing::warn!("Failed to run netsh to enable TCP timestamps: {e}");
        }
    }
}

pub fn start_zapret_process(
    paths: &AppPaths,
    cfg: &ZapretConfig,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    start_zapret_scoped(paths, cfg, None, None)
}

pub(crate) fn start_zapret_scoped(
    paths: &AppPaths,
    cfg: &ZapretConfig,
    scope: Option<&crate::combined::CaptureScope>,
    preset: Option<(&str, &crate::GameSettings)>,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    #[cfg(not(windows))]
    let _ = preset;
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Administrator privileges required for WinDivert/winws.exe".to_string(),
            ));
        }
        ensure_no_foreign_zapret(None)?;

        // Strictly resolve winws.exe inside paths.zapret_dir (never accept caller-supplied binary path)
        let primary = paths.zapret_dir.join("winws.exe");
        let fallback = paths
            .zapret_dir
            .join("binaries")
            .join("windows-x86_64")
            .join("winws.exe");

        let winws_path = if is_regular_file(&primary) {
            primary
        } else if is_regular_file(&fallback) {
            fallback
        } else {
            return Err(ZhubError::NotFound(format!(
                "winws.exe not found in {}",
                paths.zapret_dir.display()
            )));
        };

        let winws_dir = winws_path
            .parent()
            .ok_or_else(|| ZhubError::Platform("invalid winws.exe parent directory".to_string()))?;

        if !is_regular_file(&winws_dir.join("WinDivert.dll"))
            || !is_regular_file(&winws_dir.join("WinDivert64.sys"))
        {
            return Err(ZhubError::NotFound(
                "WinDivert.dll and WinDivert64.sys not found alongside winws.exe".to_string(),
            ));
        }

        let builtin = match preset {
            Some((id, settings)) => crate::catalog::classic_args(id, cfg, paths, settings)?,
            None => None,
        };
        let args = if let Some(args) = builtin {
            crate::classic::prepare_assets(paths)?;
            args
        } else {
            crate::zapret_config::compile_winws_args(
                cfg, &paths.zapret_dir, &paths.lists_dir, &paths.fake_dir,
            )?
        };

        paths.ensure_dirs()?;
        prepare_windivert_service(&winws_dir.join("WinDivert64.sys"))?;
        let args = scoped_winws_args(paths, &winws_path, args, scope)?;
        if args_use_tcp_timestamps(&args) {
            ensure_windows_tcp_timestamps_enabled();
        }
        let log_path = paths.data_dir.join("winws.log");

        let mut retried = false;
        'launch: loop {
            let log = File::create(&log_path).ok();
            let stderr_cfg = log
                .as_ref()
                .and_then(|f| f.try_clone().ok())
                .map(Stdio::from)
                .unwrap_or_else(Stdio::null);
            let logging = log.is_some();
            let stdout_cfg = log.map(Stdio::from).unwrap_or_else(Stdio::null);

            let job_handle = create_kill_on_close_job()?;

            let mut cmd = Command::new(&winws_path);
            cmd.args(&args)
                .current_dir(winws_dir)
                .env_clear()
                .stdin(Stdio::null())
                .stdout(stdout_cfg)
                .stderr(stderr_cfg)
                .creation_flags(CREATE_NO_WINDOW);

            for key in ["SYSTEMROOT", "WINDIR", "PATH"] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }

            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    unsafe {
                        windows_sys::Win32::Foundation::CloseHandle(job_handle as HANDLE);
                    }
                    return Err(ZhubError::Platform(format!(
                        "Failed to launch winws.exe: {e}"
                    )));
                }
            };

            unsafe {
                let assigned = AssignProcessToJobObject(
                    job_handle as HANDLE,
                    child.as_raw_handle() as HANDLE,
                );
                if assigned == 0 {
                    let _ = child.kill();
                    let _ = child.wait();
                    windows_sys::Win32::Foundation::CloseHandle(job_handle as HANDLE);
                    return Err(ZhubError::Platform(
                        "AssignProcessToJobObject failed for winws.exe".to_string(),
                    ));
                }
            }

            // Readiness check (600ms) so AV/driver-load crashes surface clearly
            for _ in 0..12 {
                if let Ok(Some(status)) = child.try_wait() {
                    unsafe {
                        windows_sys::Win32::Foundation::CloseHandle(job_handle as HANDLE);
                    }
                    drop(cmd);
                    let detail = if logging {
                        winws_failure_detail(&log_path)
                    } else {
                        "не удалось создать winws.log".to_owned()
                    };
                    if should_retry_winws_start(status.code(), &detail, retried) {
                        retried = true;
                        stop_and_delete_windows_service("WinDivert");
                        std::thread::sleep(Duration::from_millis(750));
                        continue 'launch;
                    }
                    let hint = windivert_error_hint(status.code(), &detail)
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    return Err(ZhubError::Platform(format!(
                        "winws.exe exited immediately with status {status}: {detail}{hint}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }

            return Ok(Some(WinwsProcessGuard {
                child: Some(child),
                job_handle,
            }));
        }
    }

    #[cfg(not(windows))]
    {
        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Root privileges required to run nfqws / zapret (enable and start zhub-daemon.service or run as root)"
                    .to_string(),
            ));
        }

        let candidates = [
            paths.zapret_dir.join("nfqws"),
            paths.zapret_dir.join("nfq").join("nfqws"),
            PathBuf::from("/opt/zapret/nfq/nfqws"),
            PathBuf::from("/usr/bin/nfqws"),
            PathBuf::from("/usr/local/bin/nfqws"),
        ];
        let nfqws_path = candidates
            .into_iter()
            .find(|p| is_executable_file(p))
            .ok_or_else(|| {
                ZhubError::NotFound(format!(
                    "nfqws not found in {}, /opt/zapret/nfq, /usr/bin, or /usr/local/bin",
                    paths.zapret_dir.display()
                ))
            })?;

        // Never move to another queue to coexist with a foreign Zapret:
        // that would run two copies at once. No nfqws/nfqws2/tpws process
        // may already be running and the configured queue must be free.
        ensure_no_foreign_zapret(None)?;
        let qnum = crate::linux_fw::DEFAULT_NFQUEUE_NUM;
        crate::linux_fw::ensure_nfqueue_free(qnum)?;
        let args = crate::zapret_config::compile_nfqws_args(
            cfg,
            &paths.lists_dir,
            &paths.fake_dir,
            qnum,
            crate::linux_fw::DEFAULT_DESYNC_FWMARK,
        )?;

        paths.ensure_dirs()?;
        if let Ok(rendered) = crate::zapret_config::render_linux_config(
            cfg,
            &paths.zapret_dir.to_string_lossy(),
        ) {
            let _ = atomic_write_bytes(&paths.zapret_dir.join("config"), rendered.as_bytes(), false);
        }

        let tcp_ports: Vec<String> = cfg
            .nfqws_ports_tcp
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        let udp_ports: Vec<String> = cfg
            .nfqws_ports_udp
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let fw_spec = crate::linux_fw::LinuxFirewallSpec {
            qnum: crate::linux_fw::DEFAULT_NFQUEUE_NUM,
            fwmark: crate::linux_fw::DEFAULT_DESYNC_FWMARK,
            tcp_out_ports: tcp_ports.clone(),
            udp_out_ports: udp_ports.clone(),
            tcp_in_ports: if cfg.nfqws_tcp_pkt_in > 0 {
                tcp_ports
            } else {
                Vec::new()
            },
            udp_in_ports: if cfg.nfqws_udp_pkt_in > 0 {
                udp_ports
            } else {
                Vec::new()
            },
            tcp_pkt_out: cfg.nfqws_tcp_pkt_out,
            tcp_pkt_in: cfg.nfqws_tcp_pkt_in,
            udp_pkt_out: cfg.nfqws_udp_pkt_out,
            udp_pkt_in: cfg.nfqws_udp_pkt_in,
            queue_empty_tcp: false,
            disable_ipv6: cfg.disable_ipv6,
            prefer_iptables: cfg.fwtype == "iptables",
            combined: scope.is_some(),
        };
        let fw_guard = crate::linux_fw::LinuxFirewallGuard::install(&fw_spec)?;

        let log_path = paths.data_dir.join("nfqws.log");
        let (stdout_cfg, stderr_cfg, fresh_log) = open_child_log(&log_path);

        let mut cmd = Command::new(&nfqws_path);
        cmd.args(&args)
            .current_dir(&paths.fake_dir)
            .env_clear()
            .env("PATH", SAFE_UNIX_PATH)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);
        apply_linux_pdeathsig(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| ZhubError::Platform(format!("Failed to launch nfqws: {e}")))?;

        for _ in 0..5 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = fresh_log.map(read_log_tail).unwrap_or_default();
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("nfqws exited immediately with status {status}")
                } else {
                    format!("nfqws exited immediately ({status}): {tail}")
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        if let Err(err) = ensure_no_foreign_zapret(Some(child.id()))
            .and_then(|_| crate::linux_fw::ensure_nfqueue_owned_by(qnum, child.id()))
        {
            terminate_child_gracefully(&mut child, Duration::from_millis(500));
            drop(fw_guard);
            return Err(err);
        }

        #[cfg(target_os = "linux")]
        let child = SharedWinwsChild::new(child);
        #[cfg(target_os = "linux")]
        let (monitor_stop, monitor_thread) = {
            let (stop, thread) = start_foreign_zapret_monitor(child.clone());
            (Some(stop), Some(thread))
        };

        Ok(Some(WinwsProcessGuard {
            child: Some(child),
            fw_guard: Some(fw_guard),
            #[cfg(target_os = "linux")]
            monitor_stop,
            #[cfg(target_os = "linux")]
            monitor_thread,
        }))
    }
}

pub fn start_zapret2_process(
    paths: &AppPaths,
    raw_preset: &str,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    start_zapret2_process_with_settings(paths, raw_preset, &crate::types::GameSettings::default())
}

pub fn start_zapret2_process_with_settings(
    paths: &AppPaths,
    raw_preset: &str,
    game_settings: &crate::types::GameSettings,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    start_zapret2_scoped(paths, raw_preset, game_settings, None)
}

// retry_winws2_start is defined in the verus! block above.

pub(crate) fn start_zapret2_scoped(
    paths: &AppPaths,
    raw_preset: &str,
    game_settings: &crate::types::GameSettings,
    scope: Option<&crate::combined::CaptureScope>,
) -> ZhubResult<Option<WinwsProcessGuard>> {
    paths.ensure_dirs()?;
    crate::catalog::ensure_zapret2_assets_extracted(
        &paths.lua_dir,
        &paths.lists_dir,
        &paths.fake_dir,
    )?;

    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

        let args = crate::zapret_config::compile_zapret2_args_with_options(
            raw_preset,
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
            true,
            game_settings,
        )?;

        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Administrator privileges required for WinDivert/winws2.exe".to_string(),
            ));
        }
        ensure_no_foreign_zapret(None)?;

        // Strictly resolve winws2.exe inside paths.zapret2_dir
        let primary = paths.zapret2_dir.join("winws2.exe");
        let fallback = paths
            .zapret2_dir
            .join("binaries")
            .join("windows-x86_64")
            .join("winws2.exe");

        let winws2_path = if is_regular_file(&primary) {
            primary
        } else if is_regular_file(&fallback) {
            fallback
        } else {
            return Err(ZhubError::NotFound(format!(
                "winws2.exe not found in {}",
                paths.zapret2_dir.display()
            )));
        };

        let winws2_dir = winws2_path
            .parent()
            .ok_or_else(|| ZhubError::Platform("invalid winws2.exe parent directory".to_string()))?;

        if !is_regular_file(&winws2_dir.join("WinDivert.dll"))
            || !is_regular_file(&winws2_dir.join("WinDivert64.sys"))
        {
            return Err(ZhubError::NotFound(
                "WinDivert.dll and WinDivert64.sys not found alongside winws2.exe".to_string(),
            ));
        }

        let (lua_ready, missing_lua) = check_lua_ready(paths);
        if !lua_ready {
            return Err(ZhubError::NotFound(format!(
                "Missing Zapret 2 Lua scripts in {}: {}",
                paths.lua_dir.display(),
                missing_lua.join(", ")
            )));
        }

        prepare_windivert_service(&winws2_dir.join("WinDivert64.sys"))?;
        let args = scoped_winws_args(paths, &winws2_path, args, scope)?;
        if args_use_tcp_timestamps(&args) {
            ensure_windows_tcp_timestamps_enabled();
        }
        let log_path = paths.data_dir.join("winws2.log");

        let mut guard = WinwsProcessGuard {
            child: None,
            job_handle: create_kill_on_close_job()?,
        };
        let mut retried = false;
        'launch: loop {
            let (stdout_cfg, stderr_cfg, fresh_log) = open_child_log(&log_path);
            let mut cmd = Command::new(&winws2_path);
            cmd.args(&args)
                .current_dir(&paths.fake_dir)
                .env_clear()
                .env("EXEDIR", &paths.fake_dir)
                .stdin(Stdio::null())
                .stdout(stdout_cfg)
                .stderr(stderr_cfg)
                .creation_flags(CREATE_NO_WINDOW);

            for key in ["SYSTEMROOT", "WINDIR", "PATH"] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }

            let child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("Failed to launch winws2.exe: {e}"))
            })?;
            let handle = guard.job_handle as HANDLE;
            let child = guard.child.insert(child);
            if unsafe { AssignProcessToJobObject(handle, child.as_raw_handle() as HANDLE) } == 0 {
                return Err(ZhubError::Platform(
                    "AssignProcessToJobObject failed for winws2.exe".to_string(),
                ));
            }

            for _ in 0..12 {
                if let Some(status) = child.try_wait()? {
                    let detail = fresh_log.map(read_log_tail).unwrap_or_default();
                    if should_retry_winws_start(status.code(), &detail, retried)
                        || retry_winws2_start(status.code(), retried)
                    {
                        retried = true;
                        stop_and_delete_windows_service("WinDivert");
                        std::thread::sleep(Duration::from_millis(750));
                        continue 'launch;
                    }
                    let hint = windivert_error_hint(status.code(), &detail)
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    let detail = if fresh_log.is_none() {
                        "log unavailable for this launch".to_owned()
                    } else if detail.is_empty() {
                        format!("see {}", log_path.display())
                    } else {
                        detail.chars().take(300).collect()
                    };
                    return Err(ZhubError::Platform(format!(
                        "winws2.exe exited immediately with status {status}: {detail}{hint}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            return Ok(Some(guard));
        }
    }

    #[cfg(not(windows))]
    {
        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Root privileges required to run nfqws2 / zapret2 (enable and start zhub-daemon.service or run as root)"
                    .to_string(),
            ));
        }

        let (lua_ready, missing_lua) = check_lua_ready(paths);
        if !lua_ready {
            return Err(ZhubError::NotFound(format!(
                "Missing Zapret 2 Lua scripts in {}: {}",
                paths.lua_dir.display(),
                missing_lua.join(", ")
            )));
        }

        let plan = crate::zapret_config::compile_zapret2_plan(
            raw_preset,
            &paths.lua_dir,
            &paths.lists_dir,
            &paths.fake_dir,
            false,
            game_settings,
        )?;

        let parsed_qnum = plan
            .args
            .iter()
            .filter_map(|a| a.strip_prefix("--qnum="))
            .filter_map(|v| v.parse::<u16>().ok())
            .last();
        let parsed_fwmark = plan
            .args
            .iter()
            .filter_map(|a| a.strip_prefix("--fwmark="))
            .filter_map(|v| {
                let raw = v.trim();
                let parsed = if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    raw.parse::<u32>().ok()
                };
                parsed.filter(|&m| m != 0)
            })
            .last();

        ensure_no_foreign_zapret(None)?;
        let effective_qnum = parsed_qnum.unwrap_or(crate::linux_fw::DEFAULT_NFQUEUE_NUM);
        crate::linux_fw::ensure_nfqueue_free(effective_qnum)?;
        let qnum = effective_qnum;
        let effective_fwmark = parsed_fwmark.unwrap_or(crate::linux_fw::DEFAULT_DESYNC_FWMARK);

        let mut args = Vec::with_capacity(plan.args.len() + 2);
        args.push(format!("--qnum={effective_qnum}"));
        if parsed_fwmark.is_none() {
            args.push(format!("--fwmark=0x{effective_fwmark:x}"));
        }
        args.extend(
            plan.args
                .iter()
                .filter(|a| {
                    !a.starts_with("--qnum=")
                        && !(a.starts_with("--fwmark=") && parsed_fwmark.is_none())
                })
                .cloned(),
        );

        // Write rendered shell-quoted NFQWS2_OPT for service/debugging visibility
        let opt_body = args
            .iter()
            .map(|a| crate::zapret_config::shell_quote_opt_arg(a))
            .collect::<Vec<_>>()
            .join("\n");
        let outer_quote = if opt_body.contains('\'') { '"' } else { '\'' };
        let rendered_opt = format!(
            "# Generated by zhub (zapret2)\nNFQWS2_ENABLE=1\nNFQWS2_OPT={outer_quote}\n{opt_body}\n{outer_quote}\n"
        );
        let cfg_path = paths.zapret2_dir.join("config");
        atomic_write_bytes(&cfg_path, rendered_opt.as_bytes(), false)?;

        let candidates = [
            paths.zapret2_dir.join("nfqws2"),
            paths.zapret2_dir.join("nfq2").join("nfqws2"),
            PathBuf::from("/opt/zapret2/nfq2/nfqws2"),
            PathBuf::from("/usr/bin/nfqws2"),
            PathBuf::from("/usr/local/bin/nfqws2"),
        ];
        let nfqws2_path = candidates
            .into_iter()
            .find(|p| is_executable_file(p))
            .ok_or_else(|| {
                ZhubError::NotFound(format!(
                    "nfqws2 not found in {}, /opt/zapret2/nfq2, /usr/bin, or /usr/local/bin",
                    paths.zapret2_dir.display()
                ))
            })?;

        let tcp_in_ports = if plan.tcp_in_ports.is_empty() {
            plan.tcp_out_ports.clone()
        } else {
            plan.tcp_in_ports.clone()
        };
        let udp_in_ports = plan.udp_in_ports.clone();
        let udp_pkt_in = if udp_in_ports.is_empty() { 0 } else { 3 };
        let fw_spec = crate::linux_fw::LinuxFirewallSpec {
            qnum: effective_qnum,
            fwmark: effective_fwmark,
            tcp_out_ports: plan.tcp_out_ports,
            udp_out_ports: plan.udp_out_ports,
            tcp_in_ports,
            udp_in_ports,
            tcp_pkt_out: 9,
            tcp_pkt_in: 3,
            udp_pkt_out: 9,
            udp_pkt_in,
            queue_empty_tcp: plan.queue_empty_tcp,
            disable_ipv6: false,
            prefer_iptables: false,
            combined: scope.is_some(),
        };
        let fw_guard = crate::linux_fw::LinuxFirewallGuard::install(&fw_spec)?;

        let log_path = paths.data_dir.join("nfqws2.log");
        let (stdout_cfg, stderr_cfg, fresh_log) = open_child_log(&log_path);

        let mut cmd = Command::new(&nfqws2_path);
        cmd.args(&args)
            .current_dir(&paths.fake_dir)
            .env_clear()
            .env("PATH", SAFE_UNIX_PATH)
            .env("EXEDIR", &paths.fake_dir)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);
        apply_linux_pdeathsig(&mut cmd);

        let mut child = cmd
            .spawn()
            .map_err(|e| ZhubError::Platform(format!("Failed to launch nfqws2: {e}")))?;

        for _ in 0..5 {
            if let Ok(Some(status)) = child.try_wait() {
                let tail = fresh_log.map(read_log_tail).unwrap_or_default();
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("nfqws2 exited immediately with status {status}")
                } else {
                    format!("nfqws2 exited immediately ({status}): {tail}")
                }));
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        if let Err(err) = ensure_no_foreign_zapret(Some(child.id()))
            .and_then(|_| crate::linux_fw::ensure_nfqueue_owned_by(qnum, child.id()))
        {
            terminate_child_gracefully(&mut child, Duration::from_millis(500));
            drop(fw_guard);
            return Err(err);
        }

        #[cfg(target_os = "linux")]
        let child = SharedWinwsChild::new(child);
        #[cfg(target_os = "linux")]
        let (monitor_stop, monitor_thread) = {
            let (stop, thread) = start_foreign_zapret_monitor(child.clone());
            (Some(stop), Some(thread))
        };

        Ok(Some(WinwsProcessGuard {
            child: Some(child),
            fw_guard: Some(fw_guard),
            #[cfg(target_os = "linux")]
            monitor_stop,
            #[cfg(target_os = "linux")]
            monitor_thread,
        }))
    }
}

pub fn stop_zapret_process(
    guard: &mut Option<WinwsProcessGuard>,
    _paths: &AppPaths,
) -> ZhubResult<()> {
    // Drops guard -> kills managed child & tears down firewall/Job Object
    // A missing guard does not imply ownership of other clients or services.
    *guard = None;
    #[cfg(not(windows))]
    if !cfg!(test) {
        crate::linux_fw::cleanup_stale_firewall();
    }

    Ok(())
}

fn strip_ansi_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            if matches!(chars.peek(), Some('[')) {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(ch);
    }
    out
}

/// Return a diagnostic path only when this launch successfully truncated the file.
fn open_child_log(path: &Path) -> (Stdio, Stdio, Option<&Path>) {
    match File::create(path) {
        Ok(file) => {
            let stderr = file.try_clone().map(Stdio::from).unwrap_or_else(|_| Stdio::null());
            (Stdio::from(file), stderr, Some(path))
        }
        Err(_) => (Stdio::null(), Stdio::null(), None),
    }
}

/// Only diagnostic suffixes are needed; a noisy child can produce an arbitrarily large log.
fn read_bounded_log_tail(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    const TAIL_BYTES: u64 = 8192;
    let mut file = File::open(path)?;
    let offset = file.metadata()?.len().saturating_sub(TAIL_BYTES);
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    file.take(TAIL_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

// Keep the latest failed start even when a scan immediately starts another preset.
#[cfg(any(windows, test))]
fn winws_failure_detail(path: &Path) -> String {
    let Ok(bytes) = read_bounded_log_tail(path) else {
        return "не удалось прочитать winws.log".to_owned();
    };
    let text = strip_ansi_escapes(&String::from_utf8_lossy(&bytes));
    let text = text.trim();
    let _ = atomic_write_bytes(&path.with_file_name("winws-last-error.log"), text.as_bytes(), false);
    if text.is_empty() {
        return "winws.log пуст".to_owned();
    }
    let mut lines = text.lines().rev().filter(|line| !line.trim().is_empty());
    let last = lines.next().unwrap_or_default();
    let detail = lines.find(|line| {
        let line = line.to_ascii_lowercase();
        ["error", "failed", "invalid", "cannot", "unknown", "not found"]
            .iter().any(|word| line.contains(*word))
    });
    let summary = match detail {
        Some(reason) if reason != last => format!("{last} | {reason}"),
        _ => last.to_owned(),
    };
    summary.chars().take(320).collect()
}

#[cfg_attr(all(windows, test), allow(dead_code))]
fn read_log_tail(log_path: &Path) -> String {
    read_bounded_log_tail(log_path)
        .ok()
        .map(|bytes| {
            strip_ansi_escapes(&String::from_utf8_lossy(&bytes))
                .lines()
                .rev()
                .take(4)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join(" | ")
        })
        .unwrap_or_default()
}

#[cfg_attr(windows, allow(dead_code))]
fn ovpn_config_has_dev_directive(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        trimmed
            .split_whitespace()
            .next()
            .map(|tok| tok.eq_ignore_ascii_case("dev"))
            .unwrap_or(false)
    })
}

#[cfg_attr(windows, allow(dead_code))]
fn awg_config_has_dns_directive(content: &str) -> bool {
    content.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        trimmed
            .split_once('=')
            .map(|(k, v)| k.trim().eq_ignore_ascii_case("dns") && !v.trim().is_empty())
            .unwrap_or(false)
    })
}

#[cfg(all(not(windows), not(test)))]
fn has_resolvconf() -> bool {
    for candidate in ["/usr/bin/resolvconf", "/sbin/resolvconf", "/usr/sbin/resolvconf"] {
        if is_executable_file(Path::new(candidate)) {
            return true;
        }
    }
    find_in_path("resolvconf").is_some()
}

#[cfg(not(windows))]
fn find_ip_binary() -> PathBuf {
    for candidate in ["/usr/bin/ip", "/sbin/ip", "/usr/sbin/ip"] {
        let p = PathBuf::from(candidate);
        if is_executable_file(&p) {
            return p;
        }
    }
    find_in_path("ip").unwrap_or_else(|| PathBuf::from("ip"))
}

fn run_native_awg_start(command: &mut Command, phase: &'static str) -> ZhubResult<()> {
    // Native clients may echo the offending config value, including private
    // credentials. Do not collect or propagate their output to the UI/log.
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|error| {
            let code = error.raw_os_error().map(|n| format!("OS error {n}"))
                .unwrap_or_else(|| format!("{:?}", error.kind()));
            ZhubError::Platform(format!("{phase}: unable to start client ({code})"))
        })?;
    if !status.success() {
        return Err(ZhubError::Platform(format!("{phase} failed ({status})")));
    }
    Ok(())
}

pub fn start_vpn_process(
    paths: &AppPaths,
    profile_kind: &str,
) -> ZhubResult<Option<VpnProcessGuard>> {
    #[cfg(test)]
    {
        let _ = (paths, profile_kind);
        return Ok(None);
    }

    #[cfg(not(test))]
    {
        #[cfg(not(windows))]
        if !is_elevated() {
            return Err(ZhubError::Platform(
                "Root privileges required to start VPN tunnels (enable and start zhub-daemon.service or run as root)."
                    .to_string(),
            ));
        }

        if profile_kind.eq_ignore_ascii_case("amneziawg") {
            let bin = find_amneziawg(paths).ok_or_else(|| {
                #[cfg(windows)]
                let msg = "AmneziaWG не установлен. Установите официальный AmneziaWG клиент (amnezia-vpn/amneziawg-windows-client) для подключения AmneziaWG-профилей.";
                #[cfg(not(windows))]
                let msg = "AmneziaWG не установлен. Установите amneziawg-tools (в Arch Linux: AUR amneziawg-tools и amneziawg-dkms) для подключения AmneziaWG-профилей.";
                ZhubError::NotFound(msg.to_string())
            })?;
            let cfg_path = paths.config_dir.join("zhub-awg.conf");
            if !cfg_path.is_file() {
                return Err(ZhubError::Config("Missing zhub-awg.conf runtime config".to_string()));
            }
            #[cfg(windows)]
            {
                if !is_elevated() {
                    return Err(ZhubError::Platform(
                        "Для запуска туннеля AmneziaWG требуются права администратора.".to_string(),
                    ));
                }
                let _ = Command::new(&bin)
                    .args(["/uninstalltunnelservice", "zhub-awg"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let mut install = Command::new(&bin);
                install.args(["/installtunnelservice", &cfg_path.to_string_lossy()])
                    .creation_flags(CREATE_NO_WINDOW);
                run_native_awg_start(&mut install, "AmneziaWG tunnel service install")?;
                let guard = VpnProcessGuard {
                    child: None,
                    job_handle: 0,
                    awg_binary: Some(bin),
                    awg_tunnel: Some("zhub-awg".to_string()),
                };
                // On error the guard uninstalls only this tunnel. Do not let
                // a crash or reboot reconnect a previous ZHub profile.
                let status = Command::new(r"C:\Windows\System32\sc.exe")
                    .args(["config", "AmneziaWGTunnel$zhub-awg", "start=", "demand"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
                    .status()?;
                if !status.success() {
                    return Err(ZhubError::Platform(format!("AmneziaWG manual start: {status}")));
                }
                // Do not publish Connected until the native service is confirmed running.
                // Keep the guard alive here so startup failure cleans up only our tunnel.
                awg_service_status::wait_for_start(
                    100,
                    || awg_service_status::query("zhub-awg"),
                    || std::thread::sleep(Duration::from_millis(300)),
                )
                .map_err(|status| ZhubError::Platform(status.startup_failure()))?;
                return Ok(Some(guard));
            }
            #[cfg(not(windows))]
            {
                let cfg_text = fs::read_to_string(&cfg_path).unwrap_or_default();
                let needs_resolvconf = awg_config_has_dns_directive(&cfg_text);
                if needs_resolvconf && !has_resolvconf() {
                    return Err(ZhubError::Platform(
                        "AmneziaWG config specifies DNS =, but `resolvconf` is missing. Install `openresolv` or `systemd-resolvconf` (Arch Linux: `sudo pacman -S openresolv` or `sudo pacman -S systemd-resolvconf`)."
                            .to_string(),
                    ));
                }

                let cfg_str = cfg_path.to_string_lossy().to_string();
                // Clean up any stale zhub-awg tunnel before bringing the interface up
                let _ = Command::new(&bin)
                    .args(["down", &cfg_str])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let ip_bin = find_ip_binary();
                let _ = Command::new(ip_bin)
                    .args(["link", "delete", "dev", "zhub-awg"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();

                let mut up = Command::new(&bin);
                up.args(["up", &cfg_str]);
                run_native_awg_start(&mut up, "AmneziaWG awg-quick up")?;
                return Ok(Some(VpnProcessGuard {
                    child: None,
                    awg_binary: Some(bin),
                    awg_tunnel: Some(cfg_str),
                }));
            }
        }

        let is_ovpn = profile_kind.eq_ignore_ascii_case("openvpn");
        let (bin_path, args, log_path, label) = if is_ovpn {
            let bin = find_openvpn(paths).ok_or_else(|| {
                ZhubError::NotFound(
                    "OpenVPN binary not found. Install openvpn to use OpenVPN profiles."
                        .to_string(),
                )
            })?;
            let cfg_path = paths.config_dir.join("openvpn.ovpn");
            if !cfg_path.is_file() {
                return Err(ZhubError::Config("Missing openvpn.ovpn runtime config".to_string()));
            }
            #[cfg_attr(windows, allow(unused_mut))]
            let mut ovpn_args = vec![
                "--config".to_string(),
                cfg_path.to_string_lossy().to_string(),
            ];
            #[cfg(not(windows))]
            {
                let ovpn_text = fs::read_to_string(&cfg_path).unwrap_or_default();
                if !ovpn_config_has_dev_directive(&ovpn_text) {
                    ovpn_args.push("--dev".to_string());
                    ovpn_args.push("tun".to_string());
                    ovpn_args.push("--dev-type".to_string());
                    ovpn_args.push("tun".to_string());
                }
            }
            (
                bin,
                ovpn_args,
                paths.data_dir.join("openvpn.log"),
                "openvpn",
            )
        } else {
            let bin = find_singbox(paths).ok_or_else(|| {
                #[cfg(windows)]
                let msg = "sing-box binary not found. Install sing-box (or place sing-box.exe in zhub data/bin) to use VPN mode.";
                #[cfg(not(windows))]
                let msg = "sing-box 1.12+ binary not found. Install sing-box 1.12+ via zhub (or place sing-box in data/bin) to use VPN mode.";
                ZhubError::NotFound(msg.to_string())
            })?;
            let cfg_path = paths.config_dir.join("sing-box.json");
            if !cfg_path.is_file() {
                return Err(ZhubError::Config("Missing sing-box.json runtime config".to_string()));
            }
            (
                bin,
                vec![
                    "--disable-color".to_string(),
                    "run".to_string(),
                    "-c".to_string(),
                    cfg_path.to_string_lossy().to_string(),
                ],
                paths.data_dir.join("sing-box.log"),
                "sing-box",
            )
        };

        let _ = fs::create_dir_all(&paths.data_dir);
        let (stdout_cfg, stderr_cfg, fresh_log) = open_child_log(&log_path);

        let mut cmd = Command::new(&bin_path);
        cmd.args(&args)
            .current_dir(&paths.data_dir)
            .stdin(Stdio::null())
            .stdout(stdout_cfg)
            .stderr(stderr_cfg);

        #[cfg(windows)]
        {
            use windows_sys::Win32::Foundation::HANDLE;
            use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;

            cmd.creation_flags(CREATE_NO_WINDOW);
            let mut child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("failed to start {label}: {e}"))
            })?;
            let job = create_kill_on_close_job().unwrap_or(0);
            if job != 0 {
                unsafe {
                    let _ = AssignProcessToJobObject(job as HANDLE, child.as_raw_handle() as HANDLE);
                }
            }
            std::thread::sleep(Duration::from_millis(600));
            if let Ok(Some(status)) = child.try_wait() {
                let tail = fresh_log.map(read_log_tail).unwrap_or_default();
                let _ = VpnProcessGuard {
                    child: Some(child),
                    job_handle: job,
                    awg_binary: None,
                    awg_tunnel: None,
                };
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("{label} exited immediately with status {status}")
                } else {
                    format!("{label} exited immediately ({status}): {tail}")
                }));
            }
            Ok(Some(VpnProcessGuard {
                child: Some(child),
                job_handle: job,
                awg_binary: None,
                awg_tunnel: None,
            }))
        }

        #[cfg(not(windows))]
        {
            cmd.env_clear().env("PATH", SAFE_UNIX_PATH);
            apply_linux_pdeathsig(&mut cmd);

            let mut child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("failed to start {label}: {e}"))
            })?;
            std::thread::sleep(Duration::from_millis(600));
            if let Ok(Some(status)) = child.try_wait() {
                let tail = fresh_log.map(read_log_tail).unwrap_or_default();
                return Err(ZhubError::Platform(if tail.is_empty() {
                    format!("{label} exited immediately with status {status}")
                } else {
                    format!("{label} exited immediately ({status}): {tail}")
                }));
            }
            Ok(Some(VpnProcessGuard {
                child: Some(child),
                awg_binary: None,
                awg_tunnel: None,
            }))
        }
    }
}

pub fn stop_vpn_process(guard: &mut Option<VpnProcessGuard>) -> ZhubResult<()> {
    *guard = None;
    Ok(())
}

pub(crate) fn format_hostlist(domains: &[String]) -> String {
    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    for raw in domains {
        let cleaned = raw.trim().to_ascii_lowercase();
        if cleaned.is_empty()
            || cleaned.starts_with('#')
            || cleaned.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            continue;
        }
        if seen.insert(cleaned.clone()) {
            lines.push(cleaned);
        }
    }
    if lines.is_empty() {
        String::new()
    } else {
        let mut out = lines.join("\n");
        out.push('\n');
        out
    }
}

pub fn write_hostlists(
    paths: &AppPaths,
    custom_domains: &[String],
    exclude_domains: &[String],
) -> ZhubResult<()> {
    fs::create_dir_all(&paths.lists_dir)?;
    let custom_text = format_hostlist(custom_domains);
    let exclude_text = format_hostlist(exclude_domains);

    atomic_write_bytes(
        &paths.lists_dir.join("zapret-hosts-user.txt"),
        custom_text.as_bytes(),
        false,
    )?;
    atomic_write_bytes(
        &paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
        exclude_text.as_bytes(),
        false,
    )?;
    Ok(())
}

pub fn read_hostlist_file(path: &Path) -> Vec<String> {
    if !is_regular_file(path) {
        return Vec::new();
    }
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    if meta.len() > 4 * 1024 * 1024 {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if seen.insert(lower.clone()) {
            out.push(lower);
        }
    }
    out
}

#[cfg(windows)]
const SKIP_EXE_PREFIXES: &[&str] = &[
    "unins",
    "uninstall",
    "setup",
    "update",
    "updater",
    "crash",
    "helper",
    "vc_redist",
    "dxsetup",
    "ndp",
    "dotnet",
    "easyanticheat",
    "battleye",
    "beservice",
    "unitycrashhandler",
    "cefprocess",
    "wow_helper",
    "steamerrorreporter",
    "epicwebhelper",
    "zfgamebrowser",
    "redist",
    "prereq",
    "install",
    "msiexec",
    "rundll32",
    "regsvr32",
    "werfault",
];

#[cfg(windows)]
const SKIP_EXE_SUBSTRINGS: &[&str] = &[
    "crashreport",
    "crashhandler",
    "errorreporter",
    "webhelper",
    "uninstall",
    "vc_redist",
    "easyanticheat",
    "battleye",
    "beservice",
    "cefprocess",
    "updater",
    "prereq",
];

#[cfg(windows)]
fn is_helper_or_noise_exe(fname_lower: &str) -> bool {
    if matches!(
        fname_lower,
        "cmd.exe"
            | "powershell.exe"
            | "pwsh.exe"
            | "conhost.exe"
            | "svchost.exe"
            | "msiexec.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "werfault.exe"
    ) {
        return true;
    }
    SKIP_EXE_PREFIXES.iter().any(|pfx| fname_lower.starts_with(pfx))
        || SKIP_EXE_SUBSTRINGS.iter().any(|sub| fname_lower.contains(sub))
}

#[cfg(windows)]
fn is_generic_display_icon_exe(fname_lower: &str, display_name_lower: &str) -> bool {
    if fname_lower == "steam.exe" && !display_name_lower.contains("steam") {
        return true;
    }
    if fname_lower == "explorer.exe" && !display_name_lower.contains("explorer") {
        return true;
    }
    matches!(fname_lower, "rundll32.exe" | "msiexec.exe" | "cmd.exe" | "powershell.exe")
}

#[cfg(windows)]
fn is_system_or_root_dir(dir: &Path) -> bool {
    let lower = dir.to_string_lossy().to_ascii_lowercase();
    let trimmed = lower.trim_end_matches(&['\\', '/'][..]);
    if trimmed.len() <= 3 {
        return true;
    }
    if trimmed.contains("\\windows") || trimmed.ends_with("\\system32") || trimmed.ends_with("\\syswow64") {
        return true;
    }
    matches!(
        trimmed.rsplit(['\\', '/']).next().unwrap_or(""),
        "program files" | "program files (x86)" | "appdata" | "local" | "roaming" | "temp" | "users"
    )
}

#[cfg(windows)]
fn derive_display_name_from_exe_path(path: &Path) -> String {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("App")
        .trim();
    let cleaned = stem
        .strip_suffix("-Win64-Shipping")
        .or_else(|| stem.strip_suffix("-win64-shipping"))
        .or_else(|| stem.strip_suffix("-Shipping"))
        .or_else(|| stem.strip_suffix("-shipping"))
        .unwrap_or(stem)
        .replace('_', " ");
    if cleaned.is_empty() {
        stem.to_string()
    } else {
        cleaned
    }
}

#[cfg(windows)]
fn list_running_user_processes_win() -> Vec<(String, String)> {
    use std::os::windows::process::CommandExt;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const SYSTEM_SKIP: &[&str] = &[
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "svchost.exe",
        "dwm.exe",
        "explorer.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "searchhost.exe",
        "startmenuexperiencehost.exe",
        "shellexperiencehost.exe",
        "sihost.exe",
        "ctfmon.exe",
        "fontdrvhost.exe",
        "audiodg.exe",
        "spoolsv.exe",
        "wmiprvse.exe",
        "dllhost.exe",
        "conhost.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "zhub.exe",
        "zhub-daemon.exe",
        "winws.exe",
        "winws2.exe",
        "sing-box.exe",
    ];

    let tasklist = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("tasklist.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\tasklist.exe"));
    let Ok(output) = Command::new(tasklist)
        .args(["/FO", "CSV", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut results = Vec::new();
    let mut seen_paths = HashSet::new();

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = trimmed.split("\",\"");
        let Some(img_raw) = fields.next() else {
            continue;
        };
        let Some(pid_raw) = fields.next() else {
            continue;
        };
        let img = img_raw.trim_matches('"').trim();
        let img_lower = img.to_ascii_lowercase();
        if img.is_empty()
            || SYSTEM_SKIP.contains(&img_lower.as_str())
            || is_helper_or_noise_exe(&img_lower)
        {
            continue;
        }
        let Ok(pid) = pid_raw.trim_matches('"').trim().parse::<u32>() else {
            continue;
        };
        if pid <= 4 {
            continue;
        }

        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let resolved = unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                None
            } else {
                let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len);
                CloseHandle(handle);
                if ok != 0 && len > 0 {
                    Some(String::from_utf16_lossy(&buf[..len as usize]))
                } else {
                    None
                }
            }
        };
        let Some(full_path) = resolved else {
            continue;
        };
        let path_lower = full_path.to_ascii_lowercase();
        if path_lower.contains("\\windows\\") || path_lower.contains("\\edgewebview\\") {
            continue;
        }
        if !seen_paths.insert(path_lower) {
            continue;
        }
        results.push((img.to_string(), full_path));
    }

    results
}

#[cfg(windows)]
fn expand_win_env_vars(input: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find('%') {
        result.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        if let Some(end) = after.find('%') {
            let var_name = &after[..end];
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(var_name) {
                    result.push_str(&val);
                } else {
                    result.push('%');
                    result.push_str(var_name);
                    result.push('%');
                }
            }
            rest = &after[end + 1..];
        } else {
            result.push('%');
            rest = after;
        }
    }
    result.push_str(rest);
    result
}

#[cfg(windows)]
fn clean_win_exe_path(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.is_empty() {
        return None;
    }
    let extracted = if let Some(after_quote) = text.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            &after_quote[..end]
        } else {
            after_quote.trim_end_matches('"')
        }
    } else {
        // Strip icon index `,0` or trailing args after `.exe`
        let lower = text.to_ascii_lowercase();
        if let Some(pos) = lower.find(".exe") {
            let end = pos + 4;
            let tail = &text[end..];
            if tail.is_empty()
                || tail.starts_with(',')
                || tail.starts_with(' ')
                || tail.starts_with('\t')
            {
                &text[..end]
            } else {
                text.split(',').next().unwrap_or(text).trim()
            }
        } else {
            text.split(',').next().unwrap_or(text).trim()
        }
    };

    let expanded = expand_win_env_vars(extracted);
    text = expanded.trim();
    if !text.to_ascii_lowercase().ends_with(".exe") {
        return None;
    }
    let bytes = text.as_bytes();
    let is_abs = text.starts_with("\\\\")
        || (bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && (bytes[2] == b'\\' || bytes[2] == b'/'));
    if !is_abs {
        return None;
    }
    Some(text.to_string())
}

#[cfg(windows)]
fn pick_exe_from_install_location(install_loc: &str, display_name: &str) -> Option<String> {
    let cleaned = expand_win_env_vars(install_loc.trim().trim_matches('"'));
    let folder = PathBuf::from(cleaned.trim());
    if !folder.is_dir() {
        return None;
    }

    const PREFERRED_DIRS: &[&str] = &[
        "current",
        "bin",
        "binaries",
        "win64",
        "win32",
        "x64",
        "game",
        "client",
        "application",
        "release",
    ];

    let mut queue: std::collections::VecDeque<(PathBuf, usize)> = std::collections::VecDeque::new();
    queue.push_back((folder.clone(), 0));
    let mut visited_entries = 0usize;
    let mut candidates: Vec<(PathBuf, usize, u64)> = Vec::new();

    while let Some((dir, depth)) = queue.pop_front() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        let mut app_subdirs: Vec<PathBuf> = Vec::new();
        let mut other_subdirs: Vec<PathBuf> = Vec::new();

        for entry in entries.flatten() {
            visited_entries += 1;
            if visited_entries > 250 {
                break;
            }
            let p = entry.path();
            if p.is_file() {
                let ext_ok = p
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("exe"))
                    .unwrap_or(false);
                if !ext_ok {
                    continue;
                }
                let fname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if is_helper_or_noise_exe(&fname) {
                    continue;
                }
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                candidates.push((p, depth, size));
            } else if p.is_dir() && depth < 3 {
                let dname = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if dname.starts_with("app-") {
                    app_subdirs.push(p);
                } else if PREFERRED_DIRS.contains(&dname.as_str()) {
                    other_subdirs.push(p);
                } else if depth == 0 {
                    // Support Unreal Engine layout: <SubDir>\Binaries\Win64\*.exe
                    let ue_binaries = p.join("Binaries");
                    if ue_binaries.is_dir() {
                        other_subdirs.push(ue_binaries);
                    }
                }
            }
        }

        // Latest Squirrel app-* version first
        app_subdirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
        if let Some(latest) = app_subdirs.into_iter().next() {
            queue.push_back((latest, depth + 1));
        }
        for sub in other_subdirs {
            queue.push_back((sub, depth + 1));
        }
        if visited_entries > 250 {
            break;
        }
    }

    if candidates.is_empty() {
        return None;
    }

    let norm_name: String = display_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let name_tokens: Vec<String> = display_name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .map(|t| t.to_ascii_lowercase())
        .filter(|t| t.len() >= 3)
        .collect();

    let has_non_launcher = candidates.iter().any(|(p, _, _)| {
        let s = p
            .file_stem()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        !s.contains("launcher") && !s.contains("bootstrap")
    });

    candidates
        .into_iter()
        .max_by_key(|(cand, depth, size)| {
            let raw_stem = cand
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let norm_stem: String = raw_stem
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect();

            let mut score: i32 = 0;
            if !norm_name.is_empty() && norm_stem == norm_name {
                score += 120;
            } else if !norm_name.is_empty()
                && ((norm_stem.len() >= 3 && norm_name.contains(&norm_stem))
                    || (norm_name.len() >= 3 && norm_stem.contains(&norm_name)))
            {
                score += 75;
            }
            if raw_stem.contains("-win64-shipping") || raw_stem.ends_with("-shipping") {
                score += 50;
            }
            let mut token_bonus = 0;
            for tok in &name_tokens {
                if raw_stem.contains(tok) {
                    token_bonus += 30;
                }
            }
            score += token_bonus.min(60);
            if has_non_launcher && (raw_stem.contains("launcher") || raw_stem.contains("bootstrap")) {
                score -= 25;
            }
            if *size > 5 * 1024 * 1024 {
                score += 20;
            } else if *size > 1024 * 1024 {
                score += 10;
            }
            if *depth <= 1 {
                score += 5;
            }
            score
        })
        .map(|(p, _, _)| p.to_string_lossy().to_string())
}

#[cfg(not(windows))]
fn list_running_user_processes_linux() -> Vec<(String, String)> {
    const SYSTEM_SKIP: &[&str] = &[
        "zhub",
        "zhub-daemon",
        "nfqws",
        "nfqws2",
        "sing-box",
        "bash",
        "sh",
        "zsh",
        "fish",
        "dbus-daemon",
        "pipewire",
        "wireplumber",
        "xdg-desktop-portal",
        "systemd",
    ];
    let Ok(entries) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut results = Vec::new();
    let mut seen_paths = HashSet::new();
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let Ok(target) = fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let raw = target.to_string_lossy();
        let cleaned = raw.strip_suffix(" (deleted)").unwrap_or(&raw).trim();
        if cleaned.is_empty()
            || cleaned.starts_with("/usr/lib/systemd")
            || cleaned.starts_with("/sbin/")
            || cleaned.starts_with("/usr/sbin/")
        {
            continue;
        }
        let proc_name = Path::new(cleaned)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_string();
        let proc_lower = proc_name.to_ascii_lowercase();
        if proc_name.is_empty()
            || SYSTEM_SKIP.contains(&proc_lower.as_str())
            || proc_lower.starts_with("gvfs")
            || proc_lower.starts_with("xdg-desktop-portal")
        {
            continue;
        }
        if !seen_paths.insert(cleaned.to_string()) {
            continue;
        }
        results.push((proc_name, cleaned.to_string()));
    }
    results
}

fn unwrap_desktop_exec_tokens(tokens: &[String]) -> Option<String> {
    const WRAPPERS: &[&str] = &["gamemoderun", "mangohud", "prime-run", "obs-gamecapture", "nohup"];
    let mut idx = 0usize;
    while idx < tokens.len() {
        let tok = &tokens[idx];
        let base = tok.rsplit('/').next().unwrap_or(tok.as_str());
        if base == "env" {
            idx += 1;
            while idx < tokens.len() {
                let t = &tokens[idx];
                if t == "--" {
                    idx += 1;
                    break;
                }
                if t == "-u" || t == "-C" {
                    idx += 2;
                    continue;
                }
                if t.starts_with('-') || t.contains('=') {
                    idx += 1;
                    continue;
                }
                break;
            }
            continue;
        }
        if WRAPPERS.contains(&base) {
            idx += 1;
            while idx < tokens.len() && tokens[idx].starts_with('-') {
                idx += 1;
            }
            continue;
        }
        break;
    }
    tokens
        .get(idx)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn tokenize_desktop_exec(exec_line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = exec_line.chars().peekable();
    let mut in_double = false;
    let mut in_single = false;

    while let Some(ch) = chars.next() {
        if in_double {
            match ch {
                '"' => in_double = false,
                '\\' => {
                    if let Some(&next) = chars.peek() {
                        if matches!(next, '"' | '\\' | '$' | '`') {
                            current.push(chars.next().unwrap());
                        } else {
                            current.push('\\');
                        }
                    } else {
                        current.push('\\');
                    }
                }
                other => current.push(other),
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            } else {
                current.push(ch);
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '\\' => {
                    if let Some(next) = chars.next() {
                        current.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                other => current.push(other),
            }
        }
    }

    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

pub fn parse_desktop_entry_exec(content: &str) -> Option<String> {
    let mut in_desktop_entry = false;
    let mut try_exec = String::new();
    let mut exec_line = String::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_desktop_entry = trimmed == "[Desktop Entry]";
            continue;
        }
        if !in_desktop_entry {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "TryExec" if try_exec.is_empty() => try_exec = val.to_string(),
            "Exec" if exec_line.is_empty() => exec_line = val.to_string(),
            _ => {}
        }
    }

    if !try_exec.is_empty() {
        let unquoted = try_exec
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| {
                try_exec
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
            })
            .unwrap_or(&try_exec)
            .trim();
        if !unquoted.is_empty() {
            return Some(unquoted.to_string());
        }
    }

    if exec_line.is_empty() {
        return None;
    }

    let tokens = tokenize_desktop_exec(&exec_line);
    unwrap_desktop_exec_tokens(&tokens)
}

pub fn list_installed_apps() -> Vec<InstalledApp> {
    #[cfg(windows)]
    {
        use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
        use winreg::RegKey;

        let roots = [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "hklm",
            ),
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
                "hklm-wow64",
            ),
            (
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                "hkcu",
            ),
        ];

        let mut apps = Vec::new();
        let mut seen_paths: HashSet<String> = HashSet::new();
        let mut seen_names: HashSet<String> = HashSet::new();

        for (hive, subkey_path, source) in roots {
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(subkey_path, KEY_READ)
            else {
                continue;
            };
            for subkey_name in root.enum_keys().flatten() {
                let Ok(child) = root.open_subkey_with_flags(&subkey_name, KEY_READ) else {
                    continue;
                };
                let Ok(display_name) = child.get_value::<String, _>("DisplayName") else {
                    continue;
                };
                let name = display_name.trim().to_string();
                if name.is_empty() {
                    continue;
                }
                if child.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                    continue;
                }
                if child
                    .get_value::<String, _>("ParentKeyName")
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false)
                {
                    continue;
                }
                let release_type = child
                    .get_value::<String, _>("ReleaseType")
                    .unwrap_or_default();
                if matches!(
                    release_type.trim(),
                    "Update" | "Hotfix" | "Security Update"
                ) {
                    continue;
                }

                let display_icon = child
                    .get_value::<String, _>("DisplayIcon")
                    .unwrap_or_default();
                let install_loc = child
                    .get_value::<String, _>("InstallLocation")
                    .unwrap_or_default();
                let uninstall_str = child
                    .get_value::<String, _>("UninstallString")
                    .or_else(|_| child.get_value::<String, _>("QuietUninstallString"))
                    .unwrap_or_default();

                let mut exe_path = clean_win_exe_path(&display_icon);
                let name_lower = name.to_ascii_lowercase();
                if let Some(ref p) = exe_path {
                    let fname = Path::new(p)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if is_helper_or_noise_exe(&fname)
                        || is_generic_display_icon_exe(&fname, &name_lower)
                    {
                        exe_path = None;
                    }
                }
                let fallback_dir = if install_loc.trim().is_empty() {
                    clean_win_exe_path(&uninstall_str)
                        .and_then(|u| PathBuf::from(u).parent().map(|d| d.to_path_buf()))
                        .filter(|d| !is_system_or_root_dir(d))
                        .map(|d| d.to_string_lossy().to_string())
                        .unwrap_or_default()
                } else {
                    install_loc.clone()
                };
                if exe_path.is_none() && !fallback_dir.trim().is_empty() {
                    exe_path = pick_exe_from_install_location(&fallback_dir, &name);
                }

                let (process, path, detected_process) = if let Some(ref p) = exe_path {
                    let lower_path = p.to_ascii_lowercase();
                    if !seen_paths.insert(lower_path) {
                        continue;
                    }
                    let proc_name = Path::new(p)
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_string();
                    (proc_name, p.clone(), true)
                } else {
                    let lower_name = name.to_ascii_lowercase();
                    if !seen_names.insert(lower_name) {
                        continue;
                    }
                    (String::new(), install_loc.trim().to_string(), false)
                };

                let icon = display_icon
                    .split(',')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .to_string();

                apps.push(InstalledApp {
                    name,
                    process,
                    path,
                    icon,
                    detected_process,
                    source: source.to_string(),
                });
            }
        }

        // Scan App Paths registry entries for standalone apps not listed in Uninstall
        for (hive, subkey_path) in [
            (
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            ),
            (
                HKEY_CURRENT_USER,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
            ),
        ] {
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(subkey_path, KEY_READ)
            else {
                continue;
            };
            for subkey_name in root.enum_keys().flatten() {
                let Ok(child) = root.open_subkey_with_flags(&subkey_name, KEY_READ) else {
                    continue;
                };
                let Ok(raw_exe) = child.get_value::<String, _>("") else {
                    continue;
                };
                let Some(exe_path) = clean_win_exe_path(&raw_exe) else {
                    continue;
                };
                let p = Path::new(&exe_path);
                if !p.is_file() {
                    continue;
                }
                if let Some(parent) = p.parent() {
                    if is_system_or_root_dir(parent) {
                        continue;
                    }
                }
                let fname = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();
                let fname_lower = fname.to_ascii_lowercase();
                if is_helper_or_noise_exe(&fname_lower) {
                    continue;
                }
                let lower_path = exe_path.to_ascii_lowercase();
                if !seen_paths.insert(lower_path) {
                    continue;
                }
                let display = derive_display_name_from_exe_path(p);
                apps.push(InstalledApp {
                    name: display,
                    process: fname,
                    path: exe_path.clone(),
                    icon: exe_path,
                    detected_process: true,
                    source: "app-paths".to_string(),
                });
            }
        }

        // Merge currently running user processes (upgrades undetected entries + surfaces new apps)
        for (proc_name, full_path) in list_running_user_processes_win() {
            let lower_full = full_path.to_ascii_lowercase();
            let mut upgraded = false;
            for app in &mut apps {
                if !app.detected_process && !app.path.is_empty() {
                    let prefix = app.path.trim().trim_end_matches(&['\\', '/'][..]).to_ascii_lowercase();
                    if !prefix.is_empty()
                        && (lower_full.starts_with(&format!("{prefix}\\"))
                            || lower_full.starts_with(&format!("{prefix}/")))
                    {
                        app.process = proc_name.clone();
                        app.path = full_path.clone();
                        app.detected_process = true;
                        app.source = "running".to_string();
                        seen_paths.insert(lower_full.clone());
                        upgraded = true;
                        break;
                    }
                }
            }
            if upgraded {
                continue;
            }
            if seen_paths.insert(lower_full) {
                let display = derive_display_name_from_exe_path(Path::new(&full_path));
                apps.push(InstalledApp {
                    name: display,
                    process: proc_name,
                    path: full_path.clone(),
                    icon: full_path,
                    detected_process: true,
                    source: "running".to_string(),
                });
            }
        }

        apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        apps
    }

    #[cfg(not(windows))]
    {
        let mut dirs_to_scan: Vec<PathBuf> = Vec::new();
        let mut push_dir = |dir: PathBuf| {
            if !dirs_to_scan.iter().any(|existing| existing == &dir) {
                dirs_to_scan.push(dir);
            }
        };

        if let Ok(xdg_data_home) = std::env::var("XDG_DATA_HOME") {
            if !xdg_data_home.trim().is_empty() {
                push_dir(PathBuf::from(xdg_data_home.trim()).join("applications"));
            }
        }
        if let Some(home) = dirs::home_dir() {
            push_dir(home.join(".local/share/applications"));
            push_dir(home.join(".local/share/flatpak/exports/share/applications"));
        }
        if let Ok(xdg_data_dirs) = std::env::var("XDG_DATA_DIRS") {
            for entry in xdg_data_dirs.split(':') {
                let trimmed = entry.trim();
                if !trimmed.is_empty() {
                    push_dir(PathBuf::from(trimmed).join("applications"));
                }
            }
        }
        push_dir(PathBuf::from("/usr/local/share/applications"));
        push_dir(PathBuf::from("/usr/share/applications"));
        push_dir(PathBuf::from("/var/lib/flatpak/exports/share/applications"));
        push_dir(PathBuf::from("/var/lib/snapd/desktop/applications"));

        let mut apps = Vec::new();
        let mut seen = HashSet::new();

        for dir in dirs_to_scan {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                    continue;
                }
                let Ok(content) = fs::read_to_string(&path) else {
                    continue;
                };
                let mut in_desktop_entry = false;
                let mut app_type = String::new();
                let mut name = String::new();
                let mut icon = String::new();
                let mut hidden = false;
                let mut no_display = false;
                let mut terminal = false;

                for line in content.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if trimmed.starts_with('[') && trimmed.ends_with(']') {
                        in_desktop_entry = trimmed == "[Desktop Entry]";
                        continue;
                    }
                    if !in_desktop_entry {
                        continue;
                    }
                    let Some((k, v)) = trimmed.split_once('=') else {
                        continue;
                    };
                    let key = k.trim();
                    let val = v.trim();
                    match key {
                        "Type" => app_type = val.to_string(),
                        "Name" if name.is_empty() => name = val.to_string(),
                        "Icon" => icon = val.to_string(),
                        "Hidden" => hidden = val.eq_ignore_ascii_case("true"),
                        "NoDisplay" => no_display = val.eq_ignore_ascii_case("true"),
                        "Terminal" => terminal = val.eq_ignore_ascii_case("true"),
                        _ => {}
                    }
                }

                if app_type != "Application" || hidden || no_display || terminal || name.is_empty()
                {
                    continue;
                }

                let raw_bin = parse_desktop_entry_exec(&content).unwrap_or_default();
                let resolved_path = if raw_bin.is_empty() {
                    None
                } else if raw_bin.contains('/') {
                    let p = PathBuf::from(&raw_bin);
                    fs::canonicalize(&p).ok().or(Some(p))
                } else {
                    find_in_path(&raw_bin)
                        .map(|p| fs::canonicalize(&p).unwrap_or(p))
                        .or_else(|| Some(PathBuf::from(&raw_bin)))
                };
                let effective_path = resolved_path
                    .as_ref()
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|| raw_bin.clone());
                let bin_name = resolved_path
                    .as_deref()
                    .unwrap_or_else(|| Path::new(&raw_bin))
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_string();

                let skip_generic = matches!(
                    bin_name.as_str(),
                    "" | "flatpak" | "snap" | "sh" | "bash" | "python" | "python3" | "electron"
                );
                let detected_process = !skip_generic;
                let process = if detected_process {
                    bin_name
                } else {
                    String::new()
                };

                let dedup_key = if !process.is_empty() {
                    process.to_ascii_lowercase()
                } else {
                    name.to_ascii_lowercase()
                };
                if !seen.insert(dedup_key) {
                    continue;
                }

                apps.push(InstalledApp {
                    name,
                    process,
                    path: effective_path,
                    icon,
                    detected_process,
                    source: "desktop".to_string(),
                });
            }
        }

        for (proc_name, full_path) in list_running_user_processes_linux() {
            let key = proc_name.to_ascii_lowercase();
            if seen.insert(key) {
                apps.push(InstalledApp {
                    name: proc_name.clone(),
                    process: proc_name,
                    path: full_path,
                    icon: String::new(),
                    detected_process: true,
                    source: "running".to_string(),
                });
            }
        }

        apps.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        apps
    }
}

pub async fn diagnose_installation(paths: &AppPaths) -> DiagnosticReport {
    diagnose_installation_for_engine(paths, "zapret2").await
}

pub async fn diagnose_installation_for_engine(paths: &AppPaths, engine: &str) -> DiagnosticReport {
    let install = detect_zapret_install_for_engine(paths, engine);
    let caps = detect_capabilities(paths);

    let fake_bin_count = fs::read_dir(&paths.fake_dir)
        .ok()
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| {
                    let p = e.path();
                    is_regular_file(&p)
                        && p.extension()
                            .and_then(|ext| ext.to_str())
                            .map(|ext| ext.eq_ignore_ascii_case("bin"))
                            .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0);

    let mut items = Vec::new();

    items.push(DiagnosticItem {
        id: "zapret_install".to_string(),
        label: "Zapret binaries".to_string(),
        ok: install.installed,
        detail: if install.installed {
            format!(
                "Installed at {}{}",
                install.binary_path,
                install
                    .installed_version
                    .as_deref()
                    .map(|v| format!(" ({v})"))
                    .unwrap_or_default()
            )
        } else {
            format!("Missing required files: {}", install.missing_files.join(", "))
        },
        severity: if install.installed {
            "ok".to_string()
        } else {
            "error".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "driver".to_string(),
        label: if cfg!(windows) {
            "WinDivert driver".to_string()
        } else {
            "nfqws engine".to_string()
        },
        ok: install.windivert_found,
        detail: if install.windivert_found {
            if cfg!(windows) {
                "WinDivert.dll and WinDivert64.sys found".to_string()
            } else {
                "nfqws binary found".to_string()
            }
        } else if cfg!(windows) {
            "WinDivert.dll or WinDivert64.sys missing".to_string()
        } else {
            "nfqws binary missing".to_string()
        },
        severity: if install.windivert_found {
            "ok".to_string()
        } else {
            "error".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "admin_rights".to_string(),
        label: "Elevated privileges".to_string(),
        ok: caps.is_admin,
        detail: if caps.is_admin {
            "Running with elevated privileges".to_string()
        } else {
            "Administrator/root privileges required to start DPI bypass".to_string()
        },
        severity: if caps.is_admin {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "zapret_active".to_string(),
        label: "Zapret runtime".to_string(),
        ok: install.service_active,
        detail: if install.service_active {
            "Zapret is currently running".to_string()
        } else {
            "Zapret is currently stopped".to_string()
        },
        severity: if install.service_active {
            "ok".to_string()
        } else {
            "info".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "config".to_string(),
        label: "Zapret config".to_string(),
        ok: install.config_exists,
        detail: if install.config_exists {
            "Configuration file found".to_string()
        } else {
            "No saved Zapret config file yet".to_string()
        },
        severity: if install.config_exists {
            "ok".to_string()
        } else {
            "info".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "hostlist".to_string(),
        label: "User hostlist".to_string(),
        ok: install.hostlist_exists,
        detail: if install.hostlist_exists {
            "zapret-hosts-user.txt found".to_string()
        } else {
            "zapret-hosts-user.txt not created yet".to_string()
        },
        severity: if install.hostlist_exists {
            "ok".to_string()
        } else {
            "info".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "fake_bins".to_string(),
        label: "Fake packet payloads".to_string(),
        ok: fake_bin_count > 0,
        detail: if fake_bin_count > 0 {
            format!("{fake_bin_count} .bin payload(s) in {}", paths.fake_dir.display())
        } else {
            format!("No .bin payloads found in {}", paths.fake_dir.display())
        },
        severity: if fake_bin_count > 0 {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "singbox".to_string(),
        label: "sing-box VPN engine".to_string(),
        ok: caps.singbox_found,
        detail: if caps.singbox_found {
            "sing-box binary available".to_string()
        } else {
            "sing-box not installed (optional, needed for VPN mode)".to_string()
        },
        severity: if caps.singbox_found {
            "ok".to_string()
        } else {
            "info".to_string()
        },
        targets: Vec::new(),
    });

    #[cfg(windows)]
    {
        if let Some(bfe) = query_windows_service_info("BFE") {
            let bfe_ok = bfe.exists && bfe.state == 4;
            items.push(DiagnosticItem {
                id: "bfe_service".to_string(),
                label: "Windows Base Filtering Engine (BFE)".to_string(),
                ok: bfe_ok,
                detail: if bfe_ok {
                    "BFE service is running".to_string()
                } else {
                    "BFE service is stopped or disabled — WinDivert cannot filter packets".to_string()
                },
                severity: if bfe_ok { "ok".to_string() } else { "error".to_string() },
                targets: Vec::new(),
            });
        }
        let wd14_exists = query_windows_service_info("WinDivert14").is_some_and(|s| s.exists);
        let wd = query_windows_service_info("WinDivert");
        let expected_sys = if engine == "zapret1" {
            paths.zapret_dir.join("WinDivert64.sys")
        } else {
            paths.zapret2_dir.join("WinDivert64.sys")
        };
        let (wd_ok, wd_detail) = if wd14_exists {
            (false, "Legacy WinDivert14 service exists (will be cleaned automatically before start)".to_string())
        } else if let Some(info) = wd {
            if !info.exists {
                (true, "WinDivert service not registered yet (created on demand)".to_string())
            } else {
                let path_exists = info
                    .binary_path
                    .as_deref()
                    .map(|bp| {
                        let norm = normalize_windows_driver_path(bp);
                        !norm.is_empty() && Path::new(&norm).is_file()
                    })
                    .unwrap_or(false);
                if let Some(reason) = windivert_reset_reason(
                    info.exists,
                    info.state,
                    info.binary_path.as_deref(),
                    &expected_sys,
                    path_exists,
                ) {
                    (false, format!("WinDivert service needs reset: {reason}"))
                } else {
                    (true, "WinDivert service path looks healthy".to_string())
                }
            }
        } else {
            (true, "Unable to query WinDivert service status".to_string())
        };
        items.push(DiagnosticItem {
            id: "windivert_service".to_string(),
            label: "WinDivert driver service".to_string(),
            ok: wd_ok,
            detail: wd_detail,
            severity: if wd_ok { "ok".to_string() } else { "warn".to_string() },
            targets: Vec::new(),
        });
    }

    let ok = install.installed && install.windivert_found;
    DiagnosticReport { ok, items }
}

fn detect_local_ip_and_ipv6() -> (String, bool) {
    let local_ip = UdpSocket::bind("0.0.0.0:0")
        .and_then(|sock| {
            sock.connect("1.1.1.1:80")?;
            sock.local_addr()
        })
        .map(|addr| addr.ip().to_string())
        .unwrap_or_default();

    let ipv6_available = UdpSocket::bind("[::]:0")
        .and_then(|sock| sock.connect("[2606:4700:4700::1111]:80"))
        .is_ok();

    (local_ip, ipv6_available)
}

#[cfg(windows)]
fn detect_windows_dns_and_interface(local_ip: &str) -> (String, Vec<String>) {
    use std::net::IpAddr;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let mut dns_servers = Vec::new();
    let mut seen_dns = HashSet::new();
    let mut interface_name = String::new();

    let Ok(ifaces) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        KEY_READ,
    ) else {
        return (interface_name, dns_servers);
    };

    let mut push_dns_list = |raw: &str| {
        for token in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            let trimmed = token.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                let s = ip.to_string();
                if seen_dns.insert(s.clone()) && dns_servers.len() < 8 {
                    dns_servers.push(s);
                }
            }
        }
    };

    for guid in ifaces.enum_keys().flatten() {
        let Ok(sub) = ifaces.open_subkey_with_flags(&guid, KEY_READ) else {
            continue;
        };

        let mut matches_local = false;
        if !local_ip.is_empty() {
            if let Ok(dhcp_ip) = sub.get_value::<String, _>("DhcpIPAddress") {
                if dhcp_ip.trim() == local_ip {
                    matches_local = true;
                }
            }
            if !matches_local {
                if let Ok(ips) = sub.get_value::<Vec<String>, _>("IPAddress") {
                    if ips.iter().any(|ip| ip.trim() == local_ip) {
                        matches_local = true;
                    }
                }
            }
        }

        if matches_local && interface_name.is_empty() {
            let conn_path = format!(
                r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{guid}\Connection"
            );
            interface_name = RegKey::predef(HKEY_LOCAL_MACHINE)
                .open_subkey_with_flags(&conn_path, KEY_READ)
                .ok()
                .and_then(|k| k.get_value::<String, _>("Name").ok())
                .unwrap_or_else(|| guid.clone());
        }

        // Prioritize DNS from the active interface, or collect all configured DNS
        if let Ok(ns) = sub.get_value::<String, _>("NameServer") {
            push_dns_list(&ns);
        }
        if let Ok(ns) = sub.get_value::<String, _>("DhcpNameServer") {
            push_dns_list(&ns);
        }
    }

    (interface_name, dns_servers)
}

#[cfg_attr(windows, allow(dead_code))]
fn parse_resolv_conf_nameservers(content: &str) -> Vec<String> {
    use std::net::IpAddr;

    let mut dns_servers = Vec::new();
    let mut seen = HashSet::new();
    for line in content.lines() {
        let no_comment = line
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("");
        let mut parts = no_comment.split_whitespace();
        if parts.next() == Some("nameserver") {
            if let Some(addr) = parts.next() {
                let raw = addr.split('%').next().unwrap_or(addr);
                if raw.parse::<IpAddr>().is_ok()
                    && seen.insert(addr.to_string())
                    && dns_servers.len() < 8
                {
                    dns_servers.push(addr.to_string());
                }
            }
        }
    }
    dns_servers
}

#[cfg(not(windows))]
fn detect_unix_dns_and_interface() -> (String, Vec<String>) {
    let mut dns_servers = fs::read_to_string("/etc/resolv.conf")
        .map(|c| parse_resolv_conf_nameservers(&c))
        .unwrap_or_default();

    let only_systemd_stub = !dns_servers.is_empty()
        && dns_servers
            .iter()
            .all(|s| s == "127.0.0.53" || s == "127.0.0.54");
    if dns_servers.is_empty() || only_systemd_stub {
        if let Ok(upstream_content) = fs::read_to_string("/run/systemd/resolve/resolv.conf") {
            let upstream = parse_resolv_conf_nameservers(&upstream_content);
            if !upstream.is_empty() {
                dns_servers = upstream;
            }
        }
    }

    let ip_bin = find_ip_binary();
    let interface = Command::new(ip_bin)
        .args(["route", "get", "1.1.1.1"])
        .stdin(Stdio::null())
        .output()
        .ok()
        .and_then(|out| {
            if !out.status.success() {
                return None;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let mut iter = text.split_whitespace();
            while let Some(tok) = iter.next() {
                if tok == "dev" {
                    return iter.next().map(|s| s.to_string());
                }
            }
            None
        })
        .unwrap_or_default();

    (interface, dns_servers)
}

pub async fn diagnose_network() -> NetworkReport {
    let (local_ip, ipv6_available) = detect_local_ip_and_ipv6();

    #[cfg(windows)]
    let (interface, dns_servers) = detect_windows_dns_and_interface(&local_ip);
    #[cfg(not(windows))]
    let (interface, dns_servers) = detect_unix_dns_and_interface();

    let control = crate::probe::probe_control().await;
    let control_ok = control.ok;
    let control_ms = if control_ok { Some(control.ms) } else { None };
    let dns_hijack_suspected = !control_ok && control.failure_stage == "dns";

    let mut items = Vec::new();
    items.push(DiagnosticItem {
        id: "local_ip".to_string(),
        label: "Local IP / Interface".to_string(),
        ok: !local_ip.is_empty(),
        detail: if local_ip.is_empty() {
            "No active IPv4 default route detected".to_string()
        } else if interface.is_empty() {
            local_ip.clone()
        } else {
            format!("{local_ip} ({interface})")
        },
        severity: if local_ip.is_empty() {
            "error".to_string()
        } else {
            "ok".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "dns_servers".to_string(),
        label: "System DNS resolvers".to_string(),
        ok: !dns_servers.is_empty(),
        detail: if dns_servers.is_empty() {
            "No system DNS servers detected".to_string()
        } else {
            dns_servers.join(", ")
        },
        severity: if dns_servers.is_empty() {
            "warn".to_string()
        } else {
            "ok".to_string()
        },
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "ipv6".to_string(),
        label: "IPv6 route".to_string(),
        ok: ipv6_available,
        detail: if ipv6_available {
            "IPv6 outbound route available".to_string()
        } else {
            "IPv6 route unavailable (IPv4 only)".to_string()
        },
        severity: "info".to_string(),
        targets: Vec::new(),
    });

    items.push(DiagnosticItem {
        id: "control_probe".to_string(),
        label: "Control connectivity".to_string(),
        ok: control_ok,
        detail: if control_ok {
            format!("Reachable ({} ms)", control.ms)
        } else if !control.error.is_empty() {
            control.error.clone()
        } else {
            "Control endpoint unreachable".to_string()
        },
        severity: if control_ok {
            "ok".to_string()
        } else {
            "warn".to_string()
        },
        targets: Vec::new(),
    });

    let ok = !local_ip.is_empty() && !dns_servers.is_empty() && control_ok;

    NetworkReport {
        ok,
        interface,
        local_ip,
        dns_servers,
        dns_hijack_suspected,
        ipv6_available,
        control_ok,
        control_ms,
        items,
    }
}

/// Hint the OS memory manager to trim idle working-set pages for the current
/// process (used after destroying the WebView2 UI when hiding to tray).
pub fn trim_working_set() {
    #[cfg(windows)]
    unsafe {
        let proc = windows_sys::Win32::System::Threading::GetCurrentProcess();
        let _ = windows_sys::Win32::System::Threading::SetProcessWorkingSetSize(
            proc,
            usize::MAX,
            usize::MAX,
        );
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    #[test]
    fn registry_icon_preserves_quoted_paths_with_commas_and_unicode() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("Apps, vendor \u{0394}");
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let exe = bin.join("openvpn.exe");
        std::fs::write(&exe, b"fixture only, never executed").unwrap();
        let icon = bin.join("vpn,ui.exe");
        for raw in [format!(r#""{}", -7"#, icon.display()), format!("{}", icon.display())] {
            let actual = super::registered_icon_path(&raw).and_then(std::path::Path::parent)
                .and_then(|dir| super::component_in(dir, "openvpn.exe"));
            assert_eq!(actual.as_ref(), Some(&exe));
        }
        assert!(super::registered_icon_path("relative.exe,0").is_none());
        assert!(super::registered_icon_path(r#""C:\broken quote.exe,1"#).is_none());
    }

    use super::*;
    use tempfile::TempDir;

    #[test]
    fn native_awg_start_never_discloses_child_output() {
        const CHILD: &str = "ZHUB_TEST_AWG_FAKE_EXIT_17";
        const MARKER: &str = "synthetic-private-fixture-canary";
        if std::env::var_os(CHILD).is_some() {
            println!("stdout first line\n{MARKER}");
            eprintln!("diagnostic line\n{MARKER}\nsecond line");
            std::process::exit(17);
        }
        let mut fixture = Command::new(std::env::current_exe().unwrap());
        fixture.args(["--exact", "platform::tests::native_awg_start_never_discloses_child_output", "--nocapture"])
            .env(CHILD, "1");
        #[cfg(windows)]
        fixture.creation_flags(CREATE_NO_WINDOW);
        let err = run_native_awg_start(&mut fixture, "AmneziaWG test startup").unwrap_err().to_string();
        assert!(err.contains("AmneziaWG test startup") && err.contains("17"));
        assert!(!err.contains(MARKER) && !err.contains("diagnostic line") && !err.contains("stdout first line"));
    }

    #[test]
    fn monitor_cannot_notify_after_guard_reaped_or_released_child() {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--exact", "no_matching_test"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let mut guard = SharedWinwsChild::new(child);
        let monitor = guard.clone();
        let stop = AtomicBool::new(false);
        assert!(guard.id() > 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while guard.try_wait().unwrap().is_none() {
            assert!(std::time::Instant::now() < deadline, "test child did not exit");
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut sent = false;
        assert!(!monitor.notify_if_owned(&stop, |_| sent = true));
        drop(guard.take());
        assert!(!monitor.notify_if_owned(&stop, |_| sent = true));
        assert!(!sent);
    }

    #[cfg(windows)]
    #[test]
    fn native_awg_drop_does_not_wait_for_singbox_interface() {
        let dir = TempDir::new().unwrap();
        let calls = || TUN_RELEASE_WAIT_CALLS.with(|n| n.get());
        let before = calls();
        // Nonexistent fixture executable: there is no real service or child.
        drop(VpnProcessGuard {
            child: None, job_handle: 0,
            awg_binary: Some(dir.path().join("no-service-fixture.exe")),
            awg_tunnel: Some("zhub-awg".into()),
        });
        assert_eq!(calls(), before, "the native service never owned sing-box's zh-tun");
        drop(VpnProcessGuard {
            child: None, job_handle: 0, awg_binary: None, awg_tunnel: None,
        });
        assert_eq!(calls(), before + 1, "preserve the existing process-backed cleanup");
    }

    #[test]
    fn stopping_live_child_signals_only_its_pid() {
        const CHILD: &str = "ZHUB_TEST_WAIT_FOR_STDIN_EOF";
        if std::env::var_os(CHILD).is_some() {
            std::io::copy(&mut std::io::stdin().lock(), &mut std::io::sink()).unwrap();
            return;
        }
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "platform::tests::stopping_live_child_signals_only_its_pid"])
            .env(CHILD, "1")
            .stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        let mut signalled = None;
        let sent = signal_owned_child(&mut child, |pid| signalled = Some(pid));
        drop(child.stdin.take()); // Release the child without sending any OS signal.
        let status = child.wait().unwrap();
        assert!(status.success());
        assert!(sent);
        assert_eq!(signalled, Some(child.id()));
    }

    #[test]
    fn stopping_reaped_child_does_not_signal_its_old_pid() {
        // A short-lived copy of the test harness terminates naturally; no real signal is sent.
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--list", "--exact", "__zhub_no_such_test__"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        child.wait().unwrap();
        let mut signalled = None;
        assert!(!signal_owned_child(&mut child, |pid| signalled = Some(pid)));
        assert!(signalled.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn stopping_zapret_does_not_wait_on_vpn_tun() {
        let calls_before = TUN_RELEASE_WAIT_CALLS.with(|calls| calls.get());
        drop(WinwsProcessGuard { child: None, job_handle: 0 });
        assert_eq!(TUN_RELEASE_WAIT_CALLS.with(|calls| calls.get()), calls_before);
    }

    #[cfg(windows)]
    #[test]
    fn stopping_one_guard_preserves_other_components() {
        let temp = TempDir::new().unwrap();
        let paths = test_paths(temp.path());
        let spawn = || Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NonInteractive", "-NoProfile", "-Command", "Start-Sleep -Seconds 20"])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().unwrap();
        let mut zapret = Some(WinwsProcessGuard {
            child: Some(spawn()), job_handle: create_kill_on_close_job().unwrap(),
        });
        let mut vpn = Some(VpnProcessGuard {
            child: Some(spawn()), job_handle: create_kill_on_close_job().unwrap(),
            awg_binary: None, awg_tunnel: None,
        });
        assert!(!vpn.as_mut().unwrap().exited());
        stop_vpn_process(&mut vpn).unwrap();
        assert!(vpn.is_none() && !zapret.as_mut().unwrap().exited());
        stop_zapret_process(&mut None, &paths).unwrap();
        assert!(!zapret.as_mut().unwrap().exited());
        stop_zapret_process(&mut zapret, &paths).unwrap();
        assert!(zapret.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn windows_component_paths_and_log_tail() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path();
        let exe = folder.join("My App.exe");
        for name in ["My App.exe", "uninstall.exe", "notes.txt"] {
            fs::write(folder.join(name), "stub").unwrap();
        }
        assert_eq!(pick_exe_from_install_location(folder.to_str().unwrap(), "My App").as_deref(), exe.to_str());
        for s in [format!("\"{}\" --flag", exe.display()), format!("{},0", exe.display())] {
            assert_eq!(clean_win_exe_path(&s).as_deref(), exe.to_str());
        }
        assert!(clean_win_exe_path("relative.exe").is_none());
        let log = folder.join("log");
        assert_eq!(read_log_tail(&log), "");
        fs::write(&log, "first\nsecond\nthird\nfourth\n\x1b[31mlast\x1b[0m").unwrap();
        assert_eq!(read_log_tail(&log), "second | third | fourth | last");
        let paths = test_paths(folder);
        paths.ensure_dirs().unwrap();
        crate::classic::prepare_assets(&paths).unwrap();
        for file in crate::classic::PRESETS.files() {
            let args = crate::classic::arguments(file.contents_utf8().unwrap(), &paths, &crate::GameSettings::default());
            assert!(args.len() > 5);
            assert!(args.iter().all(|a| !a.contains("%BIN%") && !a.contains("%LISTS%")));
        }
    }

    fn test_paths(root: &Path) -> AppPaths {
        AppPaths {
            config_dir: root.join("config"),
            data_dir: root.join("data"),
            state_file: root.join("config").join("state.json"),
            secrets_file: root.join("config").join("secrets.json"),
            custom_strategies_dir: root.join("config").join("strategies"),
            zapret_dir: root.join("data").join("zapret"),
            zapret2_dir: root.join("data").join("zapret2"),
            lua_dir: root.join("data").join("zapret2").join("lua"),
            lists_dir: root.join("data").join("lists"),
            fake_dir: root.join("data").join("fake"),
            backup_dir: root.join("data").join("backups"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn atomic_write_bytes_failed_replace_preserves_previous_version() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("settings.json");
        let staged = dir.path().join("settings.tmp");
        fs::write(&target, b"saved settings").unwrap();
        fs::write(&staged, b"new settings").unwrap();
        // Another reader (e.g. antivirus) permits reading but not renaming the staged file.
        let _reader = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&staged).unwrap();
        assert!(replace_staged_file(&staged, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"saved settings");
    }

    #[test]
    fn atomic_write_bytes_creates_and_replaces_file() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("nested").join("config.json");

        atomic_write_bytes(&target, b"hello world", false).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"hello world");

        atomic_write_bytes(&target, b"updated secret", true).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"updated secret");

        // Ensure no leftover .tmp files remain
        let leftovers: Vec<_> = fs::read_dir(target.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn combined_windows_filters_keep_native_ports_and_exclude_tun_and_server() {
        let Some(root) = std::env::var_os("ZHUB_TEST_ZAPRET_ROOT").map(PathBuf::from) else { return };
        let tmp = TempDir::new().unwrap();
        let paths = test_paths(tmp.path());
        paths.ensure_dirs().unwrap();
        let p = crate::vpn::import_profiles_report("vless://11111111-2222-3333-4444-555555555555@192.0.2.9:443?security=tls&sni=example.com#Lab",None).unwrap().0.remove(0);
        let rules = vec![crate::AppRouteRule {process:"firefox.exe".into(),route:"vpn".into()},crate::AppRouteRule {process:"steam.exe".into(),route:"direct".into()}];
        let (_,scope) = crate::combined::prepare(&p, rules, vec![], "zapret").await.unwrap();
        for (engine, flag) in [("zapret/winws.exe","--wf-tcp=80,443"),("zapret2/winws2.exe","--wf-tcp-out=80,443")] {
            let bin = root.join(engine);
            let args = scoped_winws_args(&paths,&bin,vec![flag.into(),"--filter-tcp=443".into()],Some(&scope)).unwrap();
            let raw = args.iter().find(|a| a.starts_with("--wf-raw=")).unwrap();
            assert!(raw.contains("192.0.2.9") && raw.contains("172.29.209.1") && raw.contains("443"));
            assert!(args.contains(&"--filter-tcp=443".to_string()));
            assert!(Command::new(bin).arg("--dry-run").args(&args).status().unwrap().success());
        }
    }

    #[test]
    fn foreign_zapret_detection_blocks_external_and_ignores_own_or_zombie_processes() {
        let processes = foreign_zapret_processes_from_entries(
            [
                (1083, "nfqws", false),
                (4242, "nfqws2", false),
                (5555, "tpws", false),
                (6666, "nfqws", true),
                (7777, "zhub-daemon", false),
                (8888, "WinWS2.exe", false),
            ],
            Some(4242),
        );
        assert_eq!(
            processes,
            vec![
                ForeignZapretProcess { pid: 1083, name: "nfqws".into() },
                ForeignZapretProcess { pid: 5555, name: "tpws".into() },
                ForeignZapretProcess { pid: 8888, name: "WinWS2.exe".into() },
            ]
        );
        let message = zapret_conflict_message(&processes);
        assert!(message.contains("already running outside ZHub"));
        assert!(message.contains("nfqws (PID 1083)"));
        assert!(message.contains("tpws (PID 5555)"));
        assert!(message.contains("WinWS2.exe (PID 8888)"));
    }

    #[test]
    fn detect_zapret_install_reports_missing_and_complete() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();
        let detect = |engine: &str| {
            detect_zapret_install_for_engine_with_system(&paths, engine, false)
        };

        let empty_status = detect("zapret2");
        assert_eq!(empty_status.engine, "zapret2");
        assert!(!empty_status.installed);
        assert!(!empty_status.v2_installed);
        assert!(!empty_status.v1_installed);
        assert!(!empty_status.lua_ready);
        assert!(!empty_status.missing_files.is_empty());

        #[cfg(windows)]
        {
            for &name in REQUIRED_WINDOWS_FILES {
                fs::write(paths.zapret_dir.join(name), b"stub").unwrap();
            }
            fs::write(paths.zapret_dir.join("zapret_version.txt"), "v72.13\n").unwrap();
            fs::write(paths.zapret_dir.join("config"), "NFQWS_ENABLE=1\n").unwrap();
            fs::write(paths.lists_dir.join("zapret-hosts-user.txt"), "youtube.com\n").unwrap();

            let v1_status = detect("zapret1");
            assert_eq!(v1_status.engine, "zapret1");
            assert!(v1_status.installed);
            assert!(v1_status.v1_installed);
            assert!(!v1_status.v2_installed);
            assert!(v1_status.missing_files.is_empty());
            assert!(v1_status.windivert_found);
            assert!(v1_status.cygwin_found);
            assert_eq!(v1_status.installed_version.as_deref(), Some("v72.13"));
            assert_eq!(v1_status.v1_version.as_deref(), Some("v72.13"));
            assert!(v1_status.config_exists);
            assert!(v1_status.hostlist_exists);
            assert!(v1_status.binary_path.ends_with("winws.exe"));

            for &name in REQUIRED_WINDOWS_V2_FILES {
                fs::write(paths.zapret2_dir.join(name), b"stub").unwrap();
            }
            for &lua in REQUIRED_LUA_FILES {
                fs::write(paths.lua_dir.join(lua), b"-- lua").unwrap();
            }
            fs::write(paths.zapret2_dir.join("zapret2_version.txt"), "v0.9.4.5\n").unwrap();

            let v2_status = detect("zapret2");
            assert_eq!(v2_status.engine, "zapret2");
            assert!(v2_status.installed);
            assert!(v2_status.v2_installed);
            assert!(v2_status.v1_installed);
            assert!(v2_status.lua_ready);
            assert!(v2_status.missing_files.is_empty());
            assert_eq!(v2_status.installed_version.as_deref(), Some("v0.9.4.5"));
            assert_eq!(v2_status.v2_version.as_deref(), Some("v0.9.4.5"));
            assert_eq!(v2_status.v1_version.as_deref(), Some("v72.13"));
            assert!(v2_status.binary_path.ends_with("winws2.exe"));
        }

        #[cfg(not(windows))]
        {
            atomic_write_executable_bytes(&paths.zapret_dir.join("nfqws"), b"stub").unwrap();
            fs::write(paths.zapret_dir.join("zapret_version.txt"), "v72.13\n").unwrap();
            let v1_status = detect("zapret1");
            assert!(v1_status.installed);
            assert!(v1_status.v1_installed);
            assert_eq!(v1_status.installed_version.as_deref(), Some("v72.13"));

            atomic_write_executable_bytes(&paths.zapret2_dir.join("nfqws2"), b"stub").unwrap();
            for &lua in REQUIRED_LUA_FILES {
                fs::write(paths.lua_dir.join(lua), b"-- lua").unwrap();
            }
            fs::write(paths.zapret2_dir.join("zapret2_version.txt"), "v0.9.4.5\n").unwrap();
            let v2_status = detect("zapret2");
            assert!(v2_status.installed);
            assert!(v2_status.v2_installed);
            assert!(v2_status.lua_ready);
            assert_eq!(v2_status.installed_version.as_deref(), Some("v0.9.4.5"));
        }
    }

    #[test]
    fn hostlists_roundtrip_normalizes_and_deduplicates() {
        let dir = TempDir::new().unwrap();
        let paths = test_paths(dir.path());
        paths.ensure_dirs().unwrap();

        let custom = vec![
            "YouTube.com".to_string(),
            "  youtube.com  ".to_string(),
            "# comment".to_string(),
            "".to_string(),
            "discord.com".to_string(),
        ];
        let exclude = vec!["localhost".to_string(), "example.org".to_string()];

        write_hostlists(&paths, &custom, &exclude).unwrap();

        let read_custom = read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user.txt"));
        assert_eq!(read_custom, vec!["youtube.com", "discord.com"]);

        let read_exclude =
            read_hostlist_file(&paths.lists_dir.join("zapret-hosts-user-exclude.txt"));
        assert_eq!(read_exclude, vec!["localhost", "example.org"]);
    }

    #[test]
    fn autostart_desktop_entry_format_and_parse() {
        let normal = format_autostart_desktop_entry("/usr/bin/zhub", false);
        assert!(normal.contains("Exec=/usr/bin/zhub\n"));
        assert!(!normal.contains("--minimized"));
        assert_eq!(parse_autostart_desktop_entry(&normal), (true, false));

        let minimized = format_autostart_desktop_entry("/opt/My Apps/zhub", true);
        assert!(minimized.contains("Exec=\"/opt/My Apps/zhub\" --minimized\n"));
        assert_eq!(parse_autostart_desktop_entry(&minimized), (true, true));

        assert_eq!(parse_autostart_desktop_entry(""), (false, false));
        assert_eq!(parse_autostart_desktop_entry("# Exec=/usr/bin/zhub\n"), (false, false));
    }

    #[test]
    fn child_log_truncates_previous_diagnostics_for_new_launch() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("child.log");
        fs::write(&path, "previous error").unwrap();
        let (out, err, fresh_log) = open_child_log(&path);
        drop((out, err));
        assert_eq!(fresh_log, Some(path.as_path()));
        assert!(read_log_tail(fresh_log.unwrap()).is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn child_log_does_not_report_old_error_when_reopen_is_denied() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("child.log");
        fs::write(&path, "previous error").unwrap();
        let _reader = OpenOptions::new().read(true).share_mode(FILE_SHARE_READ).open(&path).unwrap();
        let (_, _, fresh_log) = open_child_log(&path);
        assert!(fresh_log.is_none());
        assert_eq!(fs::read_to_string(&path).unwrap(), "previous error");
    }

    #[test]
    fn read_log_tail_retains_error_after_invalid_utf8() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("child.log");
        fs::write(&log, b"\xff\n\x1b[31mdevice busy\x1b[0m\n").unwrap();
        assert!(read_log_tail(&log).ends_with("device busy"));
    }

    #[test]
    fn read_log_tail_bounds_oversized_single_line() {
        let dir = TempDir::new().unwrap();
        let log = dir.path().join("child.log");
        let mut line = vec![b'x'; 128 * 1024];
        line.extend_from_slice(b"END");
        fs::write(&log, &line).unwrap();
        let detail = read_log_tail(&log);
        assert!(detail.len() <= 8192);
        assert!(detail.ends_with("END"));
    }

    #[test]
    fn winws_error_survives_subsequent_launch() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("winws.log");
        fs::write(&path, b"version\xff\n\x1b[31mfile not found\x1b[0m\n").unwrap();
        assert_eq!(winws_failure_detail(&path), "file not found");
        fs::write(&path, b"success").unwrap();
        let saved = fs::read_to_string(tmp.path().join("winws-last-error.log")).unwrap();
        assert!(saved.ends_with("file not found"));
        assert!(!saved.contains('\x1b'));
    }

    #[test]
    fn winws2_retries_only_the_first_exit_34() {
        assert!(retry_winws2_start(Some(34), false));
        assert!(!retry_winws2_start(Some(34), true));
        assert!(!retry_winws2_start(Some(1), false));
        assert!(!retry_winws2_start(None, false));
    }

    #[test]
    fn strip_ansi_escapes_removes_sgr_sequences() {
        let raw = "\x1b[31mFATAL\x1b[0m[0000] start service: boom";
        assert_eq!(strip_ansi_escapes(raw), "FATAL[0000] start service: boom");
        assert_eq!(strip_ansi_escapes("plain text"), "plain text");
    }

    #[test]
    fn parse_os_release_handles_arch_ubuntu_fedora_and_quotes() {
        let arch = r#"
# Arch Linux
NAME="Arch Linux"
PRETTY_NAME="Arch Linux"
ID=Arch
BUILD_ID=rolling
"#;
        assert_eq!(
            parse_os_release(arch),
            (Some("arch".to_string()), Some("Arch Linux".to_string()))
        );

        let cachy = r#"
ID='CachyOS'
ID_LIKE=arch
PRETTY_NAME="CachyOS \"Rolling\""
"#;
        assert_eq!(
            parse_os_release(cachy),
            (
                Some("cachyos".to_string()),
                Some("CachyOS \"Rolling\"".to_string())
            )
        );

        let ubuntu = r#"
PRETTY_NAME="Ubuntu 24.04.1 LTS"
ID=ubuntu
ID_LIKE=debian
"#;
        assert_eq!(
            parse_os_release(ubuntu),
            (
                Some("ubuntu".to_string()),
                Some("Ubuntu 24.04.1 LTS".to_string())
            )
        );

        assert_eq!(parse_os_release("# only comments\n\n"), (None, None));
    }

    #[test]
    fn parse_desktop_entry_exec_supports_tryexec_quotes_and_env() {
        let with_try_exec = r#"
[Desktop Entry]
Type=Application
Name=Discord
TryExec=/usr/bin/discord
Exec=env ELECTRON_OZONE_PLATFORM_HINT=auto /usr/bin/discord --start-minimized %U
[Desktop Action Quit]
Exec=/usr/bin/other
"#;
        assert_eq!(
            parse_desktop_entry_exec(with_try_exec).as_deref(),
            Some("/usr/bin/discord")
        );

        let quoted_exec = r#"
[Desktop Entry]
Type=Application
Name=My Game
Exec="/opt/My Games/Cool Launcher/launcher" --fullscreen %u
"#;
        assert_eq!(
            parse_desktop_entry_exec(quoted_exec).as_deref(),
            Some("/opt/My Games/Cool Launcher/launcher")
        );

        let env_wrapped = r#"
[Desktop Entry]
Type=Application
Name=Steam
Exec=/usr/bin/env -u LD_PRELOAD STEAM_RUNTIME=1 -- "/usr/lib/steam/steam bin" %U
"#;
        assert_eq!(
            parse_desktop_entry_exec(env_wrapped).as_deref(),
            Some("/usr/lib/steam/steam bin")
        );

        let escaped_spaces = r#"
[Desktop Entry]
Type=Application
Exec=/opt/My\ App/app --flag
"#;
        assert_eq!(
            parse_desktop_entry_exec(escaped_spaces).as_deref(),
            Some("/opt/My App/app")
        );

        let wrong_section_only = r#"
[Desktop Action Open]
Exec=/usr/bin/should-ignore
"#;
        assert_eq!(parse_desktop_entry_exec(wrong_section_only), None);
    }

    #[test]
    fn parse_singbox_version_enforces_1_12_minimum() {
        assert!(!parse_singbox_version_is_supported(
            "sing-box version 1.10.7\nEnvironment: go1.23"
        ));
        assert!(!parse_singbox_version_is_supported(
            "sing-box version 1.11.9\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 1.12.0\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 1.14.10-beta.1\n"
        ));
        assert!(parse_singbox_version_is_supported(
            "sing-box version 2.0.0\n"
        ));
        assert!(!parse_singbox_version_is_supported("not sing-box"));
    }

    #[test]
    fn atomic_write_executable_bytes_and_is_executable_file_work() {
        let dir = TempDir::new().unwrap();
        let bin_path = dir.path().join("bin").join("tool");
        atomic_write_executable_bytes(&bin_path, b"#!/bin/sh\necho ok\n").unwrap();
        assert!(is_executable_file(&bin_path));
        assert!(!is_executable_file(dir.path()));
        assert!(!is_executable_file(&dir.path().join("missing")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&bin_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o755);
        }
    }

    #[cfg(not(windows))]
    fn autostart_test_env(root: &Path, desktop: &str) -> AutostartEnv {
        AutostartEnv {
            config_home: root.join("config"),
            exe_path: PathBuf::from("/usr/local/bin/zhub"),
            current_desktop: desktop.to_string(),
            session_desktop: String::new(),
            hyprland: false,
            sway: false,
            niri: false,
            graphical_session: false,
        }
    }

    #[cfg(not(windows))]
    fn write_autostart_fixture(path: &Path, content: &str) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_ryoku_managed_block_preserves_foreign_lua_and_disable_removes_only_zhub() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        let user_lua = env.config_home.join("hypr/user.lua");
        write_autostart_fixture(&user_lua, "-- foreign\n");

        let report = reconcile_autostart_with_env(true, true, &env).unwrap();
        assert_eq!(report.environment, "hyprland-ryoku");
        assert!(report.xdg_entry);
        assert_eq!(report.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        let content = fs::read_to_string(&user_lua).unwrap();
        assert!(content.starts_with("-- foreign\n"));
        assert!(content.contains("hyprland.start"));
        assert!(content.contains("hl.exec_cmd"));
        assert!(content.contains("/usr/local/bin/zhub --minimized"));

        let detected = autostart_report_with_env(&env);
        assert_eq!(detected.environment, "hyprland-ryoku");
        assert!(detected.xdg_entry);
        assert_eq!(detected.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));

        let disabled = reconcile_autostart_with_env(false, true, &env).unwrap();
        assert!(!disabled.xdg_entry);
        assert_eq!(disabled.session_entry, None);
        assert_eq!(fs::read_to_string(&user_lua).unwrap(), "-- foreign\n");
        assert!(!env.config_home.join("autostart/zhub.desktop").exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_ryoku_creates_user_lua_when_ryoku_module_exists() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        write_autostart_fixture(
            &env.config_home.join("hypr/modules/autostart.lua"),
            "-- ryoku module\n",
        );

        let report = reconcile_autostart_with_env(true, false, &env).unwrap();
        assert_eq!(report.environment, "hyprland-ryoku");
        let user_lua = env.config_home.join("hypr/user.lua");
        assert_eq!(report.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        assert!(fs::read_to_string(user_lua).unwrap().contains("zhub autostart"));
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_hyprland_classic_block_rewrites_minimized_without_touching_foreign_exec_once() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        let config = env.config_home.join("hypr/hyprland.conf");
        write_autostart_fixture(&config, "exec-once = waybar\n");

        let report = reconcile_autostart_with_env(true, false, &env).unwrap();
        assert_eq!(report.environment, "hyprland");
        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("exec-once = waybar"));
        assert!(content.contains("exec-once = /usr/local/bin/zhub"));
        assert!(!content.contains("--minimized"));

        reconcile_autostart_with_env(true, true, &env).unwrap();
        let content = fs::read_to_string(&config).unwrap();
        assert_eq!(content.matches(">>> zhub autostart >>>").count(), 1);
        assert!(content.contains("exec-once = waybar"));
        assert!(content.contains("exec-once = /usr/local/bin/zhub --minimized"));
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_systemd_user_unit_is_enabled_and_removed_cleanly() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "labwc");
        env.graphical_session = true;
        env.exe_path = PathBuf::from("/opt/My Apps/zhub");

        let report = reconcile_autostart_with_env(true, true, &env).unwrap();
        assert_eq!(report.environment, "systemd-user");
        assert!(report.xdg_entry);
        let unit = env.config_home.join("systemd/user/zhub-autostart.service");
        let wants = env
            .config_home
            .join("systemd/user/graphical-session.target.wants/zhub-autostart.service");
        assert_eq!(report.session_entry.as_deref(), Some(unit.to_str().unwrap()));
        let content = fs::read_to_string(&unit).unwrap();
        assert!(content.contains("ExecStart="));
        assert!(content.contains("/opt/My Apps/zhub"));
        assert!(content.contains("--minimized"));
        assert!(content.contains("WantedBy=graphical-session.target"));
        assert!(fs::symlink_metadata(&wants).unwrap().file_type().is_symlink());

        let disabled = reconcile_autostart_with_env(false, true, &env).unwrap();
        assert!(!disabled.xdg_entry);
        assert_eq!(disabled.session_entry, None);
        assert!(!unit.exists());
        assert!(!wants.exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_reconcile_removes_stale_managed_session_entry_when_environment_changes() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        let config = env.config_home.join("hypr/hyprland.conf");
        write_autostart_fixture(&config, "exec-once = waybar\n");
        reconcile_autostart_with_env(true, true, &env).unwrap();
        assert!(fs::read_to_string(&config).unwrap().contains("zhub autostart"));

        env.hyprland = false;
        env.current_desktop = "labwc".to_string();
        env.graphical_session = true;
        let report = reconcile_autostart_with_env(true, true, &env).unwrap();
        assert_eq!(report.environment, "systemd-user");
        let content = fs::read_to_string(&config).unwrap();
        assert!(content.contains("exec-once = waybar"));
        assert!(!content.contains("zhub autostart"));
        assert!(env
            .config_home
            .join("systemd/user/zhub-autostart.service")
            .exists());
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_sway_and_niri_managed_entries_preserve_foreign_config() {
        let dir = TempDir::new().unwrap();

        let mut sway_env = autostart_test_env(&dir.path().join("sway"), "sway");
        sway_env.sway = true;
        let sway_config = sway_env.config_home.join("sway/config");
        write_autostart_fixture(&sway_config, "exec waybar\n");
        let sway_report = reconcile_autostart_with_env(true, true, &sway_env).unwrap();
        assert_eq!(sway_report.environment, "sway");
        let sway_content = fs::read_to_string(&sway_config).unwrap();
        assert!(sway_content.contains("exec waybar"));
        assert!(sway_content.contains("exec /usr/local/bin/zhub --minimized"));

        let mut niri_env = autostart_test_env(&dir.path().join("niri"), "niri");
        niri_env.niri = true;
        let niri_config = niri_env.config_home.join("niri/config.kdl");
        write_autostart_fixture(&niri_config, "// foreign\n");
        let niri_report = reconcile_autostart_with_env(true, true, &niri_env).unwrap();
        assert_eq!(niri_report.environment, "niri");
        let niri_content = fs::read_to_string(&niri_config).unwrap();
        assert!(niri_content.starts_with("// foreign\n"));
        assert!(niri_content.contains("spawn-at-startup"));
        assert!(niri_content.contains("/usr/local/bin/zhub"));
        assert!(niri_content.contains("--minimized"));
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_xdg_only_desktops_do_not_write_session_entries() {
        let dir = TempDir::new().unwrap();
        for desktop in ["GNOME", "KDE", "XFCE"] {
            let root = dir.path().join(desktop.to_ascii_lowercase());
            let env = autostart_test_env(&root, desktop);
            let report = reconcile_autostart_with_env(true, true, &env).unwrap();
            assert_eq!(report.environment, "xdg");
            assert!(report.xdg_entry);
            assert_eq!(report.session_entry, None);
            assert!(env.config_home.join("autostart/zhub.desktop").exists());
            assert!(!env.config_home.join("hypr").exists());
            assert!(!env.config_home.join("systemd").exists());
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_manual_ryoku_entry_is_not_duplicated_or_deleted() {
        let dir = TempDir::new().unwrap();
        let mut env = autostart_test_env(dir.path(), "Hyprland");
        env.hyprland = true;
        env.graphical_session = true;
        let user_lua = env.config_home.join("hypr/user.lua");
        let manual = "hl.on('hyprland.start', function()\n    hl.exec_cmd('/usr/local/bin/zhub --minimized')\nend)\n";
        write_autostart_fixture(&user_lua, manual);

        let report = reconcile_autostart_with_env(true, false, &env).unwrap();
        assert_eq!(report.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        assert!(report.detail.to_ascii_lowercase().contains("manual"));
        assert_eq!(fs::read_to_string(&user_lua).unwrap(), manual);
        assert!(!env
            .config_home
            .join("systemd/user/zhub-autostart.service")
            .exists());

        let disabled = reconcile_autostart_with_env(false, false, &env).unwrap();
        assert!(!disabled.xdg_entry);
        assert_eq!(disabled.session_entry.as_deref(), Some(user_lua.to_str().unwrap()));
        assert!(disabled.detail.to_ascii_lowercase().contains("manual"));
        assert_eq!(fs::read_to_string(&user_lua).unwrap(), manual);
    }

    #[cfg(not(windows))]
    #[test]
    fn autostart_unreadable_or_missing_session_config_fails_without_partial_xdg_write() {
        let dir = TempDir::new().unwrap();

        let mut hypr_env = autostart_test_env(&dir.path().join("hypr"), "Hyprland");
        hypr_env.hyprland = true;
        fs::create_dir_all(hypr_env.config_home.join("hypr/hyprland.conf")).unwrap();
        assert!(reconcile_autostart_with_env(true, true, &hypr_env).is_err());
        assert!(!hypr_env.config_home.join("autostart/zhub.desktop").exists());

        let mut sway_env = autostart_test_env(&dir.path().join("sway"), "sway");
        sway_env.sway = true;
        assert!(reconcile_autostart_with_env(true, true, &sway_env).is_err());
        assert!(!sway_env.config_home.join("autostart/zhub.desktop").exists());
    }

    #[test]
    fn autostart_desktop_entry_escapes_special_chars() {
        let entry = format_autostart_desktop_entry(r#"/opt/$USER/my"app`1\zhub"#, true);
        assert!(entry.contains(r#"Exec="/opt/\$USER/my\"app\`1\\zhub" --minimized"#));
        assert_eq!(parse_autostart_desktop_entry(&entry), (true, true));

        let injected = format_autostart_desktop_entry("/usr/bin/zhub\nExec=evil", false);
        assert!(!injected.contains("\nExec=evil"));
    }

    #[test]
    fn unix_vpn_and_resolv_conf_helpers_parse_correctly() {
        assert!(ovpn_config_has_dev_directive("client\ndev tun\nproto udp\n"));
        assert!(!ovpn_config_has_dev_directive("# dev tun\nclient\nproto udp\n"));

        assert!(awg_config_has_dns_directive("[Interface]\nDNS = 1.1.1.1\n"));
        assert!(!awg_config_has_dns_directive("[Interface]\n# DNS = 1.1.1.1\nAddress = 10.0.0.2/32\n"));

        let resolv = "\
# Generated by systemd-resolved
nameserver 127.0.0.53
nameserver 1.1.1.1 # cloudflare
nameserver 2606:4700:4700::1111
nameserver invalid-ip
";
        assert_eq!(
            parse_resolv_conf_nameservers(resolv),
            vec!["127.0.0.53", "1.1.1.1", "2606:4700:4700::1111"]
        );
    }

    #[test]
    fn detects_tcp_timestamps_in_zapret1_and_zapret2_args() {
        let s = |v: &str| v.to_string();
        assert!(args_use_tcp_timestamps(&[s(
            "--lua-desync=fake:blob=stun2:tcp_ts=-600000:repeats=6"
        )]));
        assert!(!args_use_tcp_timestamps(&[s(
            "--lua-desync=fake:blob=stun2:tcp_seq=2:tcp_ack=-66000:tcp_ts_up:repeats=6"
        )]));
        assert!(args_use_tcp_timestamps(&[s("--dpi-desync-fooling=ts")]));
        assert!(args_use_tcp_timestamps(&[s("--dpi-desync-fooling=md5sig,ts")]));
        assert!(args_use_tcp_timestamps(&[s("--dup-fooling=ts")]));
        assert!(args_use_tcp_timestamps(&[s("--dup-fooling=badseq,ts")]));
        assert!(!args_use_tcp_timestamps(&[s("--dpi-desync-fooling=badseq")]));
        assert!(!args_use_tcp_timestamps(&[s("--lua-desync=multisplit:pos=1")]));
    }
}

/// Interface octets as seen by applications (received, transmitted).
/// Never fall back to a physical adapter: that would count unrelated traffic.
pub fn tunnel_octets() -> Option<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let read = |key: &str| -> Option<u64> {
            std::fs::read_to_string(format!("/sys/class/net/zh-tun/statistics/{key}"))
                .ok()?.trim().parse().ok()
        };
        Some((read("rx_bytes")?, read("tx_bytes")?))
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            ConvertInterfaceAliasToLuid, GetIfEntry2, MIB_IF_ROW2,
        };
        let alias: Vec<u16> = "zh-tun".encode_utf16().chain([0]).collect();
        // SAFETY: the UTF-16 alias is NUL terminated. The zeroed POD row is
        // initialized with the LUID before asking Windows to fill its counters.
        unsafe {
            let mut row: MIB_IF_ROW2 = std::mem::zeroed();
            if ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) != 0
                || GetIfEntry2(&mut row) != 0
            {
                return None;
            }
            Some((row.InOctets, row.OutOctets))
        }
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    None
}

/// Checks for common DPI bypass & VPN conflicts (duplicate/competing tools,
/// third-party VPN apps/services, lingering Windows system proxy, IPv6 leak,
/// disabled TCP timestamps on Windows, dual nftables tables on Linux, DoH/DoT with SNI hosts).
pub fn check_network_conflicts(
    zapret_active: bool,
    zhub_vpn_runtime: Option<&str>,
    active_uses_ts: bool,
    sni_hosts_active: bool,
    data_dir: Option<&Path>,
    own_pids: &[u32],
) -> ZhubResult<Vec<crate::types::DiagnosticItem>> {
    let mut items = Vec::new();

    // 1. Conflicting DPI bypass, third-party VPN, network accelerators, WinDivert driver & stuck ZHub
    let proc_conflicts = detect_conflicting_processes(zapret_active, zhub_vpn_runtime, own_pids)?;
    let mut dpi_conflicts = proc_conflicts.dpi;
    let mut vpn_conflicts = proc_conflicts.vpn;
    let mut accel_conflicts = proc_conflicts.accelerators;
    let mut driver_conflicts = proc_conflicts.drivers;
    let mut dpi_targets = proc_conflicts.dpi_targets;
    let mut vpn_targets = proc_conflicts.vpn_targets;
    let mut accel_targets = proc_conflicts.accelerator_targets;
    let mut driver_targets = proc_conflicts.driver_targets;
    let stuck_zhub_targets = proc_conflicts.stuck_zhub_targets;
    #[cfg(not(windows))]
    let _ = data_dir;
    #[cfg(windows)]
    {
        let merge_svc = |labels: &mut Vec<String>,
                         targets: &mut Vec<crate::types::ConflictTarget>,
                         label: String,
                         svc_name: String| {
            if !labels.contains(&label) {
                labels.push(label.clone());
            }
            if let Some(existing) = targets.iter_mut().find(|t| {
                t.service
                    .as_deref()
                    .is_some_and(|s| s.eq_ignore_ascii_case(&svc_name))
            }) {
                existing.service = Some(svc_name);
            } else if let Some(existing) = targets
                .iter_mut()
                .find(|t| t.name == label && t.service.is_none())
            {
                existing.service = Some(svc_name);
            } else {
                targets.push(crate::types::ConflictTarget {
                    name: label,
                    pid: None,
                    service: Some(svc_name),
                    process: String::new(),
                });
            }
        };

        let (svc_dpi, svc_vpn, svc_accel) = detect_conflicting_windows_services();
        for (label, svc_name) in svc_dpi {
            merge_svc(&mut dpi_conflicts, &mut dpi_targets, label, svc_name);
        }
        for (label, svc_name) in svc_vpn {
            merge_svc(&mut vpn_conflicts, &mut vpn_targets, label, svc_name);
        }
        for (label, svc_name) in svc_accel {
            merge_svc(&mut accel_conflicts, &mut accel_targets, label, svc_name);
        }

        // Direct Win32 SCM checks (locale-independent)
        if let Some(bfe) = query_windows_service_info("BFE") {
            if bfe.exists && bfe.state != 4 {
                items.push(crate::types::DiagnosticItem {
                    id: "bfe_disabled".to_string(),
                    label: "Windows Base Filtering Engine (BFE) disabled".to_string(),
                    ok: false,
                    detail: "Service BFE is not running — WinDivert cannot filter packets.".to_string(),
                    severity: "error".to_string(),
                    targets: Vec::new(),
                });
            }
        }
        if query_windows_service_info("WinDivert14").is_some_and(|s| s.exists) {
            let label = "WinDivert14 (legacy driver)".to_string();
            if !driver_conflicts.contains(&label) {
                driver_conflicts.push(label.clone());
            }
            driver_targets.push(crate::types::ConflictTarget {
                name: label,
                pid: None,
                service: Some("WinDivert14".to_string()),
                process: String::new(),
            });
        }
        if let (Some(dir), Some(wd)) = (data_dir, query_windows_service_info("WinDivert")) {
            if wd.exists {
                let norm_dir = normalize_windows_driver_path(&dir.to_string_lossy());
                let norm_bp = wd
                    .binary_path
                    .as_deref()
                    .map(normalize_windows_driver_path)
                    .unwrap_or_default();
                let exists_on_disk = !norm_bp.is_empty() && Path::new(&norm_bp).is_file();
                if !exists_on_disk {
                    let label = "WinDivert (broken path)".to_string();
                    if !driver_conflicts.contains(&label) {
                        driver_conflicts.push(label.clone());
                    }
                    driver_targets.push(crate::types::ConflictTarget {
                        name: label,
                        pid: None,
                        service: Some("WinDivert".to_string()),
                        process: String::new(),
                    });
                } else if !norm_dir.is_empty() && !norm_bp.starts_with(&norm_dir) {
                    let label = "WinDivert (foreign driver)".to_string();
                    if !driver_conflicts.contains(&label) {
                        driver_conflicts.push(label.clone());
                    }
                    driver_targets.push(crate::types::ConflictTarget {
                        name: label,
                        pid: None,
                        service: Some("WinDivert".to_string()),
                        process: String::new(),
                    });
                }
            }
        }
    }
    if !dpi_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "dpi_conflict".to_string(),
            label: "Conflicting DPI bypass process".to_string(),
            ok: false,
            detail: format!("Detected: {}", dpi_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: dpi_targets,
        });
    }
    if !vpn_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "vpn_conflict".to_string(),
            label: "VPN or proxy process detected (ownership unconfirmed)".to_string(),
            ok: false,
            detail: format!("Detected: {}", vpn_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: vpn_targets,
        });
    }
    if !accel_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "network_accelerator_conflict".to_string(),
            label: "Network accelerator detected".to_string(),
            ok: false,
            detail: format!("Detected: {}", accel_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: accel_targets,
        });
    }
    if !driver_conflicts.is_empty() {
        items.push(crate::types::DiagnosticItem {
            id: "driver_conflict".to_string(),
            label: "WinDivert driver conflict".to_string(),
            ok: false,
            detail: format!("Detected: {}", driver_conflicts.join(", ")),
            severity: "warn".to_string(),
            targets: driver_targets,
        });
    }
    if !cfg!(test) && proc_conflicts.stuck_zhub_count > 1 {
        items.push(crate::types::DiagnosticItem {
            id: "stuck_zhub_conflict".to_string(),
            label: "Multiple ZHub instances running".to_string(),
            ok: false,
            detail: format!("Detected: zhub ({} processes)", proc_conflicts.stuck_zhub_count),
            severity: "warn".to_string(),
            targets: stuck_zhub_targets,
        });
    }

    // 2. Lingering Windows system proxy check
    #[cfg(windows)]
    if let Some(proxy) = detect_windows_system_proxy() {
        items.push(crate::types::DiagnosticItem {
            id: "system_proxy_conflict".to_string(),
            label: "System proxy enabled".to_string(),
            ok: false,
            detail: format!("Proxy: {proxy}"),
            severity: "warn".to_string(),
            targets: Vec::new(),
        });
    }

    // 3. Global IPv6 route check (zero packets sent)
    let ipv6_global = std::net::UdpSocket::bind("[::]:0")
        .and_then(|s| s.connect("[2606:4700:4700::1111]:443"))
        .is_ok();
    if ipv6_global {
        items.push(crate::types::DiagnosticItem {
            id: "ipv6_active".to_string(),
            label: "IPv6 route active".to_string(),
            ok: true,
            detail: "IPv6 connectivity detected — some sites may bypass IPv4-only Zapret rules."
                .to_string(),
            severity: "info".to_string(),
            targets: Vec::new(),
        });
    }

    // 4. Windows TCP Timestamps check when active strategy relies on ts fooling
    #[cfg(windows)]
    if active_uses_ts {
        let netsh = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("netsh.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\netsh.exe"));
        if let Ok(out) = Command::new(netsh)
            .args(["interface", "tcp", "show", "global"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
        {
            let text = decode_windows_oem(&out.stdout).to_lowercase();
            let has_disabled_ts = text.lines().any(|l| {
                (l.contains("timestamp")
                    || l.contains("отметки времени")
                    || l.contains("метки времени"))
                    && (l.contains("disabled") || l.contains("отключ"))
            });
            if has_disabled_ts {
                items.push(crate::types::DiagnosticItem {
                    id: "tcp_timestamps_disabled".to_string(),
                    label: "RFC 1323 Timestamps disabled".to_string(),
                    ok: false,
                    detail: "Active strategy uses ts fooling. ZHub will auto-enable timestamps on Zapret start."
                        .to_string(),
                    severity: "warn".to_string(),
                    targets: Vec::new(),
                });
            }
        }
    }
    #[cfg(not(windows))]
    let _ = active_uses_ts;

    // 5. DoH / DoT hint when SNI hosts overrides are enabled
    if sni_hosts_active {
        let doh_detected = detect_system_doh_dot();
        if doh_detected {
            items.push(crate::types::DiagnosticItem {
                id: "doh_hosts_conflict".to_string(),
                label: "Encrypted DNS (DoH/DoT) enabled".to_string(),
                ok: true,
                detail: "Encrypted DNS may ignore hosts entries used by SNI proxy mode."
                    .to_string(),
                severity: "warn".to_string(),
                targets: Vec::new(),
            });
        }
    }

    // 6. Linux dual/conflicting nftables check
    #[cfg(target_os = "linux")]
    {
        let nft_bin = ["/usr/sbin/nft", "/sbin/nft", "nft"]
            .into_iter()
            .find(|p| *p == "nft" || Path::new(p).is_file())
            .unwrap_or("nft");
        if let Ok(out) = Command::new(nft_bin)
            .args(["list", "tables"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            let has_v1 = text.lines().any(|l| l.trim().ends_with(" zapret"));
            let has_v2 = text.lines().any(|l| l.trim().ends_with(" zapret2"));
            let has_zhub = text.lines().any(|l| l.trim().ends_with(" zhub_zapret"));
            if (has_v1 && has_v2) || (has_zhub && (has_v1 || has_v2)) {
                items.push(crate::types::DiagnosticItem {
                    id: "dual_nftables".to_string(),
                    label: "Conflicting zapret nftables tables exist".to_string(),
                    ok: false,
                    detail: "Use clean reinstall in Settings if packets get dropped or filtered twice."
                        .to_string(),
                    severity: "warn".to_string(),
                    targets: Vec::new(),
                });
            }
        }
    }

    Ok(items)
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ProcessConflicts {
    pub dpi: Vec<String>,
    pub vpn: Vec<String>,
    pub accelerators: Vec<String>,
    pub drivers: Vec<String>,
    pub stuck_zhub_count: usize,
    pub dpi_targets: Vec<crate::types::ConflictTarget>,
    pub vpn_targets: Vec<crate::types::ConflictTarget>,
    pub accelerator_targets: Vec<crate::types::ConflictTarget>,
    pub driver_targets: Vec<crate::types::ConflictTarget>,
    pub stuck_zhub_targets: Vec<crate::types::ConflictTarget>,
}

fn known_service_for_process(lower_exe: &str) -> Option<&'static str> {
    match lower_exe {
        "warp-svc.exe" => Some("CloudflareWARP"),
        "amneziavpn-service.exe" => Some("AmneziaVPN-service"),
        "nordvpn-service.exe" => Some("nordvpn-service"),
        "protonvpnservice.exe" => Some("ProtonVPN Service"),
        "mullvad-daemon.exe" => Some("MullvadVPN"),
        "windscribeservice.exe" => Some("WindscribeService"),
        "nlsvc.exe" => Some("nlsvc"),
        "killernetworkservice.exe" => Some("KillerNetworkService"),
        "gamefirstservice.exe" => Some("GameFirstService"),
        "spd.exe" => Some("cFosSpeedS"),
        _ => None,
    }
}

pub(crate) fn classify_process_conflicts(
    processes: &[(String, Option<u32>)],
    zapret_active: bool,
    zhub_vpn_runtime: Option<&str>,
    own_pids: &[u32],
) -> ProcessConflicts {
    let mut dpi = Vec::new();
    let mut vpn = Vec::new();
    let mut accelerators = Vec::new();
    let drivers = Vec::new();
    let mut dpi_targets = Vec::new();
    let mut vpn_targets = Vec::new();
    let mut accelerator_targets = Vec::new();
    let driver_targets = Vec::new();
    let mut stuck_zhub_targets = Vec::new();

    let push_unique = |list: &mut Vec<String>, label: &str| {
        if !list.iter().any(|x| x == label) {
            list.push(label.to_string());
        }
    };
    let is_own = |pid: Option<u32>| pid.is_some_and(|p| own_pids.contains(&p));
    let push_target = |targets: &mut Vec<crate::types::ConflictTarget>,
                       label: &str,
                       pid: Option<u32>,
                       service: Option<&str>,
                       orig_name: &str| {
        if pid.is_some_and(|p| own_pids.contains(&p)) {
            return;
        }
        if let Some(p) = pid {
            if targets.iter().any(|t| t.pid == Some(p)) {
                return;
            }
        }
        targets.push(crate::types::ConflictTarget {
            name: label.to_string(),
            pid,
            service: service.map(str::to_string),
            process: orig_name.to_string(),
        });
    };

    let mut winws_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut nfqws_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut singbox_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut openvpn_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut amneziawg_procs: Vec<(String, Option<u32>)> = Vec::new();
    let mut stuck_zhub_count = 0usize;

    for (raw, pid_opt) in processes {
        let orig = raw.trim();
        let pid = *pid_opt;
        let name = orig.to_ascii_lowercase();
        let svc_hint = known_service_for_process(&name);
        match name.as_str() {
            "zhub.exe" | "zhub" => {
                stuck_zhub_count += 1;
                if pid.is_some() && !is_own(pid) {
                    push_target(&mut stuck_zhub_targets, "ZHub", pid, None, orig);
                }
            }
            "winws.exe" | "winws2.exe" => winws_procs.push((orig.to_string(), pid)),
            "nfqws" | "nfqws2" => nfqws_procs.push((orig.to_string(), pid)),
            "sing-box.exe" | "sing-box" => singbox_procs.push((orig.to_string(), pid)),
            "openvpn.exe" | "openvpn" => openvpn_procs.push((orig.to_string(), pid)),
            "amneziawg.exe" => amneziawg_procs.push((orig.to_string(), pid)),
            "goodbyedpi.exe" => {
                push_unique(&mut dpi, "GoodbyeDPI");
                push_target(&mut dpi_targets, "GoodbyeDPI", pid, svc_hint, orig);
            }
            "ciadpi.exe" | "byedpi.exe" | "byedpi" | "ciadpi" => {
                push_unique(&mut dpi, "ByeDPI");
                push_target(&mut dpi_targets, "ByeDPI", pid, svc_hint, orig);
            }
            "spoofdpi.exe" | "spoofdpi" => {
                push_unique(&mut dpi, "SpoofDPI");
                push_target(&mut dpi_targets, "SpoofDPI", pid, svc_hint, orig);
            }
            "powertunnel.exe" => {
                push_unique(&mut dpi, "PowerTunnel");
                push_target(&mut dpi_targets, "PowerTunnel", pid, svc_hint, orig);
            }
            "greentunnel.exe" => {
                push_unique(&mut dpi, "GreenTunnel");
                push_target(&mut dpi_targets, "GreenTunnel", pid, svc_hint, orig);
            }
            "zapret-tray.exe" => {
                push_unique(&mut dpi, "Zapret Tray");
                push_target(&mut dpi_targets, "Zapret Tray", pid, svc_hint, orig);
            }
            "blockcheck.exe" => {
                push_unique(&mut dpi, "blockcheck");
                push_target(&mut dpi_targets, "blockcheck", pid, svc_hint, orig);
            }
            "youtubeunblock" => {
                push_unique(&mut dpi, "youtubeUnblock");
                push_target(&mut dpi_targets, "youtubeUnblock", pid, svc_hint, orig);
            }
            "amneziavpn.exe" | "amneziavpn-service.exe" | "amneziavpn" => {
                push_unique(&mut vpn, "AmneziaVPN");
                push_target(&mut vpn_targets, "AmneziaVPN", pid, svc_hint, orig);
            }
            "wireguard.exe" | "wg-quick" => {
                push_unique(&mut vpn, "WireGuard");
                push_target(&mut vpn_targets, "WireGuard", pid, svc_hint, orig);
            }
            "warp-svc.exe" | "cloudflare warp.exe" | "warp-cli.exe" | "warp-svc" => {
                push_unique(&mut vpn, "Cloudflare WARP");
                push_target(&mut vpn_targets, "Cloudflare WARP", pid, svc_hint, orig);
            }
            "openvpn-gui.exe" | "ovpnconnector.exe" => {
                push_unique(&mut vpn, "OpenVPN");
                push_target(&mut vpn_targets, "OpenVPN", pid, svc_hint, orig);
            }
            "xray.exe" | "v2ray.exe" | "v2rayn.exe" | "xray" | "v2ray" => {
                push_unique(&mut vpn, "v2rayN / Xray");
                push_target(&mut vpn_targets, "v2rayN / Xray", pid, svc_hint, orig);
            }
            "hiddify.exe" | "hiddifycli.exe" | "hiddify" => {
                push_unique(&mut vpn, "Hiddify");
                push_target(&mut vpn_targets, "Hiddify", pid, svc_hint, orig);
            }
            "nekobox.exe" | "nekobox_core.exe" | "nekoray.exe" | "throne.exe" => {
                push_unique(&mut vpn, "NekoBox / Nekoray");
                push_target(&mut vpn_targets, "NekoBox / Nekoray", pid, svc_hint, orig);
            }
            "mihomo.exe" | "clash.exe" | "clash-verge.exe" | "flclash.exe" | "mihomo" => {
                push_unique(&mut vpn, "Clash / Mihomo");
                push_target(&mut vpn_targets, "Clash / Mihomo", pid, svc_hint, orig);
            }
            "happ.exe" | "karing.exe" => {
                push_unique(&mut vpn, "Happ / Karing");
                push_target(&mut vpn_targets, "Happ / Karing", pid, svc_hint, orig);
            }
            "adguardvpn.exe" | "adguardvpnsvc.exe" => {
                push_unique(&mut vpn, "AdGuard VPN");
                push_target(&mut vpn_targets, "AdGuard VPN", pid, svc_hint, orig);
            }
            "nordvpn-service.exe" | "nordlynx.exe" => {
                push_unique(&mut vpn, "NordVPN");
                push_target(&mut vpn_targets, "NordVPN", pid, svc_hint, orig);
            }
            "protonvpnservice.exe" | "protonvpn.wireguardservice.exe" => {
                push_unique(&mut vpn, "Proton VPN");
                push_target(&mut vpn_targets, "Proton VPN", pid, svc_hint, orig);
            }
            "mullvad-daemon.exe" | "mullvad-daemon" => {
                push_unique(&mut vpn, "Mullvad VPN");
                push_target(&mut vpn_targets, "Mullvad VPN", pid, svc_hint, orig);
            }
            "windscribeservice.exe" => {
                push_unique(&mut vpn, "Windscribe");
                push_target(&mut vpn_targets, "Windscribe", pid, svc_hint, orig);
            }
            "expressvpnd.exe" => {
                push_unique(&mut vpn, "ExpressVPN");
                push_target(&mut vpn_targets, "ExpressVPN", pid, svc_hint, orig);
            }
            "outline.exe" | "outlineclient.exe" => {
                push_unique(&mut vpn, "Outline VPN");
                push_target(&mut vpn_targets, "Outline VPN", pid, svc_hint, orig);
            }
            "psiphon3.exe" => {
                push_unique(&mut vpn, "Psiphon");
                push_target(&mut vpn_targets, "Psiphon", pid, svc_hint, orig);
            }
            "radminvpn.exe" | "rvpn.exe" => {
                push_unique(&mut vpn, "Radmin VPN");
                push_target(&mut vpn_targets, "Radmin VPN", pid, svc_hint, orig);
            }
            "tailscaled.exe" => {
                push_unique(&mut vpn, "Tailscale");
                push_target(&mut vpn_targets, "Tailscale", pid, svc_hint, orig);
            }
            "zerotier-one_x64.exe" => {
                push_unique(&mut vpn, "ZeroTier");
                push_target(&mut vpn_targets, "ZeroTier", pid, svc_hint, orig);
            }
            // Network accelerators / packet shapers that break WinDivert desync
            "killernetworkservice.exe"
            | "killeranalyticsservice.exe"
            | "xtendutilityservice.exe"
            | "kndbwm.exe"
            | "kapsservice.exe"
            | "killernetworkmanager.exe"
            | "killercontrolcenter.exe"
            | "rivetdynamicbandwidthmanagement.exe" => {
                push_unique(&mut accelerators, "Killer Network");
                push_target(&mut accelerator_targets, "Killer Network", pid, svc_hint, orig);
            }
            "gamefirstservice.exe"
            | "gamefirst.exe"
            | "gamefirst_v.exe"
            | "gamefirst_vi.exe"
            | "gamefirst_vii.exe"
            | "gamefirst_viii.exe" => {
                push_unique(&mut accelerators, "ASUS GameFirst");
                push_target(&mut accelerator_targets, "ASUS GameFirst", pid, svc_hint, orig);
            }
            "spd.exe" | "cfosspeed.exe" | "lanmanager.exe" | "cfos.exe" => {
                push_unique(&mut accelerators, "cFosSpeed / LAN Manager");
                push_target(&mut accelerator_targets, "cFosSpeed / LAN Manager", pid, svc_hint, orig);
            }
            "smartbyteservice.exe" | "smartbytenetworkservice.exe" => {
                push_unique(&mut accelerators, "SmartByte");
                push_target(&mut accelerator_targets, "SmartByte", pid, svc_hint, orig);
            }
            "nlsvc.exe" => {
                push_unique(&mut accelerators, "NetLimiter");
                push_target(&mut accelerator_targets, "NetLimiter", pid, svc_hint, orig);
            }
            _ => {}
        }
    }

    let winws_count = winws_procs.len();
    if (!zapret_active && winws_count > 0) || winws_count > 1 {
        push_unique(&mut dpi, &format!("Zapret / winws ({winws_count})"));
        for (orig, pid) in winws_procs {
            if !is_own(pid) {
                push_target(&mut dpi_targets, "Zapret / winws", pid, None, &orig);
            }
        }
    }
    let nfqws_count = nfqws_procs.len();
    if (!zapret_active && nfqws_count > 0) || nfqws_count > 1 {
        push_unique(&mut dpi, &format!("Zapret / nfqws ({nfqws_count})"));
        for (orig, pid) in nfqws_procs {
            if !is_own(pid) {
                push_target(&mut dpi_targets, "Zapret / nfqws", pid, None, &orig);
            }
        }
    }
    // A runtime kind or a process count is not evidence that a specific
    // process belongs to ZHub. Only its currently held live-child PID is.
    for (orig, pid) in singbox_procs {
        if !is_own(pid) {
            push_unique(&mut vpn, "sing-box");
            push_target(&mut vpn_targets, "sing-box", pid, None, &orig);
        }
    }
    let openvpn_count = openvpn_procs.len();
    if (zhub_vpn_runtime != Some("openvpn") && openvpn_count > 0) || openvpn_count > 1 {
        push_unique(&mut vpn, "OpenVPN");
        for (orig, pid) in openvpn_procs {
            if !is_own(pid) {
                push_target(&mut vpn_targets, "OpenVPN", pid, None, &orig);
            }
        }
    }
    let amneziawg_count = amneziawg_procs.len();
    if (zhub_vpn_runtime != Some("amneziawg") && amneziawg_count > 0) || amneziawg_count > 1 {
        push_unique(&mut vpn, "AmneziaWG");
        for (orig, pid) in amneziawg_procs {
            if !is_own(pid) {
                push_target(&mut vpn_targets, "AmneziaWG", pid, None, &orig);
            }
        }
    }

    ProcessConflicts {
        dpi,
        vpn,
        accelerators,
        drivers,
        stuck_zhub_count,
        dpi_targets,
        vpn_targets,
        accelerator_targets,
        driver_targets,
        stuck_zhub_targets,
    }
}

fn detect_conflicting_processes(
    zapret_active: bool,
    zhub_vpn_runtime: Option<&str>,
    own_pids: &[u32],
) -> ZhubResult<ProcessConflicts> {
    let mut procs: Vec<(String, Option<u32>)> = Vec::new();
    #[cfg(windows)]
    {
        let tasklist = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("tasklist.exe"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\tasklist.exe"));
        let out = Command::new(tasklist)
            .args(["/FO", "CSV", "/NH"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output().map_err(|_| ZhubError::Platform("Unable to query processes".into()))?;
        if !out.status.success() {
            return Err(ZhubError::Platform("Process query did not succeed".into()));
        }
        {
            for line in String::from_utf8_lossy(&out.stdout).lines() {
                let mut cols = line.split(',');
                let name = cols.next().unwrap_or("").trim().trim_matches('"');
                let pid = cols
                    .next()
                    .unwrap_or("")
                    .trim()
                    .trim_matches('"')
                    .parse::<u32>()
                    .ok();
                if !name.is_empty() {
                    procs.push((name.to_string(), pid));
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        let entries = fs::read_dir("/proc").map_err(|_| ZhubError::Platform("Unable to query processes".into()))?;
        {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                let Ok(pid) = name_str.parse::<u32>() else {
                    continue;
                };
                if let Ok(comm) = fs::read_to_string(entry.path().join("comm")) {
                    let c = comm.trim();
                    if !c.is_empty() {
                        procs.push((c.to_string(), Some(pid)));
                    }
                }
            }
        }
    }
    if !procs.iter().any(|(_, pid)| pid.is_some()) {
        return Err(ZhubError::Platform("Process snapshot unavailable".into()));
    }
    Ok(classify_process_conflicts(&procs, zapret_active, zhub_vpn_runtime, own_pids))
}

#[cfg(windows)]
fn detect_conflicting_windows_services() -> (
    Vec<(String, String)>,
    Vec<(String, String)>,
    Vec<(String, String)>,
) {
    let mut dpi: Vec<(String, String)> = Vec::new();
    let mut vpn: Vec<(String, String)> = Vec::new();
    let mut accel: Vec<(String, String)> = Vec::new();
    let push_unique = |list: &mut Vec<(String, String)>, label: &str, svc: &str| {
        if !list.iter().any(|(_, s)| s.eq_ignore_ascii_case(svc)) {
            list.push((label.to_string(), svc.to_string()));
        }
    };
    let sc = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("sc.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\sc.exe"));
    if let Ok(out) = Command::new(sc)
        .args(["query", "state=", "active"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    {
        for line in decode_windows_oem(&out.stdout).lines() {
            let trimmed = line.trim();
            let Some(rest) = trimmed
                .strip_prefix("SERVICE_NAME:")
                .or_else(|| trimmed.strip_prefix("ИМЯ_СЛУЖБЫ:"))
            else {
                continue;
            };
            let svc = rest.trim();
            let lower = svc.to_ascii_lowercase();
            // ZHub runs winws/winws2 as child processes, never as Windows services.
            if matches!(
                lower.as_str(),
                "zapret" | "zapret1" | "zapret2" | "winws" | "winws1" | "winws2"
            ) {
                push_unique(&mut dpi, "Zapret service", svc);
            } else if matches!(lower.as_str(), "goodbyedpi" | "byedpi") {
                push_unique(&mut dpi, "GoodbyeDPI / ByeDPI", svc);
            } else if lower.starts_with("amneziawgtunnel$") && lower != "amneziawgtunnel$zhub-awg" {
                push_unique(&mut vpn, "AmneziaWG Tunnel Service", svc);
            } else if lower.starts_with("wireguardtunnel$") || lower == "wireguardmanager" {
                push_unique(&mut vpn, "WireGuard Tunnel Service", svc);
            } else if matches!(
                lower.as_str(),
                "cloudflarewarp"
                    | "amneziavpn-service"
                    | "openvpnservice"
                    | "openvpnserviceinteractive"
                    | "nordvpn-service"
                    | "protonvpnservice"
                    | "mullvad-daemon"
                    | "windscribeservice"
                    | "radminvpn"
                    | "tailscale"
                    | "zerotieroneservice"
            ) {
                push_unique(&mut vpn, svc, svc);
            } else if matches!(
                lower.as_str(),
                "killernetworkservice"
                    | "killer network service"
                    | "kndbwm"
                    | "kapsservice"
                    | "killer analytics service"
                    | "xtendutilityservice"
            ) {
                push_unique(&mut accel, "Killer Network", svc);
            } else if lower == "cfosspeeds" {
                push_unique(&mut accel, "cFosSpeed / LAN Manager", svc);
            } else if lower == "gamefirstservice" {
                push_unique(&mut accel, "ASUS GameFirst", svc);
            } else if lower == "smartbyte network service" {
                push_unique(&mut accel, "SmartByte", svc);
            } else if lower == "nlsvc" {
                push_unique(&mut accel, "NetLimiter", svc);
            }
        }
    }
    (dpi, vpn, accel)
}

pub fn stop_conflict_target(target: &crate::types::ConflictTarget) -> ZhubResult<()> {
    if target.pid == Some(std::process::id()) {
        return Err(ZhubError::validation(
            "conflict",
            "Refusing to terminate the active ZHub process",
        ));
    }
    #[cfg(windows)]
    {
        let mut last_err: Option<String> = None;
        let mut stopped_any = false;
        if let Some(svc) = target.service.as_deref().filter(|s| !s.trim().is_empty()) {
            let sc = std::env::var_os("SystemRoot")
                .map(|root| PathBuf::from(root).join("System32").join("sc.exe"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\sc.exe"));
            match Command::new(&sc)
                .args(["stop", svc])
                .stdin(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
            {
                Ok(out) => {
                    if out.status.success() {
                        stopped_any = true;
                    } else {
                        let detail = format!(
                            "{} {}",
                            decode_windows_oem(&out.stdout).trim(),
                            decode_windows_oem(&out.stderr).trim()
                        )
                        .trim()
                        .to_string();
                        if !detail.is_empty() {
                            last_err = Some(format!("sc stop {svc}: {detail}"));
                        }
                    }
                }
                Err(e) => {
                    last_err = Some(format!("sc stop {svc}: {e}"));
                }
            }
            if svc.eq_ignore_ascii_case("WinDivert14") || svc.eq_ignore_ascii_case("WinDivert") {
                let _ = Command::new(&sc)
                    .args(["delete", svc])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .creation_flags(CREATE_NO_WINDOW)
                    .output();
            }
            if target.pid.is_some() {
                std::thread::sleep(Duration::from_millis(400));
            }
        }
        if let Some(pid) = target.pid {
            let taskkill = std::env::var_os("SystemRoot")
                .map(|root| PathBuf::from(root).join("System32").join("taskkill.exe"))
                .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\taskkill.exe"));
            let out = Command::new(taskkill)
                .args(["/F", "/PID", &pid.to_string()])
                .stdin(Stdio::null())
                .creation_flags(CREATE_NO_WINDOW)
                .output()
                .map_err(|e| ZhubError::Platform(format!("taskkill failed: {e}")))?;
            if out.status.success() {
                return Ok(());
            }
            // Exit code 128 means process already exited (e.g., stopped via sc stop).
            if out.status.code() == Some(128) || stopped_any {
                return Ok(());
            }
            let detail = format!(
                "{} {}",
                decode_windows_oem(&out.stdout).trim(),
                decode_windows_oem(&out.stderr).trim()
            )
            .trim()
            .to_string();
            return Err(ZhubError::Platform(if detail.is_empty() {
                format!("Failed to stop PID {pid}. Try running ZHub as Administrator.")
            } else {
                format!("Failed to stop PID {pid}: {detail}")
            }));
        }
        if !stopped_any {
            if let Some(err) = last_err {
                return Err(ZhubError::Platform(err));
            }
        }
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    {
        if let Some(pid) = target.pid {
            let _ = Command::new("kill")
                .args(["-TERM", &pid.to_string()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
            std::thread::sleep(Duration::from_millis(250));
            if Path::new(&format!("/proc/{pid}")).exists() {
                let status = Command::new("kill")
                    .args(["-KILL", &pid.to_string()])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .map_err(|e| ZhubError::Platform(format!("kill failed: {e}")))?;
                if !status.success() && Path::new(&format!("/proc/{pid}")).exists() {
                    return Err(ZhubError::Platform(format!("Failed to stop PID {pid}")));
                }
            }
        }
        Ok(())
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    Ok(())
}

#[cfg(windows)]
fn detect_windows_system_proxy() -> Option<String> {
    let reg = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("reg.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\reg.exe"));
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let enable_out = Command::new(&reg)
        .args(["query", key, "/v", "ProxyEnable"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let enable_text = String::from_utf8_lossy(&enable_out.stdout);
    let enabled = enable_text
        .lines()
        .any(|l| l.contains("ProxyEnable") && l.contains("0x1"));
    if !enabled {
        return None;
    }
    let srv_out = Command::new(&reg)
        .args(["query", key, "/v", "ProxyServer"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let srv_text = String::from_utf8_lossy(&srv_out.stdout);
    srv_text
        .lines()
        .find(|l| l.contains("ProxyServer"))
        .and_then(|l| l.split_whitespace().last())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(test)]
mod conflict_detection_tests {
    use super::{
        classify_process_conflicts, normalize_windows_driver_path, should_retry_winws_start,
        windivert_error_hint, windivert_reset_reason,
    };
    use std::path::Path;

    #[test]
    fn detects_third_party_vpn_and_dpi_without_flagging_zhub_owned_processes() {
        let procs = vec![
            ("amneziawg.exe".to_string(), Some(101)),
            ("warp-svc.exe".to_string(), Some(102)),
            ("goodbyedpi.exe".to_string(), Some(103)),
            ("v2rayn.exe".to_string(), Some(104)),
            ("hiddify.exe".to_string(), Some(105)),
            ("winws2.exe".to_string(), Some(106)),
            ("KillerNetworkService.exe".to_string(), Some(107)),
            ("spd.exe".to_string(), Some(108)),
            ("faceitservice.exe".to_string(), Some(109)),
            ("faceitclient.exe".to_string(), Some(110)),
            ("vgc.exe".to_string(), Some(111)),
            ("vgtray.exe".to_string(), Some(112)),
            ("BEService.exe".to_string(), Some(113)),
            ("EasyAntiCheat.exe".to_string(), Some(114)),
            ("zhub.exe".to_string(), Some(200)),
            ("zhub.exe".to_string(), Some(201)),
        ];
        let res = classify_process_conflicts(&procs, false, None, &[200]);
        assert!(res.dpi.contains(&"GoodbyeDPI".to_string()));
        assert!(res.dpi.contains(&"Zapret / winws (1)".to_string()));
        assert!(res.vpn.contains(&"AmneziaWG".to_string()));
        assert!(res.vpn.contains(&"Cloudflare WARP".to_string()));
        assert!(res.vpn.contains(&"v2rayN / Xray".to_string()));
        assert!(res.vpn.contains(&"Hiddify".to_string()));
        assert!(res.accelerators.contains(&"Killer Network".to_string()));
        assert!(res.accelerators.contains(&"cFosSpeed / LAN Manager".to_string()));
        // Anti-cheats must NEVER be reported as conflicts.
        assert!(res.drivers.is_empty(), "unexpected driver/anticheat conflict: {:?}", res.drivers);
        assert!(res.driver_targets.is_empty());
        assert_eq!(res.stuck_zhub_count, 2);
        // Only the foreign ZHub PID (201) may appear in stuck_zhub_targets, never own PID (200).
        assert_eq!(res.stuck_zhub_targets.len(), 1);
        assert_eq!(res.stuck_zhub_targets[0].pid, Some(201));
        assert!(res.vpn_targets.iter().any(|t| t.pid == Some(102) && t.service.as_deref() == Some("CloudflareWARP")));
        assert!(res.dpi_targets.iter().any(|t| t.pid == Some(103)));

        // ZHub's own running processes must NOT produce false positives.
        let owned = vec![
            ("winws2.exe".to_string(), Some(301)),
            ("sing-box.exe".to_string(), Some(302)),
            ("zhub.exe".to_string(), Some(300)),
        ];
        let ok = classify_process_conflicts(&owned, true, Some("sing-box"), &[300, 301, 302]);
        assert!(ok.dpi.is_empty(), "unexpected DPI conflict: {:?}", ok.dpi);
        assert!(ok.vpn.is_empty(), "unexpected VPN conflict: {:?}", ok.vpn);
        assert_eq!(ok.stuck_zhub_count, 1);
        assert!(ok.stuck_zhub_targets.is_empty());

        // Duplicate sing-box or winws2 MUST still be flagged (without own PIDs in targets).
        let dup = vec![
            ("winws2.exe".to_string(), Some(401)),
            ("winws.exe".to_string(), Some(402)),
            ("sing-box.exe".to_string(), Some(403)),
            ("sing-box.exe".to_string(), Some(404)),
        ];
        let dup_res = classify_process_conflicts(&dup, true, Some("sing-box"), &[401, 403]);
        assert_eq!(dup_res.dpi, vec!["Zapret / winws (2)"]);
        assert_eq!(dup_res.vpn, vec!["sing-box"]);
        assert_eq!(dup_res.dpi_targets.len(), 1);
        assert_eq!(dup_res.dpi_targets[0].pid, Some(402));
        assert_eq!(dup_res.vpn_targets.len(), 1);
        assert_eq!(dup_res.vpn_targets[0].pid, Some(404));

        // Native OpenVPN / AmneziaWG owned by ZHub must not trigger false positive.
        let o = classify_process_conflicts(&[("openvpn.exe".to_string(), Some(501))], false, Some("openvpn"), &[501]);
        assert!(o.dpi.is_empty() && o.vpn.is_empty());
        let a = classify_process_conflicts(&[("amneziawg.exe".to_string(), Some(502))], false, Some("amneziawg"), &[502]);
        assert!(a.dpi.is_empty() && a.vpn.is_empty());
    }

    #[test]
    fn singbox_conflicts_depend_on_verified_live_owner_not_runtime_name() {
        let own = vec![("sing-box.exe".to_string(), Some(300))];
        let foreign = vec![("sing-box.exe".to_string(), Some(301))];
        let unknown = vec![("sing-box.exe".to_string(), None)];
        let mixed = [own.clone(), foreign.clone()].concat();
        for runtime in [None, Some("sing-box")] {
            let owned = classify_process_conflicts(&own, false, runtime, &[300]);
            assert!(owned.vpn.is_empty() && owned.vpn_targets.is_empty(),
                "a verified own child is not a conflict even before runtime state commits");
            let unowned = classify_process_conflicts(&foreign, false, runtime, &[300]);
            assert_eq!(unowned.vpn, vec!["sing-box"]);
            assert_eq!(unowned.vpn_targets[0].pid, Some(301));
            let unverified = classify_process_conflicts(&unknown, false, runtime, &[300]);
            assert_eq!(unverified.vpn, vec!["sing-box"]);
            let both = classify_process_conflicts(&mixed, false, runtime, &[300]);
            assert_eq!(both.vpn_targets.len(), 1);
            assert_eq!(both.vpn_targets[0].pid, Some(301));
        }
    }

    #[test]
    fn windivert_path_normalization_and_reset_decisions_work() {
        let expected = Path::new(r"C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys");
        assert_eq!(
            normalize_windows_driver_path(r"\??\C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys"),
            normalize_windows_driver_path(&expected.to_string_lossy())
        );
        assert_eq!(windivert_reset_reason(false, 0, None, expected, false), None);
        assert_eq!(
            windivert_reset_reason(true, 3, Some(r"C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys"), expected, true),
            Some("stuck in STOP_PENDING")
        );
        assert_eq!(
            windivert_reset_reason(true, 1, Some(r"C:\Old\WinDivert64.sys"), expected, false),
            Some("driver binary missing on disk")
        );
        assert_eq!(
            windivert_reset_reason(true, 1, Some(r"C:\Other\WinDivert64.sys"), expected, true),
            Some("points to another WinDivert64.sys")
        );
        // Healthy service matching expected path must not be reset.
        assert_eq!(
            windivert_reset_reason(
                true,
                4,
                Some(r"\??\C:\Users\Test\AppData\Local\Programs\ZHub\data\zapret2\WinDivert64.sys"),
                expected,
                true,
            ),
            None
        );

        assert!(should_retry_winws_start(Some(3), "", false));
        assert!(should_retry_winws_start(Some(1), "The system cannot find the path specified.", false));
        assert!(!should_retry_winws_start(Some(3), "", true));
        assert!(windivert_error_hint(Some(577), "").is_some());
        assert!(windivert_error_hint(Some(3), "").is_some());
        assert!(windivert_error_hint(Some(1062), "").is_some());
    }
}

fn detect_system_doh_dot() -> bool {
    #[cfg(windows)]
    {
        use winreg::enums::HKEY_LOCAL_MACHINE;
        use winreg::RegKey;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(key) = hklm.open_subkey(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters") {
            if let Ok(val) = key.get_value::<u32, _>("EnableAutoDoh") {
                return val > 0;
            }
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        fs::read_to_string("/etc/systemd/resolved.conf")
            .map(|txt| {
                txt.lines().any(|l| {
                    let t = l.trim();
                    !t.starts_with('#')
                        && t.replace(' ', "")
                            .eq_ignore_ascii_case("DNSOverTLS=yes")
                })
            })
            .unwrap_or(false)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        false
    }
}

/// Parses ICMP ping RTT (ms) from Windows (EN/RU/localized, IPv4 & IPv6) or Linux `ping` output.
/// Rejects unreachable/timeout lines and summary stats lines.
pub fn parse_icmp_ping_ms(output: &str) -> Option<u32> {
    let re = regex::Regex::new(r"(?i)(?:time|время|zeit|temps)\s*([=<])\s*(\d+(?:\.\d+)?)\s*(?:ms|мс)").ok()?;
    for line in output.lines() {
        let low = line.to_ascii_lowercase();
        let line_low = line.to_lowercase();
        if low.contains("unreachable")
            || low.contains("timed out")
            || low.contains("general failure")
            || low.contains("minimum")
            || low.contains("maximum")
            || low.contains("average")
            || low.contains("rtt min/avg")
            || line_low.contains("недоступен")
            || line_low.contains("превышен")
            || line_low.contains("минимум")
            || line_low.contains("максимум")
            || line_low.contains("среднее")
        {
            continue;
        }
        let Some(caps) = re.captures(line) else {
            continue;
        };
        let cmp = caps.get(1)?.as_str();
        if cmp == "<" {
            return Some(1);
        }
        let num: f64 = caps.get(2)?.as_str().parse().ok()?;
        return Some((num.round() as u32).max(1));
    }
    None
}

// Use IP Helper for IPv4: localized ping.exe output often uses an OEM codepage.
#[cfg(windows)]
fn windows_echo(ip: std::net::Ipv4Addr, timeout_ms: u32) -> Result<u32, String> {
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE,
        NetworkManagement::IpHelper::{IcmpCreateFile, IcmpSendEcho, IcmpCloseHandle, ICMP_ECHO_REPLY}};
    let addr = u32::from_ne_bytes(ip.octets());
    let payload = [0x5au8; 32];
    // Naturally aligned storage for the reply header, payload and ICMP error data.
    let mut buffer = [0usize; 64];
    // SAFETY: the synchronous call borrows both buffers only for the duration
    // of the call. Inspect the first reply only when the API reports one.
    unsafe {
        let handle = IcmpCreateFile();
        if handle == INVALID_HANDLE_VALUE { return Err(std::io::Error::last_os_error().to_string()); }
        let count = IcmpSendEcho(handle, addr, payload.as_ptr().cast(), payload.len() as u16,
            std::ptr::null(), buffer.as_mut_ptr().cast(), std::mem::size_of_val(&buffer) as u32, timeout_ms);
        let error = std::io::Error::last_os_error();
        IcmpCloseHandle(handle);
        if count == 0 { return Err(format!("ICMP {ip}: {error}")); }
        let reply = &*buffer.as_ptr().cast::<ICMP_ECHO_REPLY>();
        if reply.Status != 0 || reply.Address != addr {
            return Err(format!("ICMP {ip}: status {}", reply.Status));
        }
        Ok(reply.RoundTripTime)
    }
}

/// Sends a single ICMP echo request to a validated `IpAddr` and returns the measured RTT in ms.
pub async fn icmp_ping_ip(ip: std::net::IpAddr, timeout_ms: u32) -> Result<u32, String> {
    #[cfg(windows)]
    if let std::net::IpAddr::V4(addr) = ip {
        return tokio::task::spawn_blocking(move || windows_echo(addr, timeout_ms))
            .await.map_err(|e| e.to_string())?;
    }
    let ip_str = ip.to_string();
    let wall_timeout = Duration::from_millis(timeout_ms as u64 + 1500);

    #[cfg(windows)]
    let out = {
        let ping_exe = std::env::var_os("SystemRoot")
            .map(|root| PathBuf::from(root).join("System32").join("PING.EXE"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\PING.EXE"));
        let mut cmd = tokio::process::Command::new(ping_exe);
        cmd.args([
            "-n",
            "1",
            "-w",
            &timeout_ms.to_string(),
            if ip.is_ipv6() { "-6" } else { "-4" },
            &ip_str,
        ]);
        cmd.kill_on_drop(true);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        tokio::time::timeout(wall_timeout, cmd.output())
            .await
            .map_err(|_| format!("ICMP timeout after {}ms", timeout_ms))?
            .map_err(|e| format!("failed to run ping: {e}"))?
    };

    #[cfg(not(windows))]
    let out = {
        let secs = timeout_ms.div_ceil(1000).max(1);
        let mut cmd = tokio::process::Command::new("ping");
        cmd.env("LC_ALL", "C").args([
            "-c",
            "1",
            "-W",
            &secs.to_string(),
            if ip.is_ipv6() { "-6" } else { "-4" },
            &ip_str,
        ]);
        cmd.kill_on_drop(true);
        tokio::time::timeout(wall_timeout, cmd.output())
            .await
            .map_err(|_| format!("ICMP timeout after {}ms", timeout_ms))?
            .map_err(|e| format!("failed to run ping: {e}"))?
    };

    let stdout = String::from_utf8_lossy(&out.stdout);
    if out.status.success() {
        if let Some(ms) = parse_icmp_ping_ms(&stdout) {
            return Ok(ms);
        }
    }
    Err("ICMP timeout or unreachable".to_string())
}

#[cfg(test)]
mod process_detection_tests {
    use super::*;

    #[test]
    fn parse_icmp_ping_ms_handles_en_ru_linux_and_rejects_unreachable() {
        assert_eq!(
            parse_icmp_ping_ms("Reply from 162.159.192.1: bytes=32 time=37ms TTL=54"),
            Some(37)
        );
        assert_eq!(
            parse_icmp_ping_ms("Reply from 2606:4700::1: time=14ms"),
            Some(14)
        );
        assert_eq!(
            parse_icmp_ping_ms("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse_icmp_ping_ms("Ответ от 188.114.96.1: число байт=32 время=11мс TTL=54"),
            Some(11)
        );
        assert_eq!(
            parse_icmp_ping_ms("Ответ от 127.0.0.1: число байт=32 время<1мс TTL=128"),
            Some(1)
        );
        assert_eq!(
            parse_icmp_ping_ms("64 bytes from 188.114.96.1: icmp_seq=1 ttl=54 time=11.4 ms"),
            Some(11)
        );
        assert_eq!(
            parse_icmp_ping_ms("Minimum = 11ms, Maximum = 11ms, Average = 11ms"),
            None
        );
        assert_eq!(
            parse_icmp_ping_ms("Reply from 192.168.1.1: Destination host unreachable."),
            None
        );
    }

    #[test]
    fn parse_desktop_entry_exec_unwraps_game_wrappers() {
        let desktop = "[Desktop Entry]\nType=Application\nName=CS2\nExec=gamemoderun mangohud /usr/bin/cs2 -steam\n";
        assert_eq!(parse_desktop_entry_exec(desktop).as_deref(), Some("/usr/bin/cs2"));
    }

    #[cfg(windows)]
    #[test]
    fn pick_exe_handles_squirrel_unreal_and_multi_exe_layouts() {
        // 1. Squirrel layout (Update.exe + app-1.0.9178\Discord.exe)
        let dir1 = tempfile::tempdir().unwrap();
        fs::write(dir1.path().join("Update.exe"), b"x").unwrap();
        let app_sub = dir1.path().join("app-1.0.9178");
        fs::create_dir_all(&app_sub).unwrap();
        let discord_exe = app_sub.join("Discord.exe");
        fs::write(&discord_exe, b"xx").unwrap();
        let picked1 = pick_exe_from_install_location(&dir1.path().to_string_lossy(), "Discord");
        assert!(picked1.as_deref().unwrap_or("").ends_with("Discord.exe"));

        // 2. Unreal Engine layout (CrashReportClient.exe + PioneerGame\Binaries\Win64\PioneerGame-Win64-Shipping.exe)
        let dir2 = tempfile::tempdir().unwrap();
        fs::write(dir2.path().join("CrashReportClient.exe"), b"x").unwrap();
        let ue_dir = dir2.path().join("PioneerGame").join("Binaries").join("Win64");
        fs::create_dir_all(&ue_dir).unwrap();
        fs::write(ue_dir.join("PioneerGame-Win64-Shipping.exe"), vec![0u8; 2048]).unwrap();
        let picked2 = pick_exe_from_install_location(&dir2.path().to_string_lossy(), "ARC Raiders");
        assert!(picked2
            .as_deref()
            .unwrap_or("")
            .ends_with("PioneerGame-Win64-Shipping.exe"));

        // 3. Multi-exe layout (AppName.exe + AppNameHelper.exe + unins000.exe)
        let dir3 = tempfile::tempdir().unwrap();
        fs::write(dir3.path().join("unins000.exe"), b"x").unwrap();
        fs::write(dir3.path().join("AppNameHelper.exe"), b"x").unwrap();
        fs::write(dir3.path().join("AppName.exe"), vec![0u8; 2048]).unwrap();
        let picked3 = pick_exe_from_install_location(&dir3.path().to_string_lossy(), "AppName");
        assert!(picked3.as_deref().unwrap_or("").ends_with("AppName.exe"));
    }
}

#[cfg(test)]
mod verus_spots {
    use super::*;
    use vstd::pervasive::runtime_assert;
    use vstd::prelude::*;
    verus! {
    /// pdd_spot: healthy WinDivert service matching the expected path is never reset.
    #[test]
    fn spot_healthy_windivert_not_reset() {
        runtime_assert(windivert_reset_action(true, 4, true, true, true) == 0);
        runtime_assert(windivert_reset_action(false, 0, false, false, false) == 0);
        runtime_assert(windivert_reset_action(true, 3, true, true, true) == 1);
    }
    /// pdd_spot: WinDivert launch retry is strictly bounded to a single retry.
    #[test]
    fn spot_retry_bounded_to_once() {
        runtime_assert(is_windivert_retry_code(Some(3), false));
        runtime_assert(!is_windivert_retry_code(Some(3), true));
        runtime_assert(retry_winws2_start(Some(34), false));
        runtime_assert(!retry_winws2_start(Some(34), true));
    }
    /// pdd_refute: a second retry must never be allowed.
    #[cfg(pdd_refute = "second_retry_allowed")]
    #[test]
    fn refute_second_retry_allowed() {
        runtime_assert(is_windivert_retry_code(Some(3), true));
    }
    } // verus!
}
