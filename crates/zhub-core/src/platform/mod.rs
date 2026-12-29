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
                adopt_directory(&data, data.with_file_name("Programs").join("ZHub").join("data"))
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
pub(crate) fn wait_for_interface_removed(_: &str, _: Duration) {
    // Drop-path tests must not inspect the machine's network interfaces.
    TUN_RELEASE_WAIT_CALLS.with(|calls| calls.set(calls.get() + 1));
}

#[cfg(all(windows, test))]
pub(crate) fn remove_stale_tun_adapter(_: &str) {
    // Platform cleanup is covered by the real Windows integration path.  Unit
    // tests must not inspect or mutate the host's network adapters.
}

/// Wait for a Wintun interface alias (e.g. "zh-tun") to go Down AND for any
/// IPv4/IPv6 routes referencing its LUID to disappear after killing sing-box so
/// an immediate reconnect doesn't hit "interface already exists" or bind
/// `auto_detect_interface` to a dying tunnel adapter.
#[cfg(all(windows, not(test)))]
pub(crate) fn wait_for_interface_removed(alias_target: &str, max_wait: Duration) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIfTable2, GetIpForwardTable2, MIB_IF_TABLE2, MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};
    const IF_OPER_STATUS_UP: i32 = 1;
    const MEDIA_CONNECT_STATE_CONNECTED: i32 = 1;

    let mut tracked_luids: Vec<u64> = Vec::new();
    let mut inspect = || -> bool {
        let mut alive = false;
        unsafe {
            let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
            if GetIfTable2(&mut table) == 0 && !table.is_null() {
                let rows =
                    std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
                for r in rows {
                    let alias = String::from_utf16_lossy(&r.Alias);
                    if alias.trim_end_matches('\0').trim().eq_ignore_ascii_case(alias_target) {
                        let luid = r.InterfaceLuid.Value;
                        if luid != 0 && !tracked_luids.contains(&luid) {
                            tracked_luids.push(luid);
                        }
                        // Windows keeps the persistent sing-tun/Wintun miniport in GetIfTable2
                        // with OperStatus = Down (2) even after sing-box exits. Only treat it as
                        // active while its link is Up/Connected or routes remain attached.
                        if r.OperStatus == IF_OPER_STATUS_UP
                            || r.MediaConnectState == MEDIA_CONNECT_STATE_CONNECTED
                        {
                            alive = true;
                        }
                    }
                }
                FreeMibTable(table.cast());
            }
            if !alive && !tracked_luids.is_empty() {
                for family in [AF_INET, AF_INET6] {
                    let mut fwd: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
                    if GetIpForwardTable2(family, &mut fwd) == 0 && !fwd.is_null() {
                        let rows = std::slice::from_raw_parts(
                            (*fwd).Table.as_ptr(),
                            (*fwd).NumEntries as usize,
                        );
                        if rows.iter().any(|r| tracked_luids.contains(&r.InterfaceLuid.Value)) {
                            alive = true;
                        }
                        FreeMibTable(fwd.cast());
                    }
                }
            }
        }
        alive
    };

    if !inspect() {
        return;
    }
    let deadline = std::time::Instant::now() + max_wait;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        if !inspect() {
            // Give Wintun & Windows IP Helper a short grace window to finish
            // releasing kernel handles and default-route selection.
            std::thread::sleep(Duration::from_millis(80));
            return;
        }
    }
}

#[cfg(windows)]
pub(crate) fn is_stale_wintun_instance(alias: &str, alias_target: &str, pnp_id: &str) -> bool {
    let trimmed_pnp = pnp_id.trim();
    alias.trim().eq_ignore_ascii_case(alias_target)
        && trimmed_pnp.len() > 11
        && trimmed_pnp
            .get(..11)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("SWD\\Wintun\\"))
}

/// Remove a stale, down ZHub Wintun adapter after the owning sing-box process
/// has stopped. Wintun can leave a disconnected PnP device registered under
/// the `zh-tun` alias while its handle is gone, which makes the next sing-box
/// start fail with "Cannot create a file when that file already exists".
#[cfg(all(windows, not(test)))]
pub(crate) fn remove_stale_tun_adapter(alias_target: &str) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    const IF_OPER_STATUS_UP: i32 = 1;
    const MEDIA_CONNECT_STATE_CONNECTED: i32 = 1;
    const NET_CLASS_KEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}";

    let mut active = false;
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table) == 0 && !table.is_null() {
            let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
            for row in rows {
                let alias = String::from_utf16_lossy(&row.Alias);
                if alias.trim_end_matches('\0').trim().eq_ignore_ascii_case(alias_target)
                    && (row.OperStatus == IF_OPER_STATUS_UP
                        || row.MediaConnectState == MEDIA_CONNECT_STATE_CONNECTED)
                {
                    active = true;
                    break;
                }
            }
            FreeMibTable(table.cast());
        }
    }
    if active {
        return;
    }

    let mut stale_pnp_ids: Vec<String> = Vec::new();
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    if let Ok(net_class) = hklm.open_subkey_with_flags(NET_CLASS_KEY, KEY_READ) {
        for subkey_name in net_class.enum_keys().flatten() {
            let conn_path = format!("{subkey_name}\\Connection");
            let Ok(conn) = net_class.open_subkey_with_flags(&conn_path, KEY_READ) else {
                continue;
            };
            let Ok(name) = conn.get_value::<String, _>("Name") else {
                continue;
            };
            let Ok(pnp_id) = conn.get_value::<String, _>("PnPInstanceId") else {
                continue;
            };
            if is_stale_wintun_instance(&name, alias_target, &pnp_id) {
                let id = pnp_id.trim().to_string();
                if !stale_pnp_ids.iter().any(|existing| existing.eq_ignore_ascii_case(&id)) {
                    stale_pnp_ids.push(id);
                }
            }
        }
    }

    if stale_pnp_ids.is_empty() {
        return;
    }

    let pnputil = std::env::var_os("SystemRoot")
        .map(|root| PathBuf::from(root).join("System32").join("pnputil.exe"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\pnputil.exe"));

    let mut removed_any = false;
    for pnp_id in stale_pnp_ids {
        if let Ok(status) = Command::new(&pnputil)
            .args(["/remove-device", &pnp_id])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
        {
            if status.success() {
                removed_any = true;
            }
        }
    }

    if removed_any {
        std::thread::sleep(Duration::from_millis(150));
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
        Some(windows_loopback_interface_name())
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

#[cfg(windows)]
pub(super) fn enumerate_windows_processes() -> Option<Vec<(String, u32)>> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    struct SnapHandle(HANDLE);
    impl Drop for SnapHandle {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return None;
    }
    let _guard = SnapHandle(snap);

    let mut procs = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            if !name.is_empty() {
                procs.push((name, entry.th32ProcessID));
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    Some(procs)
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
        let my_pid = std::process::id();
        let entries: Vec<(u32, String, bool)> = enumerate_windows_processes()
            .unwrap_or_default()
            .into_iter()
            .filter(|(name, pid)| {
                Some(*pid) != exclude_pid && *pid != my_pid && is_zapret_process_name(name)
            })
            .map(|(name, pid)| (pid, name, false))
            .collect();
        foreign_zapret_processes_from_entries(
            entries
                .iter()
                .map(|(pid, name, zombie)| (*pid, name.as_str(), *zombie)),
            exclude_pid,
        )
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
        Err(ZhubError::ZapretConflict(zapret_conflict_message(&processes)))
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
#[path = "../awg_service_status.rs"]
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
        #[cfg(not(windows))]
        if self.awg_tunnel.is_some() {
            return !Path::new("/sys/class/net/zhub-awg").exists();
        }
        self.child.as_mut().is_some_and(|c| matches!(c.try_wait(), Ok(Some(_))))
    }
}

impl VpnProcessGuard {
    pub fn stop_awg(&mut self) -> ZhubResult<()> {
        let (Some(bin), Some(tunnel)) = (self.awg_binary.as_ref(), self.awg_tunnel.as_ref()) else {
            return Ok(());
        };
        #[cfg(windows)]
        let status = Command::new(bin)
            .args(["/uninstalltunnelservice", tunnel])
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        #[cfg(not(windows))]
        let status = Command::new(bin)
            .args(["down", tunnel])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();

        match status {
            Ok(st) if st.success() => {
                self.awg_binary = None;
                self.awg_tunnel = None;
                Ok(())
            }
            Ok(st) => Err(ZhubError::Platform(format!(
                "Failed to stop native AmneziaWG tunnel '{tunnel}' (exit code {:?})",
                st.code()
            ))),
            Err(err) => Err(ZhubError::Platform(format!(
                "Failed to stop native AmneziaWG tunnel '{tunnel}': {err}"
            ))),
        }
    }
}

impl Drop for VpnProcessGuard {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if self.job_handle != 0 {
                unsafe {
                    windows_sys::Win32::System::JobObjects::TerminateJobObject(
                        self.job_handle as windows_sys::Win32::Foundation::HANDLE,
                        1,
                    );
                }
            }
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
                wait_for_interface_removed("zh-tun", Duration::from_millis(3000));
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
    atomic_write_bytes_inner(path, bytes, mode, secret)
}

/// Revert completed writes if a later step fails. Only for manager-owned
/// regular files, with the caller holding the operation lock.
#[derive(Default)]
pub(crate) struct FileChanges(Vec<(PathBuf, Option<(Vec<u8>, u32)>)>);

impl FileChanges {
    pub(crate) fn apply<T>(operation: impl FnOnce(&mut Self) -> ZhubResult<T>) -> ZhubResult<T> {
        let mut files = Self::default();
        let result = operation(&mut files);
        files.finish(result)
    }

    pub(crate) fn finish<T>(self, result: ZhubResult<T>) -> ZhubResult<T> {
        let files = self;
        let error = match result {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        let mut failures = Vec::new();
        for (path, old) in files.0.into_iter().rev() {
            let result = match old {
                Some((bytes, mode)) => atomic_write_bytes_inner(&path, &bytes, mode, true),
                None => fs::remove_file(&path).map_err(ZhubError::from),
            };
            if let Err(e) = result {
                failures.push(format!("{}: {e}", path.display()));
            }
        }
        if failures.is_empty() {
            Err(error)
        } else {
            Err(ZhubError::Platform(format!("{error}; rollback failed: {}", failures.join(", "))))
        }
    }

    pub(crate) fn change(&mut self, path: &Path, write: impl FnOnce() -> ZhubResult<()>) -> ZhubResult<()> {
        let old = match fs::symlink_metadata(path) {
            Ok(meta) if meta.is_file() => {
                #[cfg(unix)]
                let mode = std::os::unix::fs::PermissionsExt::mode(&meta.permissions()) & 0o777;
                #[cfg(not(unix))]
                let mode = 0o644;
                Some((fs::read(path)?, mode))
            }
            Ok(_) => return Err(ZhubError::Platform(format!("Not a regular file: {}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        write()?;
        self.0.push((path.to_owned(), old));
        Ok(())
    }

    pub(crate) fn write(&mut self, path: &Path, bytes: &[u8]) -> ZhubResult<()> {
        self.change(path, || atomic_write_bytes(path, bytes, false))
    }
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


#[path = "../profile_preflight.rs"]
mod profile_preflight;
mod autostart;
mod detect;
mod process_launch;
mod apps_diag;
mod conflicts;

pub use autostart::*;
pub use detect::*;
pub use process_launch::*;
pub use apps_diag::*;
pub use conflicts::*;

#[cfg(test)]
mod tests;

#[cfg(all(test,windows))]
pub(crate) fn review_finished_child()->VpnProcessGuard {
    let mut child=std::process::Command::new("cmd.exe").args(["/d","/c","exit 0"]).spawn().unwrap();
    child.wait().unwrap();
    VpnProcessGuard {child:Some(child),job_handle:0,awg_binary:None,awg_tunnel:None}
}
