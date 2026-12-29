use super::*;

// Linux delivers PDEATHSIG when the spawning *thread* exits. Tokio retires idle
// blocking workers, so fork long-lived network children on a process-lifetime thread.
#[cfg(target_os = "linux")]
fn spawn_network_child(cmd: Command) -> std::io::Result<std::process::Child> {
    use std::io::{Error, Result};
    use std::process::Child;
    use std::sync::{mpsc, Mutex};

    type Request = (Command, mpsc::Sender<Result<Child>>);
    static LAUNCHER: Mutex<Option<mpsc::Sender<Request>>> = Mutex::new(None);
    let mut launcher = LAUNCHER.lock().map_err(|_| Error::other("VPN launcher poisoned"))?;
    if launcher.is_none() {
        let (tx, rx) = mpsc::channel::<Request>();
        std::thread::Builder::new().name("zhub-launcher".into()).spawn(move || {
            for (mut cmd, reply) in rx {
                apply_linux_pdeathsig(&mut cmd);
                if let Err(mpsc::SendError(Ok(mut child))) = reply.send(cmd.spawn()) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        })?;
        *launcher = Some(tx);
    }
    let (tx, rx) = mpsc::channel();
    launcher.as_ref().unwrap().send((cmd, tx)).map_err(|_| Error::other("launcher stopped"))?;
    drop(launcher);
    rx.recv().map_err(|_| Error::other("launcher stopped"))?
}

#[cfg(all(not(windows), not(target_os = "linux")))]
fn spawn_network_child(mut cmd: Command) -> std::io::Result<std::process::Child> {
    cmd.spawn()
}

#[cfg(all(test, target_os = "linux"))]
#[test]
fn vpn_child_survives_exit_of_request_thread() {
    let mut child = std::thread::spawn(|| {
        let mut cmd = Command::new("/bin/sleep");
        cmd.arg("30");
        spawn_network_child(cmd).unwrap()
    }).join().unwrap();
    std::thread::sleep(Duration::from_millis(250));
    let status = child.try_wait().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(status.is_none(), "VPN terminated with its caller: {status:?}");
}

#[cfg(windows)]
pub(super) fn create_kill_on_close_job() -> ZhubResult<isize> {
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
pub(super) fn scoped_winws_args(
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
pub(super) struct WindowsServiceInfo {
    pub(super) exists: bool,
    pub(super) state: u32,
    pub(super) binary_path: Option<String>,
}

#[cfg(any(windows, test))]
pub(super) fn normalize_windows_driver_path(raw: &str) -> String {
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
pub(super) fn windivert_reset_reason(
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
pub(super) fn should_retry_winws_start(code: Option<i32>, detail: &str, retried: bool) -> bool {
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
pub(super) fn windivert_error_hint(code: Option<i32>, detail: &str) -> Option<&'static str> {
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
pub(super) fn query_windows_service_info(name: &str) -> Option<WindowsServiceInfo> {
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
    let binary_path = if cfg_needed as usize >= std::mem::size_of::<QUERY_SERVICE_CONFIGW>()
        && cfg_needed <= 64 * 1024
    {
        let word_size = std::mem::size_of::<usize>();
        let mut buf = vec![0usize; (cfg_needed as usize).div_ceil(word_size)];
        let buf_bytes = (buf.len() * word_size) as u32;
        let ok_cfg = unsafe {
            QueryServiceConfigW(
                svc.0,
                buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(),
                buf_bytes,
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
pub(super) fn is_image_running_ci(target_exe: &str) -> bool {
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
pub(super) fn stop_and_delete_windows_service(name: &str) -> bool {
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
pub(super) fn ensure_bfe_service_running() -> ZhubResult<()> {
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
pub(super) fn prepare_windivert_service(expected_sys: &Path) -> ZhubResult<()> {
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
pub(super) fn ensure_windows_tcp_timestamps_enabled() {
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
            mark_windows_tcp_timestamps_enabled_in_cache();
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
        let mut child = spawn_network_child(cmd)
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
        let mut args = args;
        if super::read_zapret2_version_file(&paths.zapret2_dir)
            .or_else(|| super::read_zapret2_version_file(winws2_dir))
            .and_then(|v| semver::Version::parse(v.trim_start_matches('v')).ok())
            .is_some_and(|v| v >= semver::Version::new(1, 0, 9))
        {
            crate::game_fixes::prepend_exclusions(&mut args, game_settings)?;
        }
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
                    // STATUS_DLL_INIT_FAILED can occur during rapid launches, before
                    // WinDivert is opened. Do not touch the driver on this retry.
                    if !retried && status.code() == Some(0xc0000142u32 as i32) {
                        retried = true;
                        std::thread::sleep(Duration::from_millis(300));
                        continue 'launch;
                    }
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
        let mut child = spawn_network_child(cmd)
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

pub(super) fn strip_ansi_escapes(text: &str) -> String {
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
pub(super) fn open_child_log(path: &Path) -> (Stdio, Stdio, Option<&Path>) {
    match File::create(path) {
        Ok(file) => {
            let stderr = file.try_clone().map(Stdio::from).unwrap_or_else(|_| Stdio::null());
            (Stdio::from(file), stderr, Some(path))
        }
        Err(_) => (Stdio::null(), Stdio::null(), None),
    }
}

/// Only diagnostic suffixes are needed; a noisy child can produce an arbitrarily large log.
pub(crate) fn read_bounded_log_tail(path: &Path) -> std::io::Result<Vec<u8>> {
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
pub(super) fn winws_failure_detail(path: &Path) -> String {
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
pub(super) fn read_log_tail(log_path: &Path) -> String {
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
pub(super) fn awg_config_has_dns_directive(content: &str) -> bool {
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
pub(super) fn has_resolvconf() -> bool {
    for candidate in ["/usr/bin/resolvconf", "/sbin/resolvconf", "/usr/sbin/resolvconf"] {
        if is_executable_file(Path::new(candidate)) {
            return true;
        }
    }
    find_in_path("resolvconf").is_some()
}

#[cfg(not(windows))]
pub(super) fn find_ip_binary() -> PathBuf {
    for candidate in ["/usr/bin/ip", "/sbin/ip", "/usr/sbin/ip"] {
        let p = PathBuf::from(candidate);
        if is_executable_file(&p) {
            return p;
        }
    }
    find_in_path("ip").unwrap_or_else(|| PathBuf::from("ip"))
}

pub(super) fn run_native_awg_start(command: &mut Command, phase: &'static str) -> ZhubResult<()> {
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
        Ok(None)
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
                let sc_exe = std::env::var_os("SystemRoot")
                    .map(|r| PathBuf::from(r).join("System32").join("sc.exe"))
                    .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32\sc.exe"));
                let status = Command::new(sc_exe)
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

                const SAFE_UNIX_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
                let cfg_str = cfg_path.to_string_lossy().to_string();
                // Clean up any stale zhub-awg tunnel before bringing the interface up
                let _ = Command::new(&bin)
                    .env_clear()
                    .env("PATH", SAFE_UNIX_PATH)
                    .args(["down", &cfg_str])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
                let ip_bin = find_ip_binary();
                let _ = Command::new(ip_bin)
                    .env_clear()
                    .env("PATH", SAFE_UNIX_PATH)
                    .args(["link", "delete", "dev", "zhub-awg"])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();

                let mut up = Command::new(&bin);
                up.env_clear()
                    .env("PATH", SAFE_UNIX_PATH)
                    .args(["up", &cfg_str]);
                run_native_awg_start(&mut up, "AmneziaWG awg-quick up")?;
                return Ok(Some(VpnProcessGuard {
                    child: None,
                    awg_binary: Some(bin),
                    awg_tunnel: Some(cfg_str),
                }));
            }
        }

        let (bin_path, args, log_path, label) = {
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

            // Ensure no leftover zh-tun adapter or route is still tearing down
            // before spawning a new sing-box instance.
            super::wait_for_interface_removed("zh-tun", Duration::from_millis(2000));
            super::remove_stale_tun_adapter("zh-tun");

            cmd.creation_flags(CREATE_NO_WINDOW);
            let mut child = cmd.spawn().map_err(|e| {
                ZhubError::Platform(format!("failed to start {label}: {e}"))
            })?;
            let job = create_kill_on_close_job().map_err(|e| {
                let _ = child.kill();
                let _ = child.wait();
                ZhubError::Platform(format!("failed to create Job Object for {label}: {e}"))
            })?;
            let assigned = unsafe {
                AssignProcessToJobObject(job as HANDLE, child.as_raw_handle() as HANDLE)
            };
            if assigned == 0 {
                let err = std::io::Error::last_os_error();
                unsafe {
                    windows_sys::Win32::Foundation::CloseHandle(job as HANDLE);
                }
                let _ = child.kill();
                let _ = child.wait();
                return Err(ZhubError::Platform(format!(
                    "failed to assign {label} to Job Object: {err}"
                )));
            }
            std::thread::sleep(Duration::from_millis(250));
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
            let mut child = spawn_network_child(cmd).map_err(|e| {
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
    // Always consume the guard, even when native AWG cleanup reports an
    // error.  Dropping the guard is what terminates sing-box and releases its
    // Wintun adapter.  Returning early here used to leave the child and
    // `zh-tun` alive after a failed startup/rollback.
    let result = guard.as_mut().map_or(Ok(()), VpnProcessGuard::stop_awg);
    *guard = None;
    result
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
    FileChanges::apply(|files| write_hostlists_in(files, paths, custom_domains, exclude_domains))
}

pub(crate) fn write_hostlists_in(
    files: &mut FileChanges,
    paths: &AppPaths,
    custom_domains: &[String],
    exclude_domains: &[String],
) -> ZhubResult<()> {
    fs::create_dir_all(&paths.lists_dir)?;
    let custom_text = format_hostlist(custom_domains);
    let exclude_text = format_hostlist(exclude_domains);

    files.write(
        &paths.lists_dir.join("zapret-hosts-user.txt"),
        custom_text.as_bytes(),
    )?;
    files.write(
        &paths.lists_dir.join("zapret-hosts-user-exclude.txt"),
        exclude_text.as_bytes(),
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

