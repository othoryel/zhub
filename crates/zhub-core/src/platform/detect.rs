use super::*;

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111 != 0)
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

pub(super) fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file())
        .unwrap_or(false)
}

pub(super) fn is_nonempty_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| !m.file_type().is_symlink() && m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

pub(super) fn read_named_version_file(dir: &Path, filename: &str) -> Option<String> {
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

pub(super) fn read_version_file(dir: &Path) -> Option<String> {
    read_named_version_file(dir, "zapret_version.txt")
}

pub(super) fn read_zapret2_version_file(dir: &Path) -> Option<String> {
    read_named_version_file(dir, "zapret2_version.txt")
}

pub(super) fn check_lua_ready(paths: &AppPaths) -> (bool, Vec<String>) {
    check_lua_ready_with_system(paths, true)
}

pub(super) fn check_lua_ready_with_system(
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
pub(super) fn is_image_running(image_name: &str) -> bool {
    enumerate_windows_processes().is_some_and(|procs| {
        procs
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case(image_name))
    })
}

#[cfg(windows)]
#[allow(dead_code)]
pub(super) fn is_winws_running() -> bool {
    is_image_running("winws.exe")
}

#[cfg(windows)]
#[allow(dead_code)]
pub(super) fn is_winws2_running() -> bool {
    is_image_running("winws2.exe")
}

#[cfg(windows)]
pub(super) fn vendor_zapret_hint_dirs() -> Vec<PathBuf> {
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

pub(super) fn detect_zapret_install_for_engine_with_system(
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

pub(super) fn find_in_path(binary: &str) -> Option<PathBuf> {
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

fn parse_singbox_version_major_minor(version_output: &str) -> Option<(u32, u32)> {
    for line in version_output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("sing-box version ") {
            let ver_tok = rest.split_whitespace().next().unwrap_or("");
            let core = ver_tok.split('-').next().unwrap_or(ver_tok);
            let mut parts = core.split('.');
            let major = parts.next().and_then(|s| s.parse::<u32>().ok());
            let minor = parts.next().and_then(|s| s.parse::<u32>().ok());
            if let (Some(maj), Some(min)) = (major, minor) {
                return Some((maj, min));
            }
        }
    }
    None
}

pub fn parse_singbox_version_is_supported(version_output: &str) -> bool {
    parse_singbox_version_major_minor(version_output)
        .is_some_and(|(maj, min)| maj > 1 || (maj == 1 && min >= 12))
}

/// `local` DNS `prefer_go` (to bypass Linux systemd-resolved D-Bus) was added in sing-box 1.13.0.
pub fn parse_singbox_supports_local_prefer_go(version_output: &str) -> bool {
    parse_singbox_version_major_minor(version_output)
        .is_some_and(|(maj, min)| maj > 1 || (maj == 1 && min >= 13))
}

pub fn singbox_supports_local_prefer_go(bin: &Path) -> bool {
    type CacheKey = (PathBuf, u64, Option<std::time::SystemTime>);
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<CacheKey, bool>>> =
        std::sync::OnceLock::new();
    let meta = fs::metadata(bin).ok();
    let key = meta
        .as_ref()
        .map(|m| (bin.to_path_buf(), m.len(), m.modified().ok()));
    if let Some(ref k) = key {
        if let Ok(guard) = CACHE
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
        {
            if let Some(&cached) = guard.get(k) {
                return cached;
            }
        }
    }
    let mut cmd = Command::new(bin);
    cmd.arg("version").stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let supported = cmd
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_singbox_supports_local_prefer_go(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or(false);
    if let Some(k) = key {
        if let Ok(mut guard) = CACHE
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
        {
            guard.insert(k, supported);
        }
    }
    supported
}

pub fn parse_singbox_has_native_awg(version_output: &str) -> bool {
    version_output.contains("with_awg") || version_output.contains("-lx.")
}

type SingboxFeatureCache = std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<
    (PathBuf, u64, Option<std::time::SystemTime>), bool,
>>>;

pub fn singbox_supports_native_awg(bin: &Path) -> bool {
    static CACHE: SingboxFeatureCache = std::sync::OnceLock::new();
    singbox_feature(bin, &CACHE, "version", |bytes| {
        parse_singbox_has_native_awg(&String::from_utf8_lossy(bytes))
    })
}

// Older AWG forks reject unknown endpoint fields. Probe once per binary revision.
pub fn singbox_supports_warp_rekey(bin: &Path) -> bool {
    static CACHE: SingboxFeatureCache = std::sync::OnceLock::new();
    singbox_feature(bin, &CACHE, "schema", |bytes| {
        let Ok(schema) = serde_json::from_slice::<serde_json::Value>(bytes) else { return false };
        schema.pointer("/$defs/Endpoint/oneOf").and_then(|v| v.as_array())
            .is_some_and(|variants| variants.iter().any(|ep| {
                ep.pointer("/properties/rekey_timeout").is_some()
            }))
    })
}

fn singbox_feature(bin: &Path, cache: &SingboxFeatureCache, command: &str, inspect: fn(&[u8]) -> bool) -> bool {
    let meta = fs::metadata(bin).ok();
    let key = meta
        .as_ref()
        .map(|m| (bin.to_path_buf(), m.len(), m.modified().ok()));
    if let Some(ref k) = key {
        if let Ok(guard) = cache.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new())).lock() {
            if let Some(&cached) = guard.get(k) {
                return cached;
            }
        }
    }
    let mut cmd = Command::new(bin);
    cmd.arg(command).stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let supported = cmd
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| inspect(&out.stdout))
        .unwrap_or(false);
    if let Some(k) = key {
        if let Ok(mut guard) = cache.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new())).lock() {
            guard.insert(k, supported);
        }
    }
    supported
}

pub(super) fn system_singbox_is_supported(bin: &Path) -> bool {
    type CacheKey = (PathBuf, u64, Option<std::time::SystemTime>);
    static CACHE: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<CacheKey, bool>>> =
        std::sync::OnceLock::new();
    let meta = fs::metadata(bin).ok();
    let key = meta
        .as_ref()
        .map(|m| (bin.to_path_buf(), m.len(), m.modified().ok()));
    if let Some(ref k) = key {
        if let Ok(guard) = CACHE
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
        {
            if let Some(&cached) = guard.get(k) {
                return cached;
            }
        }
    }
    let mut cmd = Command::new(bin);
    cmd.arg("version").stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    let supported = cmd
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| parse_singbox_version_is_supported(&String::from_utf8_lossy(&out.stdout)))
        .unwrap_or(false);
    if let Some(k) = key {
        if let Ok(mut guard) = CACHE
            .get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
            .lock()
        {
            guard.insert(k, supported);
        }
    }
    supported
}

#[cfg(windows)]
pub(super) fn component_in(root: &Path, exe: &str) -> Option<PathBuf> {
    if !matches!(root.components().next(), Some(std::path::Component::Prefix(prefix))
        if matches!(prefix.kind(), std::path::Prefix::Disk(_))) || !root.is_absolute() {
        return None;
    }
    [root.join(exe), root.join("bin").join(exe)]
        .into_iter().find(|p| is_executable_file(p))
}

#[cfg(windows)]
pub(super) fn registered_icon_path(value: &str) -> Option<&Path> {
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
pub(super) fn windows_component(product: &str, exe: &str, service: &str) -> Option<PathBuf> {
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
pub(super) fn detect_component_by_binary_not_display_name() {
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("Custom VPN");
    fs::create_dir_all(custom.join("bin")).unwrap();
    fs::write(custom.join("awg.exe"), b"cli").unwrap();
    assert!(component_in(&custom, "amneziawg.exe").is_none());
    for name in ["amneziawg.exe", "sing-box.exe"] {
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
        if let Some(ext) = windows_component("sing-box", bin, "sing-box").or_else(|| find_in_path("sing-box")) {
            if system_singbox_is_supported(&ext) {
                return Some(ext);
            }
        }
        None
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

        // Prefer fixed root-owned system locations before ambient PATH.
        let mut system_candidates = Vec::new();
        for fixed in ["/usr/local/bin/sing-box", "/usr/bin/sing-box"] {
            let p = PathBuf::from(fixed);
            system_candidates.push(p);
        }
        if let Some(in_path) = find_in_path(bin) {
            if !system_candidates.iter().any(|existing| existing == &in_path) {
                system_candidates.push(in_path);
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
    let amneziawg_found = find_amneziawg(paths).is_some();
    let is_admin = is_elevated();
    let firewall_backend = crate::linux_fw::detect_firewall_backend();

    Capabilities {
        app_update_method: crate::app_update::local_install_method(),
        zapret: install.v2_installed || install.v1_installed,
        vpn: singbox_found || amneziawg_found,
        is_admin,
        daemon_connected: false,
        singbox_found,
        amneziawg_found,
        firewall_backend,
    }
}

