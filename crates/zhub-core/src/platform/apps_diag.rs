use super::*;

#[cfg(windows)]
pub(super) const SKIP_EXE_PREFIXES: &[&str] = &[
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
pub(super) const SKIP_EXE_SUBSTRINGS: &[&str] = &[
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
pub(super) fn is_helper_or_noise_exe(fname_lower: &str) -> bool {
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
pub(super) fn is_generic_display_icon_exe(fname_lower: &str, display_name_lower: &str) -> bool {
    if fname_lower == "steam.exe" && !display_name_lower.contains("steam") {
        return true;
    }
    if fname_lower == "explorer.exe" && !display_name_lower.contains("explorer") {
        return true;
    }
    matches!(fname_lower, "rundll32.exe" | "msiexec.exe" | "cmd.exe" | "powershell.exe")
}

#[cfg(windows)]
pub(super) fn is_system_or_root_dir(dir: &Path) -> bool {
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
pub(super) fn derive_display_name_from_exe_path(path: &Path) -> String {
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
pub(super) fn list_running_user_processes_win() -> Vec<(String, String)> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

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

    let Some(snapshot) = enumerate_windows_processes() else {
        return Vec::new();
    };
    let mut results = Vec::new();
    let mut seen_paths = HashSet::new();

    for (img, pid) in snapshot {
        let img = img.trim();
        let img_lower = img.to_ascii_lowercase();
        if img.is_empty()
            || SYSTEM_SKIP.contains(&img_lower.as_str())
            || is_helper_or_noise_exe(&img_lower)
        {
            continue;
        }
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
pub(super) fn expand_win_env_vars(input: &str) -> String {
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
pub(super) fn clean_win_exe_path(raw: &str) -> Option<String> {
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
pub(super) fn pick_exe_from_install_location(install_loc: &str, display_name: &str) -> Option<String> {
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
pub(super) fn list_running_user_processes_linux() -> Vec<(String, String)> {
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

pub(super) fn unwrap_desktop_exec_tokens(tokens: &[String]) -> Option<String> {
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

pub(super) fn tokenize_desktop_exec(exec_line: &str) -> Vec<String> {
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

        apps.sort_by_key(|a| a.name.to_lowercase());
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

                let is_script = resolved_path.as_deref().is_some_and(|p| {
                    use std::io::Read;
                    let mut magic = [0u8; 2];
                    fs::File::open(p)
                        .and_then(|mut f| f.read(&mut magic))
                        .is_ok_and(|n| n == 2 && &magic == b"#!")
                });
                let skip_generic = matches!(
                    bin_name.as_str(),
                    "" | "flatpak" | "snap" | "sh" | "bash" | "python" | "python3" | "electron"
                );
                let detected_process = !skip_generic && !is_script;
                let process = if detected_process {
                    bin_name
                } else {
                    String::new()
                };

                // Linux sing-box matches process_name case-sensitively, so deduplicate
                // detected processes by exact name and never let undetected .desktop
                // entries block a real running binary.
                if detected_process {
                    if !seen.insert(process.clone()) {
                        continue;
                    }
                } else if !seen.insert(format!("\0name:{}", name.to_ascii_lowercase())) {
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
            let proc_lower = proc_name.to_ascii_lowercase();
            let mut upgraded = false;
            for app in &mut apps {
                if !app.detected_process && app.name.to_ascii_lowercase() == proc_lower {
                    app.process = proc_name.clone();
                    app.path = full_path.clone();
                    app.detected_process = true;
                    app.source = "running".to_string();
                    seen.insert(proc_name.clone());
                    upgraded = true;
                    break;
                }
            }
            if upgraded {
                continue;
            }
            if seen.insert(proc_name.clone()) {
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

pub(super) fn detect_local_ip_and_ipv6() -> (String, bool) {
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
pub(super) fn detect_windows_dns_and_interface(local_ip: &str) -> (String, Vec<String>) {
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
pub(super) fn parse_resolv_conf_nameservers(content: &str) -> Vec<String> {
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
pub(super) fn detect_unix_dns_and_interface() -> (String, Vec<String>) {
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

