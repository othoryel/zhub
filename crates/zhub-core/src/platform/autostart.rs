use super::*;

#[allow(dead_code)]
pub(super) fn format_autostart_desktop_entry(exe_path: &str, minimized: bool) -> String {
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
pub(super) fn parse_autostart_desktop_entry(content: &str) -> (bool, bool) {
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
pub(super) fn autostart_config_home() -> ZhubResult<PathBuf> {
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
pub(super) fn linux_autostart_desktop_path() -> ZhubResult<PathBuf> {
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
pub(super) const AUTOSTART_BEGIN: &str = ">>> zhub autostart >>>";
#[cfg(not(windows))]
pub(super) const AUTOSTART_END: &str = "<<< zhub autostart <<<";
#[cfg(not(windows))]
pub(super) const AUTOSTART_SYSTEMD_UNIT: &str = "zhub-autostart.service";

#[cfg(not(windows))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct AutostartEnv {
    pub(super) config_home: PathBuf,
    pub(super) exe_path: PathBuf,
    pub(super) current_desktop: String,
    pub(super) session_desktop: String,
    pub(super) hyprland: bool,
    pub(super) sway: bool,
    pub(super) niri: bool,
    pub(super) graphical_session: bool,
}

#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AutostartKind {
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
pub(super) fn autostart_exe_path() -> ZhubResult<PathBuf> {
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
pub(super) fn systemd_graphical_session_active() -> bool {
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
pub(super) fn detect_autostart_env() -> ZhubResult<AutostartEnv> {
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
pub(super) fn autostart_kind(env: &AutostartEnv) -> AutostartKind {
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
pub(super) fn autostart_xdg_path(env: &AutostartEnv) -> PathBuf {
    env.config_home.join("autostart").join("zhub.desktop")
}

#[cfg(not(windows))]
pub(super) fn autostart_session_path(env: &AutostartEnv, kind: AutostartKind) -> Option<PathBuf> {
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
pub(super) fn systemd_unit_path(env: &AutostartEnv) -> PathBuf {
    env.config_home
        .join("systemd")
        .join("user")
        .join(AUTOSTART_SYSTEMD_UNIT)
}

#[cfg(not(windows))]
pub(super) fn systemd_wants_path(env: &AutostartEnv) -> PathBuf {
    env.config_home
        .join("systemd")
        .join("user")
        .join("graphical-session.target.wants")
        .join(AUTOSTART_SYSTEMD_UNIT)
}

#[cfg(not(windows))]
pub(super) fn comment_prefix(kind: AutostartKind) -> &'static str {
    match kind {
        AutostartKind::Ryoku => "--",
        AutostartKind::Niri => "//",
        _ => "#",
    }
}

#[cfg(not(windows))]
pub(super) fn read_autostart_file(path: &Path) -> ZhubResult<Option<String>> {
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
pub(super) fn validate_managed_block(content: &str, path: &Path) -> ZhubResult<()> {
    let begin_count = content.matches(AUTOSTART_BEGIN).count();
    let end_count = content.matches(AUTOSTART_END).count();
    if begin_count != end_count || begin_count > 1 {
        return Err(ZhubError::Platform(format!(
            "Malformed zhub autostart block in {}",
            path.display()
        )));
    }
    if begin_count == 1 {
        let begin_idx = content.find(AUTOSTART_BEGIN).unwrap_or(0);
        let end_idx = content.find(AUTOSTART_END).unwrap_or(0);
        if end_idx < begin_idx {
            return Err(ZhubError::Platform(format!(
                "Malformed zhub autostart block in {}",
                path.display()
            )));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub(super) fn read_managed_candidate(path: &Path) -> ZhubResult<Option<String>> {
    let content = read_autostart_file(path)?;
    if let Some(text) = &content {
        validate_managed_block(text, path)?;
    }
    Ok(content)
}

#[cfg(not(windows))]
pub(super) fn managed_block_range(content: &str, prefix: &str) -> Option<(usize, usize)> {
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
pub(super) fn upsert_managed_block(content: &str, prefix: &str, body: &str) -> String {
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
pub(super) fn remove_managed_block(content: &str, prefix: &str) -> String {
    match managed_block_range(content, prefix) {
        Some((start, end)) => format!("{}{}", &content[..start], &content[end..]),
        None => content.to_string(),
    }
}

#[cfg(not(windows))]
pub(super) fn shell_quote(value: &str) -> String {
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
pub(super) fn autostart_command(env: &AutostartEnv, minimized: bool) -> String {
    let mut command = shell_quote(&env.exe_path.to_string_lossy());
    if minimized {
        command.push_str(" --minimized");
    }
    command
}

#[cfg(not(windows))]
pub(super) fn lua_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('\"', "\\\""))
}

#[cfg(not(windows))]
pub(super) fn kdl_string(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('\"', "\\\""))
}

#[cfg(not(windows))]
pub(super) fn session_body(env: &AutostartEnv, kind: AutostartKind, minimized: bool) -> String {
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
pub(super) fn contains_manual_autostart(content: &str, kind: AutostartKind, exe: &str) -> bool {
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
pub(super) fn systemd_exec_start(env: &AutostartEnv, minimized: bool) -> String {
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
pub(super) fn systemd_unit_content(env: &AutostartEnv, minimized: bool) -> String {
    format!(
        "# Managed by zhub autostart\n[Unit]\nDescription=zhub autostart\nAfter=graphical-session.target\nPartOf=graphical-session.target\n\n[Service]\nType=simple\nExecStart={}\nRestart=no\n\n[Install]\nWantedBy=graphical-session.target\n",
        systemd_exec_start(env, minimized)
    )
}

#[cfg(not(windows))]
pub(super) fn validate_systemd_autostart(env: &AutostartEnv) -> ZhubResult<()> {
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
pub(super) fn write_systemd_autostart(env: &AutostartEnv, minimized: bool) -> ZhubResult<()> {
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
pub(super) fn remove_systemd_autostart(env: &AutostartEnv) -> ZhubResult<()> {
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
pub(super) fn systemd_autostart_present(env: &AutostartEnv) -> bool {
    systemd_unit_path(env).is_file()
        && fs::symlink_metadata(systemd_wants_path(env))
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
}

#[cfg(not(windows))]
pub(super) fn autostart_candidate_paths(env: &AutostartEnv) -> Vec<PathBuf> {
    vec![
        env.config_home.join("hypr").join("user.lua"),
        env.config_home.join("hypr").join("hyprland.conf"),
        env.config_home.join("sway").join("config"),
        env.config_home.join("niri").join("config.kdl"),
    ]
}

#[cfg(not(windows))]
pub(super) fn validate_managed_candidates(env: &AutostartEnv) -> ZhubResult<()> {
    for path in autostart_candidate_paths(env) {
        read_managed_candidate(&path)?;
    }
    validate_systemd_autostart(env)
}

#[cfg(not(windows))]
pub(super) fn validate_autostart_target(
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
fn write_session_config(path: &Path, expected: &str, updated: &str) -> ZhubResult<PathBuf> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::io::Write;
    let target = fs::canonicalize(path)?;
    let parent = target.parent().ok_or_else(|| ZhubError::Config("Missing config directory".into()))?;
    let uid = unsafe { libc::geteuid() };
    let dir = fs::metadata(parent)?;
    let file = fs::OpenOptions::new().read(true).write(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&target)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != uid || dir.uid() != uid || dir.mode() & 0o022 != 0
        || meta.mode() & 0o7000 != 0 || meta.mode() & 0o200 == 0 {
        return Err(ZhubError::Config("Cannot safely update session config permissions".into()));
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(updated.as_bytes())?;
    if tmp.as_file().metadata()?.gid() != meta.gid() {
        use std::os::fd::AsRawFd;
        if unsafe { libc::fchown(tmp.as_file().as_raw_fd(), uid, meta.gid()) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    tmp.as_file().set_permissions(fs::Permissions::from_mode(meta.mode() & 0o777))?;
    tmp.as_file().sync_all()?;
    let current = fs::symlink_metadata(&target)?;
    if current.dev() != meta.dev() || current.ino() != meta.ino() || current.mode() != meta.mode()
        || fs::canonicalize(path)? != target || fs::read(&target)? != expected.as_bytes() {
        return Err(ZhubError::Config("Session config changed while saving".into()));
    }
    tmp.persist(&target).map_err(|e| e.error)?;
    Ok(target)
}

#[cfg(all(test, unix))]
#[test]
fn session_config_keeps_private_symlink_target() {
    use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
    let root = tempfile::tempdir().unwrap();
    let target = root.path().join("dotfile");
    let link = root.path().join("config");
    fs::write(&target, "old").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    let old = fs::metadata(&target).unwrap();
    symlink("dotfile", &link).unwrap();
    write_session_config(&link, "old", "new").unwrap();
    let new = fs::metadata(&target).unwrap();
    assert!(link.is_symlink());
    assert_eq!(fs::read_to_string(&target).unwrap(), "new");
    assert_eq!((old.uid(), old.gid(), old.mode()), (new.uid(), new.gid(), new.mode()));
}

#[cfg(not(windows))]
#[derive(Default)]
struct SessionChanges(Vec<(PathBuf, String, String)>);

#[cfg(not(windows))]
impl SessionChanges {
    fn write(&mut self, path: &Path, old: String, new: String) -> ZhubResult<()> {
        let target = write_session_config(path, &old, &new)?;
        self.0.push((target, old, new));
        Ok(())
    }

    fn apply(operation: impl FnOnce(&mut Self) -> ZhubResult<()>) -> ZhubResult<()> {
        let mut changes = Self::default();
        let Err(mut error) = operation(&mut changes) else { return Ok(()) };
        for (target, old, written) in changes.0.into_iter().rev() {
            // Use the same ownership, permissions and content checks on rollback.
            if let Err(e) = write_session_config(&target, &written, &old) {
                error = ZhubError::Platform(format!("{error}; rollback failed: {e}"));
            }
        }
        Err(error)
    }
}

#[cfg(not(windows))]
fn remove_managed_session_entries(
    changes: &mut SessionChanges,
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
                changes.write(&path, content, cleaned)?;
            }
        }
    }
    if except != Some(AutostartKind::SystemdUser) {
        remove_systemd_autostart(env)?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(super) fn session_entry_status(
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
pub(super) fn autostart_report_with_env(env: &AutostartEnv) -> AutostartReport {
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
pub(super) fn autostart_status_with_env(env: &AutostartEnv) -> (bool, bool) {
    let report = autostart_report_with_env(env);
    let enabled = report.xdg_entry || report.session_entry.is_some();
    let mut minimized = read_autostart_file(&autostart_xdg_path(env))
        .ok()
        .flatten()
        .map(|content| parse_autostart_desktop_entry(&content).1)
        .unwrap_or(false);
    if !minimized {
        if let Some(path) = &report.session_entry {
            let kind = autostart_kind(env);
            let exe = env.exe_path.to_string_lossy().into_owned();
            minimized = read_autostart_file(Path::new(path))
                .ok()
                .flatten()
                .map(|content| match kind {
                    AutostartKind::SystemdUser => content
                        .lines()
                        .any(|line| line.trim_start().starts_with("ExecStart=") && line.contains("--minimized")),
                    AutostartKind::Ryoku
                    | AutostartKind::Hyprland
                    | AutostartKind::Sway
                    | AutostartKind::Niri => {
                        if let Some((start, end)) = managed_block_range(&content, comment_prefix(kind)) {
                            content[start..end].contains("--minimized")
                        } else {
                            let exe_lc = exe.to_ascii_lowercase();
                            content.lines().any(|line| {
                                let t = line.trim();
                                let lc = t.to_ascii_lowercase();
                                !t.starts_with(comment_prefix(kind))
                                    && (lc.contains(&exe_lc) || lc.contains("zhub"))
                                    && t.contains("--minimized")
                            })
                        }
                    }
                    AutostartKind::Xdg => false,
                })
                .unwrap_or(false);
        }
    }
    (enabled, minimized)
}

#[cfg(not(windows))]
pub(super) fn reconcile_autostart_with_env(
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
        crate::platform::FileChanges::apply(|files| {
            let path = autostart_xdg_path(env);
            let entry = format_autostart_desktop_entry(&env.exe_path.to_string_lossy(), minimized);
            files.change(&path, || atomic_write_bytes(&path, entry.as_bytes(), false))?;
            SessionChanges::apply(|changes| {
                match kind {
                    AutostartKind::Xdg | AutostartKind::SystemdUser => {}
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
                            if target_content.is_some() {
                                changes.write(&path, existing, updated)?;
                            } else {
                                // Ryoku loads an optional user.lua. Never replace a file or
                                // dangling symlink created after validation.
                                use std::io::Write;
                                let parent = path.parent().ok_or_else(|| ZhubError::Config("Missing Ryoku directory".into()))?;
                                let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
                                tmp.write_all(updated.as_bytes())?;
                                tmp.as_file().sync_all()?;
                                files.change(&path, || {
                                    tmp.persist_noclobber(&path).map_err(|e| e.error)?;
                                    Ok(())
                                })?;
                            }
                        }
                    }
                }
                remove_managed_session_entries(changes, env, Some(kind))?;
                if kind == AutostartKind::SystemdUser {
                    write_systemd_autostart(env, minimized)?;
                }
                Ok(())
            })
        })?;
    } else {
        crate::platform::FileChanges::apply(|files| {
            let path = autostart_xdg_path(env);
            if path.try_exists()? {
                files.change(&path, || Ok(fs::remove_file(&path)?))?;
            }
            SessionChanges::apply(|changes| remove_managed_session_entries(changes, env, None))
        })?;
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
pub(super) fn set_autostart_legacy(enabled: bool, minimized: bool) -> ZhubResult<()> {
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

