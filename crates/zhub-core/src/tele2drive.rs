//! Optional TeleDrive client. Only the desktop GUI calls this, never the privileged Linux daemon.
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::AsyncWriteExt;

const RELEASE: &str = "https://api.github.com/repos/Mahmud0808/TeleDrive/releases/latest";
const PREFIX: &str = "https://github.com/Mahmud0808/TeleDrive/releases/download/";
#[cfg(windows)]
const FILE: &str = "TeleDrive.exe";
#[cfg(not(windows))]
const FILE: &str = "TeleDrive.AppImage";

#[derive(serde::Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(serde::Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}
impl Release {
    fn select(self, windows: bool) -> Result<Asset, &'static str> {
        let v = self.tag_name.trim_start_matches('v');
        if self.draft
            || self.prerelease
            || v.is_empty()
            || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return Err("release");
        }
        let file = if windows {
            format!("TeleDrive-{v}.exe")
        } else {
            format!("TeleDrive-{v}-x86_64.AppImage")
        };
        let expected = format!("{PREFIX}{}/{file}", self.tag_name);
        self.assets
            .into_iter()
            .find(|a| {
                a.name == file
                    && a.browser_download_url == expected
                    && (1..=600 * 1024 * 1024).contains(&a.size)
                    && a.hash().is_ok()
            })
            .ok_or("release")
    }
}
impl Asset {
    fn hash(&self) -> Result<&str, &'static str> {
        self.digest
            .as_deref()
            .and_then(|d| d.strip_prefix("sha256:"))
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("integrity")
    }
}
async fn latest() -> Result<Asset, &'static str> {
    let release: Release = crate::updater::build_api_client()
        .map_err(|_| "network")?
        .get(RELEASE)
        .send()
        .await
        .map_err(|_| "network")?
        .error_for_status()
        .map_err(|_| "network")?
        .json()
        .await
        .map_err(|_| "release")?;
    release.select(cfg!(windows))
}
static INSTALLING: AtomicBool = AtomicBool::new(false);
struct InstallGuard;
impl Drop for InstallGuard {
    fn drop(&mut self) {
        INSTALLING.store(false, Ordering::Release);
    }
}

#[cfg(not(windows))]
fn destination() -> Result<PathBuf, &'static str> {
    Ok(dirs::data_local_dir()
        .ok_or("storage")?
        .join("zhub")
        .join("teledrive")
        .join(FILE))
}

#[cfg(windows)]
fn version_parts(value: &str) -> Option<[u32; 4]> {
    let mut parts = [0; 4];
    let mut count = 0;
    for (i, part) in value.trim().trim_start_matches('v').split('.').enumerate() {
        *parts.get_mut(i)? = part.parse().ok()?;
        count += 1;
    }
    (count >= 2).then_some(parts)
}

#[cfg(windows)]
fn windows_install() -> Option<Option<[u32; 4]>> {
    use winreg::{enums::*, RegKey};
    let mut found = None;
    for hive in [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE] {
        for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
            let Ok(root) = RegKey::predef(hive).open_subkey_with_flags(
                r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
                KEY_READ | view,
            ) else {
                continue;
            };
            for id in root.enum_keys().flatten() {
                let Ok(key) = root.open_subkey(&id) else {
                    continue;
                };
                if key.get_value::<String, _>("DisplayName").as_deref().ok() != Some("TeleDrive") {
                    continue;
                }
                if let Ok(dir) = key.get_value::<String, _>("InstallLocation") {
                    if !dir.is_empty() && !Path::new(dir.trim_matches('"')).join(FILE).is_file() {
                        continue;
                    }
                }
                let version = key
                    .get_value::<String, _>("DisplayVersion")
                    .ok()
                    .and_then(|s| version_parts(&s));
                found = found.max(Some(version));
            }
        }
    }
    for root in [
        dirs::data_local_dir(),
        dirs::data_local_dir().map(|p| p.join("Programs")),
        std::env::var_os("ProgramFiles").map(PathBuf::from),
    ]
    .into_iter()
    .flatten()
    {
        let dir = root.join("TeleDrive");
        if dir.join(FILE).is_file() {
            let version = std::fs::read_to_string(dir.join("app").join("TeleDrive.cfg"))
                .ok()
                .and_then(|cfg| {
                    cfg.lines().find_map(|line| {
                        let v = line
                            .strip_prefix("java-options=-Djpackage.app-version=")
                            .or_else(|| line.strip_prefix("app.version="))?;
                        version_parts(v)
                    })
                });
            found = found.max(Some(version));
        }
    }
    found
}

#[cfg(windows)]
fn needs_download(installed: Option<Option<[u32; 4]>>, name: &str) -> Result<bool, &'static str> {
    let latest = name
        .strip_prefix("TeleDrive-")
        .and_then(|v| v.strip_suffix(".exe"))
        .and_then(version_parts)
        .ok_or("release")?;
    match installed {
        None => Ok(true),
        Some(Some(current)) => Ok(current < latest),
        Some(None) => Err("unknown_version"),
    }
}

pub fn installed() -> bool {
    #[cfg(windows)]
    {
        windows_install().is_some()
    }
    #[cfg(not(windows))]
    {
        destination().is_ok_and(|path| path.is_file())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct Tele2DriveVersionInfo {
    pub installed: bool,
    pub current: Option<String>,
    pub latest: Option<String>,
    pub update: bool,
}

#[cfg(windows)]
fn format_version_parts(parts: [u32; 4]) -> String {
    if parts[3] == 0 {
        format!("{}.{}.{}", parts[0], parts[1], parts[2])
    } else {
        format!("{}.{}.{}.{}", parts[0], parts[1], parts[2], parts[3])
    }
}

fn asset_version(name: &str) -> Option<String> {
    let raw = name
        .strip_prefix("TeleDrive-")?
        .strip_suffix("-x86_64.AppImage")
        .or_else(|| name.strip_prefix("TeleDrive-")?.strip_suffix(".exe"))?;
    let trimmed = raw.trim().trim_start_matches('v');
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

pub async fn version_info(online: bool) -> Result<Tele2DriveVersionInfo, &'static str> {
    #[cfg(windows)]
    let (is_installed, current_parts, current) = tokio::task::spawn_blocking(|| {
        let info = windows_install();
        let parts = info.flatten();
        (info.is_some(), parts, parts.map(format_version_parts))
    })
    .await
    .map_err(|_| "storage")?;
    #[cfg(not(windows))]
    let (is_installed, current) = tokio::task::spawn_blocking(|| {
        let current = destination().ok().and_then(|path| {
            std::fs::read_to_string(path.with_extension("version"))
                .ok()
                .map(|version| version.trim().to_string())
                .filter(|version| !version.is_empty())
        });
        (installed(), current)
    })
    .await
    .map_err(|_| "storage")?;

    if !online {
        return Ok(Tele2DriveVersionInfo {
            installed: is_installed,
            current,
            latest: None,
            update: false,
        });
    }

    let asset = latest().await?;
    let latest_ver = asset_version(&asset.name);

    #[cfg(windows)]
    let update = if !is_installed {
        true
    } else if let Some(cur) = current_parts {
        let latest_parts = latest_ver.as_deref().and_then(version_parts);
        latest_parts.is_some_and(|l| cur < l)
    } else {
        false
    };
    #[cfg(not(windows))]
    let update = if !is_installed {
        true
    } else {
        let expected = asset.hash().ok().map(str::to_owned);
        tokio::task::spawn_blocking(move || match (destination(), expected) {
            (Ok(target), Some(expected)) => {
                std::fs::read_to_string(target.with_extension("sha256"))
                    .ok()
                    .as_deref()
                    != Some(expected.as_str())
            }
            _ => false,
        })
        .await
        .unwrap_or(false)
    };

    Ok(Tele2DriveVersionInfo {
        installed: is_installed,
        current,
        latest: latest_ver,
        update,
    })
}

async fn download(asset: &Asset, path: &Path, progress: impl Fn(u8)) -> Result<(), &'static str> {
    let client = crate::updater::build_download_client().map_err(|_| "network")?;
    let mut res = client
        .get(&asset.browser_download_url)
        .timeout(std::time::Duration::from_secs(900))
        .send()
        .await
        .map_err(|_| "network")?
        .error_for_status()
        .map_err(|_| "network")?;
    if res.content_length().is_some_and(|n| n != asset.size) {
        return Err("integrity");
    }
    let mut file = tokio::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(path)
        .await
        .map_err(|_| "storage")?;
    let mut len = 0u64;
    let mut hasher = Sha256::new();
    let mut prev = 0;
    while let Some(bytes) = res.chunk().await.map_err(|_| "network")? {
        len += bytes.len() as u64;
        if len > asset.size {
            return Err("integrity");
        }
        hasher.update(&bytes);
        file.write_all(&bytes).await.map_err(|_| "storage")?;
        let percent = (len * 100 / asset.size) as u8;
        if percent != prev && percent < 100 {
            progress(percent);
            prev = percent;
        }
    }
    file.sync_all().await.map_err(|_| "storage")?;
    if len != asset.size
        || !asset
            .hash()?
            .eq_ignore_ascii_case(&hex::encode(hasher.finalize()))
    {
        return Err("integrity");
    }
    progress(100);
    Ok(())
}

pub async fn install(progress: impl Fn(u8)) -> Result<bool, &'static str> {
    if !cfg!(all(
        target_arch = "x86_64",
        any(windows, target_os = "linux")
    )) {
        return Err("platform");
    }
    if INSTALLING.swap(true, Ordering::AcqRel) {
        return Err("busy");
    }
    let _guard = InstallGuard;
    #[cfg(windows)]
    let tmp = tempfile::tempdir().map_err(|_| "storage")?;
    #[cfg(not(windows))]
    let (tmp, target) = {
        let target = destination()?;
        let dir = target.parent().ok_or("storage")?;
        std::fs::create_dir_all(dir).map_err(|_| "storage")?;
        (tempfile::tempdir_in(dir).map_err(|_| "storage")?, target)
    };
    let path = tmp.path().join(FILE);
    let asset = latest().await?;
    #[cfg(windows)]
    if !needs_download(windows_install(), &asset.name)? {
        return Ok(false);
    }
    #[cfg(not(windows))]
    if std::fs::read_to_string(target.with_extension("sha256"))
        .ok()
        .as_deref()
        == Some(asset.hash()?)
        && matches_digest(&target, asset.hash()?)
    {
        #[cfg(target_os = "linux")]
        {
            if let Some(version) = asset_version(&asset.name) {
                let _ = std::fs::write(target.with_extension("version"), version);
            }
            // Already current: repair menu/autostart integration without
            // re-extracting the icon from the unchanged AppImage.
            ensure_linux_integration(&target, false, false)?;
        }
        return Ok(false);
    }
    download(&asset, &path, progress).await?;
    #[cfg(windows)]
    {
        let status = tokio::process::Command::new(&path)
            .current_dir(tmp.path())
            .status()
            .await
            .map_err(|_| "launch")?;
        if !status.success() {
            return Err("cancelled");
        }
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| "storage")?;
        let digest = tmp.path().join("sha256");
        std::fs::write(&digest, asset.hash()?).map_err(|_| "storage")?;
        std::fs::rename(path, &target).map_err(|_| "storage")?;
        std::fs::rename(digest, target.with_extension("sha256")).map_err(|_| "storage")?;
        #[cfg(target_os = "linux")]
        {
            if let Some(version) = asset_version(&asset.name) {
                let _ = std::fs::write(target.with_extension("version"), version);
            }
            ensure_linux_integration(&target, true, true)?;
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
fn matches_digest(path: &Path, expected: &str) -> bool {
    use std::io::Read;
    let Ok(file) = std::fs::File::open(path) else {
        return false;
    };
    let mut hasher = Sha256::new();
    std::io::copy(&mut file.take(600 * 1024 * 1024 + 1), &mut hasher).is_ok()
        && expected.eq_ignore_ascii_case(&hex::encode(hasher.finalize()))
}

#[cfg(target_os = "linux")]
fn running(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::geteuid() };
    std::fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .flatten()
        .any(|entry| {
            if entry.file_name().to_string_lossy().parse::<u32>().is_err()
                || !entry.metadata().is_ok_and(|m| m.uid() == uid)
            {
                return false;
            }
            let Ok(exe) = std::fs::read_link(entry.path().join("exe")) else {
                return false;
            };
            let exe = exe.to_string_lossy();
            let exe = exe.trim_end_matches(" (deleted)");
            Path::new(exe) == path
                || exe.ends_with("/bin/TeleDrive")
                || (exe.starts_with("/tmp/.mount_")
                    && exe.ends_with("/AppRun")
                    && exe.to_lowercase().contains("teled"))
        })
}

#[cfg(target_os = "linux")]
fn repair_entry(entry: &Path, path: &Path) -> std::io::Result<()> {
    use std::fs;
    let meta = fs::symlink_metadata(entry)?;
    if !meta.is_file() || meta.len() > 4096 {
        return Ok(());
    }
    let old = fs::read_to_string(entry)?;
    let Some(exec) = old.lines().nth(3) else {
        return Ok(());
    };
    let Some(mount) = exec
        .strip_prefix("Exec=\"/tmp/.mount_")
        .and_then(|s| s.strip_suffix("/bin/TeleDrive\" --background"))
    else {
        return Ok(());
    };
    if mount.contains('/') || !mount.to_lowercase().starts_with("teled") {
        return Ok(());
    }
    // Only migrate the exact desktop file generated by TeleDrive itself.
    if old != format!("[Desktop Entry]\nType=Application\nName=TeleDrive\n{exec}\nX-GNOME-Autostart-enabled=true\n") {
        return Ok(());
    }
    let Some(target) = path.to_str() else {
        return Ok(());
    };
    if !path.is_absolute() || target.contains(['\n', '\r', '"', '\\', '$', '`']) {
        return Ok(());
    }
    let Ok(hash) = fs::read_to_string(path.with_extension("sha256")) else {
        return Ok(());
    };
    if !matches_digest(path, &hash) {
        return Ok(());
    }
    let new = old.replace(
        exec,
        &format!("Exec=\"{}\" --background", target.replace('%', "%%")),
    );
    let tmp = tempfile::NamedTempFile::new_in(entry.parent().unwrap())?;
    fs::write(tmp.path(), new)?;
    if fs::read_to_string(entry)? == old {
        tmp.persist(entry)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct LinuxIntegrationPaths {
    applications: PathBuf,
    icon: PathBuf,
    autostart: PathBuf,
    unit: PathBuf,
    wants: PathBuf,
}

#[cfg(target_os = "linux")]
fn linux_integration_paths() -> Option<LinuxIntegrationPaths> {
    let data = dirs::data_dir()?;
    let config = dirs::config_dir()?;
    Some(LinuxIntegrationPaths {
        applications: data.join("applications/teledrive.desktop"),
        icon: data.join("icons/hicolor/512x512/apps/teledrive.png"),
        autostart: config.join("autostart/teledrive.desktop"),
        unit: config.join("systemd/user/teledrive.service"),
        wants: config.join("systemd/user/graphical-session.target.wants/teledrive.service"),
    })
}

#[cfg(target_os = "linux")]
fn exec_arg(path: &Path) -> Option<String> {
    let value = path.to_str()?;
    if !path.is_absolute() || value.contains(['\n', '\r']) {
        return None;
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`")
        .replace('%', "%%");
    Some(format!("\"{escaped}\""))
}

#[cfg(target_os = "linux")]
fn systemd_exec_arg(path: &Path) -> Option<String> {
    let value = path.to_str()?;
    if !path.is_absolute() || value.contains(['\n', '\r']) {
        return None;
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    Some(format!("\"{escaped}\""))
}

#[cfg(target_os = "linux")]
fn write_bytes_if_changed(path: &Path, bytes: &[u8]) -> std::io::Result<bool> {
    if std::fs::read(path).is_ok_and(|old| old == bytes) {
        return Ok(false);
    }
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, "path has no parent")
    })?;
    std::fs::create_dir_all(parent)?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    use std::io::Write as _;
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(tmp.path(), std::fs::Permissions::from_mode(0o644))?;
    }
    tmp.persist(path).map_err(|err| err.error)?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn desktop_entry(appimage: &Path) -> Option<String> {
    let exec = exec_arg(appimage)?;
    Some(format!(
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=TeleDrive\nComment=Cloud storage backed by your Telegram account\nExec={exec}\nIcon=teledrive\nTerminal=false\nCategories=Network;FileTransfer;\n"
    ))
}

#[cfg(target_os = "linux")]
fn autostart_entry(appimage: &Path) -> Option<String> {
    let exec = exec_arg(appimage)?;
    Some(format!(
        "[Desktop Entry]\nType=Application\nVersion=1.0\nName=TeleDrive\nComment=Cloud storage backed by your Telegram account\nExec={exec} --background\nIcon=teledrive\nTerminal=false\nCategories=Network;FileTransfer;\nX-GNOME-Autostart-enabled=true\n"
    ))
}

#[cfg(target_os = "linux")]
fn autostart_enabled(content: &str) -> bool {
    let mut exec = None;
    let mut enabled = true;
    let mut hidden = false;
    for line in content.lines() {
        if let Some(value) = line.strip_prefix("Exec=") {
            exec = Some(value);
        } else if line == "X-GNOME-Autostart-enabled=false" {
            enabled = false;
        } else if line == "Hidden=true" {
            hidden = true;
        }
    }
    enabled
        && !hidden
        && exec.is_some_and(|value| {
            value.contains("TeleDrive.AppImage")
                || (value.contains("/tmp/.mount_") && value.contains("/bin/TeleDrive"))
        })
}

#[cfg(target_os = "linux")]
fn extract_icon(appimage: &Path, icon: &Path, force: bool) -> bool {
    if !force && icon.is_file() && std::fs::metadata(icon).is_ok_and(|meta| meta.len() > 0) {
        return false;
    }
    let Ok(tmp) = tempfile::tempdir() else {
        return false;
    };
    let Ok(mut child) = std::process::Command::new(appimage)
        .args(["--appimage-extract", ".DirIcon"])
        .current_dir(tmp.path())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return false,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
    let candidate = tmp.path().join("squashfs-root/.DirIcon");
    let Ok(bytes) = std::fs::read(candidate) else {
        return false;
    };
    if bytes.len() > 2 * 1024 * 1024 || !bytes.starts_with(&[137, 80, 78, 71, 13, 10, 26, 10]) {
        return false;
    }
    write_bytes_if_changed(icon, &bytes).unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn needs_systemd_autostart() -> bool {
    let desktop = format!(
        "{} {}",
        std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default(),
        std::env::var("XDG_SESSION_DESKTOP").unwrap_or_default()
    )
    .to_ascii_lowercase();
    if ["gnome", "kde", "plasma", "xfce", "mate", "cinnamon"]
        .iter()
        .any(|name| desktop.contains(name))
    {
        return false;
    }
    let env_nonempty = |key: &str| {
        std::env::var_os(key).is_some_and(|value| !value.is_empty())
    };
    if env_nonempty("HYPRLAND_INSTANCE_SIGNATURE")
        || env_nonempty("SWAYSOCK")
        || env_nonempty("NIRI_SOCKET")
        || ["hyprland", "sway", "niri", "labwc"]
            .iter()
            .any(|name| desktop.contains(name))
    {
        return true;
    }
    std::process::Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "graphical-session.target"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(target_os = "linux")]
fn sync_systemd_autostart(
    paths: &LinuxIntegrationPaths,
    appimage: &Path,
    enabled: bool,
    use_systemd: bool,
) {
    const MARKER: &str = "# Managed by ZHub TeleDrive integration";
    let mut changed = false;
    if enabled && use_systemd {
        let Some(exec) = systemd_exec_arg(appimage) else {
            return;
        };
        let unit = format!(
            "{MARKER}\n[Unit]\nDescription=TeleDrive\nAfter=graphical-session.target\nPartOf=graphical-session.target\n\n[Service]\nType=simple\nExecStart={exec} --background\nRestart=no\n\n[Install]\nWantedBy=graphical-session.target\n"
        );
        // Never clobber a unit the user wrote themselves.
        if std::fs::read_to_string(&paths.unit)
            .is_ok_and(|existing| !existing.starts_with(MARKER))
        {
            return;
        }
        changed |= write_bytes_if_changed(&paths.unit, unit.as_bytes()).unwrap_or(false);
        if let Some(parent) = paths.wants.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let target = Path::new("../teledrive.service");
        if std::fs::read_link(&paths.wants).ok().as_deref() != Some(target) {
            if paths.wants.symlink_metadata().is_ok_and(|meta| meta.file_type().is_symlink()) {
                let _ = std::fs::remove_file(&paths.wants);
            }
            if !paths.wants.exists() {
                changed |= std::os::unix::fs::symlink(target, &paths.wants).is_ok();
            }
        }
    } else {
        if std::fs::read_link(&paths.wants)
            .is_ok_and(|target| target == Path::new("../teledrive.service") || target == paths.unit)
        {
            changed |= std::fs::remove_file(&paths.wants).is_ok();
        }
        if std::fs::read_to_string(&paths.unit).is_ok_and(|unit| unit.starts_with(MARKER)) {
            changed |= std::fs::remove_file(&paths.unit).is_ok();
        }
    }
    if changed {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "daemon-reload"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

#[cfg(target_os = "linux")]
fn ensure_linux_integration_with_paths(
    appimage: &Path,
    paths: &LinuxIntegrationPaths,
    force_icon: bool,
    use_systemd: bool,
    create_autostart: bool,
) -> Result<(), &'static str> {
    let entry = desktop_entry(appimage).ok_or("desktop")?;
    let desktop_changed =
        write_bytes_if_changed(&paths.applications, entry.as_bytes()).map_err(|_| "desktop")?;
    if desktop_changed {
        if let Some(parent) = paths.applications.parent() {
            let _ = std::process::Command::new("update-desktop-database")
                .arg(parent)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
    if extract_icon(appimage, &paths.icon, force_icon) {
        if let Some(theme) = paths.icon.ancestors().nth(3) {
            let _ = std::process::Command::new("gtk-update-icon-cache")
                .args(["-f", "-t"])
                .arg(theme)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
    let mut content = std::fs::read_to_string(&paths.autostart).unwrap_or_default();
    if content.is_empty() && create_autostart {
        // Fresh download: TeleDrive has not created its own entry yet, so
        // ZHub creates an enabled one. The watcher passes false here, so a
        // later manual deletion is respected instead of resurrected.
        let entry = autostart_entry(appimage).ok_or("desktop")?;
        write_bytes_if_changed(&paths.autostart, entry.as_bytes()).map_err(|_| "desktop")?;
        content = entry;
    }
    if !content.is_empty() {
        let _ = repair_entry(&paths.autostart, appimage);
    }
    sync_systemd_autostart(paths, appimage, autostart_enabled(&content), use_systemd);
    Ok(())
}

#[cfg(target_os = "linux")]
fn ensure_linux_integration(
    appimage: &Path,
    force_icon: bool,
    create_autostart: bool,
) -> Result<(), &'static str> {
    let paths = linux_integration_paths().ok_or("desktop")?;
    ensure_linux_integration_with_paths(
        appimage,
        &paths,
        force_icon,
        needs_systemd_autostart(),
        create_autostart,
    )
}

#[cfg(target_os = "linux")]
pub fn watch_autostart() {
    // TeleDrive rewrites its XDG entry on startup and whenever the user
    // toggles autostart. ZHub repairs that entry, keeps the app-menu entry
    // present, and mirrors enabled autostart into a systemd user service on
    // sessions without an XDG autostart manager (Hyprland/Ryoku, Sway, niri).
    std::thread::spawn(|| {
        let (Some(paths), Ok(path)) = (linux_integration_paths(), destination()) else {
            return;
        };
        let mut ensured = false;
        let mut last_stamp = None;
        let mut last_unit_check: Option<std::time::Instant> = None;
        loop {
            if path.is_file() {
                let content = std::fs::read_to_string(&paths.autostart).unwrap_or_default();
                let stamp = std::fs::metadata(&paths.autostart)
                    .ok()
                    .and_then(|meta| meta.modified().ok().map(|time| (time, meta.len())));
                let unit_missing = autostart_enabled(&content) && !paths.unit.is_file();
                if !ensured
                    || stamp != last_stamp
                    || !paths.applications.is_file()
                    || (unit_missing
                        && last_unit_check
                            .is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(60)))
                {
                    let _ = ensure_linux_integration_with_paths(
                        &path,
                        &paths,
                        false,
                        needs_systemd_autostart(),
                        false,
                    );
                    ensured = true;
                    last_unit_check = Some(std::time::Instant::now());
                    last_stamp = std::fs::metadata(&paths.autostart)
                        .ok()
                        .and_then(|meta| meta.modified().ok().map(|time| (time, meta.len())));
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(15));
        }
    });
}

#[cfg(not(windows))]
pub fn open() -> Result<(), &'static str> {
    let path = destination()?;
    #[cfg(target_os = "linux")]
    {
        let _ = ensure_linux_integration(&path, false, false);
    }
    launch(&path)
}

#[cfg(not(windows))]
fn launch(path: &Path) -> Result<(), &'static str> {
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path.with_extension("lock"))
        .map_err(|_| "storage")?;
    lock.try_lock().map_err(|_| "running")?;
    // A concurrent fork can retain a copy of the descriptor until exec.
    // Release the flock explicitly on every return, including failed launches.
    struct LaunchLock(std::fs::File);
    impl Drop for LaunchLock {
        fn drop(&mut self) {
            let _ = self.0.unlock();
        }
    }
    let lock = LaunchLock(lock);
    #[cfg(target_os = "linux")]
    if running(path) {
        return Err("running");
    }
    let expected =
        std::fs::read_to_string(path.with_extension("sha256")).map_err(|_| "integrity")?;
    if !matches_digest(path, &expected) {
        return Err("integrity");
    }
    let mut child = std::process::Command::new(path)
        .spawn()
        .map_err(|_| "appimage")?;
    std::thread::spawn(move || {
        let _ = child.wait();
        drop(lock);
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    #[test]
    fn windows_download_only_for_missing_or_older_version() {
        let name = "TeleDrive-1.10.0.exe";
        assert_eq!(needs_download(None, name), Ok(true));
        for (version, expected) in [
            ("1.9.9", true),
            ("1.10", false),
            ("1.10.0.0", false),
            ("2.0.0", false),
        ] {
            assert_eq!(
                needs_download(Some(version_parts(version)), name),
                Ok(expected)
            );
        }
        assert_eq!(needs_download(Some(None), name), Err("unknown_version"));
        assert_eq!(needs_download(None, "TeleDrive-1..exe"), Err("release"));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_teledrive_single_launch_and_autostart() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("TeleDrive.AppImage");
        std::fs::copy("/bin/sh", &path).unwrap();
        let hash = hex::encode(Sha256::digest(std::fs::read(&path).unwrap()));
        std::fs::write(path.with_extension("sha256"), hash).unwrap();
        let entry = root.path().join("teledrive.desktop");
        let text = "[Desktop Entry]\nType=Application\nName=TeleDrive\nExec=\"/tmp/.mount_TeleDrXYZ/bin/TeleDrive\" --background\nX-GNOME-Autostart-enabled=true\n";
        std::fs::write(&entry, text).unwrap();
        repair_entry(&entry, &path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&entry).unwrap(),
            text.replace(
                "/tmp/.mount_TeleDrXYZ/bin/TeleDrive",
                path.to_str().unwrap()
            )
        );
        std::fs::write(&entry, "Exec=custom").unwrap();
        repair_entry(&entry, &path).unwrap();
        assert_eq!(std::fs::read_to_string(&entry).unwrap(), "Exec=custom");
        let mut external = std::process::Command::new(&path)
            .args(["-c", "read _"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let detected = running(&path);
        external.kill().unwrap();
        external.wait().unwrap();
        assert!(detected);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "#!/bin/sh\nsleep 1\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert_eq!(launch(&path), Err("integrity"));
        std::fs::write(
            path.with_extension("sha256"),
            hex::encode(Sha256::digest(std::fs::read(&path).unwrap())),
        )
        .unwrap();
        launch(&path).unwrap();
        for _ in 0..5 {
            assert_eq!(launch(&path), Err("running"));
        }
        std::thread::sleep(std::time::Duration::from_millis(1200));
        assert!(std::fs::File::open(path.with_extension("lock"))
            .unwrap()
            .try_lock()
            .is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_integration_creates_menu_entry_and_session_autostart() {
        let root = tempfile::tempdir().unwrap();
        let appimage = root.path().join("TeleDrive.AppImage");
        std::fs::write(&appimage, b"fake-appimage").unwrap();
        let hash = hex::encode(Sha256::digest(std::fs::read(&appimage).unwrap()));
        std::fs::write(appimage.with_extension("sha256"), hash).unwrap();
        let paths = LinuxIntegrationPaths {
            applications: root.path().join("applications/teledrive.desktop"),
            icon: root.path().join("icons/hicolor/512x512/apps/teledrive.png"),
            autostart: root.path().join("autostart/teledrive.desktop"),
            unit: root.path().join("systemd/user/teledrive.service"),
            wants: root
                .path()
                .join("systemd/user/graphical-session.target.wants/teledrive.service"),
        };
        std::fs::create_dir_all(paths.autostart.parent().unwrap()).unwrap();
        std::fs::write(
            &paths.autostart,
            "[Desktop Entry]\nType=Application\nName=TeleDrive\nExec=\"/tmp/.mount_TeleDrXYZ/bin/TeleDrive\" --background\nX-GNOME-Autostart-enabled=true\n",
        )
        .unwrap();
        ensure_linux_integration_with_paths(&appimage, &paths, false, true, false).unwrap();
        let menu = std::fs::read_to_string(&paths.applications).unwrap();
        assert!(menu.contains("Name=TeleDrive"));
        assert!(menu.contains(&format!("Exec=\"{}\"", appimage.display())));
        assert!(menu.contains("Icon=teledrive"));
        let autostart = std::fs::read_to_string(&paths.autostart).unwrap();
        assert!(autostart.contains(&format!("Exec=\"{}\" --background", appimage.display())));
        let unit = std::fs::read_to_string(&paths.unit).unwrap();
        assert!(unit.contains("# Managed by ZHub TeleDrive integration"));
        assert!(unit.contains(&format!("ExecStart=\"{}\" --background", appimage.display())));
        assert_eq!(
            std::fs::read_link(&paths.wants).unwrap(),
            Path::new("../teledrive.service")
        );
        std::fs::write(
            &paths.autostart,
            format!(
                "[Desktop Entry]\nType=Application\nName=TeleDrive\nExec=\"{}\" --background\nX-GNOME-Autostart-enabled=false\n",
                appimage.display()
            ),
        )
        .unwrap();
        ensure_linux_integration_with_paths(&appimage, &paths, false, true, false).unwrap();
        assert!(!paths.unit.exists());
        assert!(paths.wants.symlink_metadata().is_err());
        // Fresh download with no entry at all: ZHub creates an enabled
        // autostart entry and mirrors it into the systemd user service.
        std::fs::remove_file(&paths.autostart).unwrap();
        ensure_linux_integration_with_paths(&appimage, &paths, false, true, true).unwrap();
        let created = std::fs::read_to_string(&paths.autostart).unwrap();
        assert!(created.contains(&format!("Exec=\"{}\" --background", appimage.display())));
        assert!(created.contains("X-GNOME-Autostart-enabled=true"));
        assert!(paths.unit.exists());
        assert!(paths.wants.symlink_metadata().is_ok());
        // But the watcher must not resurrect an entry the user deleted.
        std::fs::remove_file(&paths.autostart).unwrap();
        ensure_linux_integration_with_paths(&appimage, &paths, false, true, false).unwrap();
        assert!(!paths.autostart.exists());
        assert!(!paths.unit.exists());
    }

    use super::*;
    #[test]
    fn stable_desktop_assets_only() {
        for windows in [false, true] {
            let name = if windows {
                "TeleDrive-1.8.1.exe"
            } else {
                "TeleDrive-1.8.1-x86_64.AppImage"
            };
            let release = || Release {
                tag_name: "v1.8.1".into(),
                prerelease: false,
                draft: false,
                assets: vec![Asset {
                    name: name.into(),
                    size: 100,
                    digest: Some(format!("sha256:{}", "a".repeat(64))),
                    browser_download_url: format!("{PREFIX}v1.8.1/{name}"),
                }],
            };
            assert!(release().select(windows).is_ok());
            assert!(release().select(!windows).is_err());
            let mut r = release();
            r.assets[0].digest = None;
            assert!(r.select(windows).is_err());
            let mut r = release();
            r.assets[0].browser_download_url = "https://example.org".into();
            assert!(r.select(windows).is_err());
        }
        assert_eq!(asset_version("TeleDrive-1.8.1.exe").as_deref(), Some("1.8.1"));
        assert_eq!(
            asset_version("TeleDrive-1.8.1-x86_64.AppImage").as_deref(),
            Some("1.8.1")
        );
        #[cfg(windows)]
        {
            assert_eq!(format_version_parts([1, 8, 1, 0]), "1.8.1");
            assert_eq!(format_version_parts([1, 8, 1, 2]), "1.8.1.2");
        }
    }
    #[tokio::test]
    #[ignore = "downloads the latest TeleDrive release without launching"]
    async fn download_tele2drive_only() {
        let dir = tempfile::tempdir().unwrap();
        let asset = latest().await.unwrap();
        println!("{} {}", asset.name, asset.size);
        download(&asset, &dir.path().join(FILE), |_| {})
            .await
            .unwrap();
    }
}
