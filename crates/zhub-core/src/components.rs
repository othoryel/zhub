//! Fixed component catalogue. Neither download URLs nor command arguments come from the webview.
use crate::{
    platform::{self, AppPaths},
    updater,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use tokio::process::Command;

const AWG: &str = if cfg!(windows) {
    "https://api.github.com/repos/amnezia-vpn/amneziawg-windows-client/releases/latest"
} else {
    "https://api.github.com/repos/amnezia-vpn/amneziawg-tools/releases/latest"
};
const OVPN: &str = "https://api.github.com/repos/OpenVPN/openvpn/releases/latest";
const TG_PROXY: &str = "https://api.github.com/repos/Flowseal/tg-ws-proxy/releases/latest";

fn version(s: &str) -> Option<String> {
    static VERSION_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = VERSION_RE.get_or_init(|| {
        regex::Regex::new(r"\b[vV]?(\d+\.\d+(?:\.\d+){0,2}(?:-lx\.\d+)?)\b")
            .expect("valid version regex")
    });
    re.captures(s)?.get(1).map(|v| v.as_str().into())
}

async fn installed_version(id: &str, path: Option<PathBuf>) -> Option<String> {
    let bin = path?;
    let mut cmd = Command::new(&bin);
    if id == "amneziawg" {
        #[cfg(windows)]
        {
            cmd = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
            cmd.env("ZHUB_AWG_FILE", bin).args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "(Get-Item -LiteralPath $env:ZHUB_AWG_FILE).VersionInfo.ProductVersion",
            ]);
        }
        #[cfg(not(windows))]
        {
            cmd = Command::new(bin.with_file_name("awg"));
            cmd.arg("--version");
        }
    } else {
        cmd.arg(if id == "singbox" {
            "version"
        } else {
            "--version"
        });
    }
    #[cfg(windows)]
    cmd.creation_flags(0x08000000);
    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        cmd.kill_on_drop(true).output(),
    )
    .await
    .ok()?
    .ok()?;
    version(String::from_utf8_lossy(&out.stdout).lines().next()?)
}

pub async fn versions(paths: &AppPaths, online: bool) -> Result<Value, String> {
    let client = updater::build_api_client().map_err(|e| e.to_string())?;
    let sb = platform::find_singbox(paths);
    #[cfg(target_os = "linux")]
    let sb = if std::path::Path::new("/var/lib/zhub/bin/sing-box").is_file() {
        Some("/var/lib/zhub/bin/sing-box".into())
    } else {
        sb
    };
    let check = |id: &'static str, bin: Option<PathBuf>, url: &'static str| {
        let client = client.clone();
        async move {
            let found = bin.is_some();
            let needs_lx_upgrade = id == "singbox"
                && bin
                    .as_deref()
                    .is_some_and(|p| !platform::singbox_supports_native_awg(p));
            let current = installed_version(id, bin).await;
            let latest = if online {
                updater::fetch_release_latest(&client, url, id)
                    .await
                    .ok()
                    .and_then(|r| version(&r.tag_name))
            } else {
                None
            };
            let update = needs_lx_upgrade
                || current
                    .as_ref()
                    .zip(latest.as_ref())
                    .is_some_and(|(a, b)| updater::is_newer_version(a, b));
            json!({"found":found,"current":current,"latest":latest,"update":update})
        }
    };
    let check_tg_proxy = {
        let client = client.clone();
        async move {
            let current = crate::tg_proxy::TG_PROXY_BUILTIN_VERSION.to_string();
            let latest = if online {
                updater::fetch_release_latest(&client, TG_PROXY, "tg-ws-proxy")
                    .await
                    .ok()
                    .and_then(|r| version(&r.tag_name))
            } else {
                None
            };
            let update = latest
                .as_ref()
                .is_some_and(|b| updater::is_newer_version(&current, b));
            json!({"found": true, "current": current, "latest": latest, "update": update})
        }
    };
    let (a, b, c, d) = tokio::join!(
        check("singbox", sb, updater::SINGBOX_REPO_API),
        check("amneziawg", platform::find_amneziawg(paths), AWG),
        check("openvpn", platform::find_openvpn(paths), OVPN),
        check_tg_proxy
    );
    Ok(json!({"singbox":a,"amneziawg":b,"openvpn":c,"tg_proxy":d}))
}

#[cfg(windows)]
async fn awg_package() -> Result<Vec<u8>, String> {
    use futures_util::StreamExt;
    use sha2::{Digest, Sha256};
    let client = updater::build_api_client().map_err(|e| e.to_string())?;
    let rel = updater::fetch_release_latest(&client, AWG, "AmneziaWG").await?;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "x86" => "x86",
        _ => return Err("Unsupported architecture".into()),
    };
    let name = format!(
        "amneziawg-{arch}-{}.msi",
        rel.tag_name.trim_start_matches('v')
    );
    let asset = rel
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case(&name))
        .ok_or("Missing official MSI")?;
    let expected = updater::parse_github_asset_sha256_digest(asset.digest.as_deref())
        .ok_or("Missing MSI checksum")?;
    let url = updater::validate_download_url_prefix(
        &asset.browser_download_url,
        "https://github.com/amnezia-vpn/amneziawg-windows-client/releases/download/",
    )
    .map_err(|e| e.to_string())?;
    let mut stream = updater::build_download_client()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?
        .bytes_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| e.to_string())?;
        if bytes.len() + chunk.len() > 100 * 1024 * 1024 {
            return Err("MSI too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    if hex::encode(Sha256::digest(&bytes)) != expected {
        return Err("MSI SHA-256 mismatch".into());
    }
    Ok(bytes)
}

#[cfg(windows)]
fn fresh_openvpn_install() -> bool {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let system = RegKey::predef(HKEY_LOCAL_MACHINE);
    platform::find_openvpn(&AppPaths::discover()).is_none()
        && [r"SOFTWARE\OpenVPN", r"SYSTEM\CurrentControlSet\Services\OpenVPNServiceInteractive"]
            .iter().all(|key| system.open_subkey(key).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound))
}

#[cfg(windows)]
fn openvpn_options(fresh: bool) -> Vec<&'static str> {
    let mut args = vec![
        "install", "--id", "OpenVPNTechnologies.OpenVPN", "--exact",
        "--source", "winget", "--silent", "--disable-interactivity",
        "--accept-source-agreements", "--accept-package-agreements",
    ];
    // Keep vendor defaults for the available network drivers. Don't change
    // feature selections on upgrades of an existing standalone client.
    if fresh {
        args.extend(["--custom", "REMOVE=OpenVPN.GUI.OnLogon,OpenVPN.GUI,OpenVPN.Service,OpenVPN.PLAP.Register"]);
    }
    args
}

#[cfg(windows)]
async fn stop_new_openvpn_service() -> Result<(), String> {
    // The core MSI feature also installs the interactive helper. ZHub
    // runs the CLI elevated and has no use for an always-on broker.
    let name = "OpenVPNServiceInteractive";
    for args in [vec!["config", name, "start=", "demand"], vec!["stop", name]] {
        let status = Command::new(r"C:\Windows\System32\sc.exe")
            .args(&args).creation_flags(0x08000000).status().await.map_err(|e| e.to_string())?;
        match status.code() {
            Some(0) => (),
            Some(1060) => return Ok(()), // helper not installed
            Some(1062) if args[0] == "stop" => (), // already stopped
            _ => return Err(format!("{name} {}: {status}", args[0])),
        }
    }
    Ok(())
}

#[cfg(windows)]
pub async fn install(id: &str) -> Result<(), String> {
    let fresh = id == "openvpn" && fresh_openvpn_install();
    let status = match id {
        "amneziawg" => {
            let msi = awg_package().await?;
            let path = std::env::temp_dir().join(format!("zhub-awg-{}.msi", uuid::Uuid::new_v4()));
            platform::atomic_write_bytes(&path, &msi, true).map_err(|e| e.to_string())?;
            let result = Command::new(r"C:\Windows\System32\msiexec.exe")
                .arg("/i")
                .arg(&path)
                .args(["/qn", "/norestart", "DO_NOT_LAUNCH=1"])
                .creation_flags(0x08000000)
                .status()
                .await;
            let _ = tokio::fs::remove_file(path).await;
            result
        }
        "openvpn" => {
            let local_winget = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .map(|p| p.join(r"Microsoft\WindowsApps\winget.exe"))
                .filter(|p| p.is_file());
            let exe = local_winget.unwrap_or_else(|| PathBuf::from("winget.exe"));
            Command::new(exe)
                .args(openvpn_options(fresh))
                .creation_flags(0x08000000)
                .status()
                .await
        }
        _ => return Err("Invalid component".into()),
    }
    .map_err(|e| e.to_string())?;
    if status.success() || status.code() == Some(3010) {
        if fresh {
            stop_new_openvpn_service().await?;
        }
        Ok(())
    } else {
        Err(format!("Installer: {status}"))
    }
}

#[cfg(windows)]
pub async fn uninstall_amneziawg() -> Result<(), String> {
    let script = r#"
$ErrorActionPreference = 'Stop'
$roots = @(
    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$item = Get-ItemProperty $roots -ErrorAction SilentlyContinue |
    Where-Object { $_.DisplayName -like 'AmneziaWG*' } |
    Select-Object -First 1
if (-not $item) { exit 0 }
$code = $item.PSChildName
if ($code -match '^\{[0-9A-Fa-f-]+\}$') {
    $p = Start-Process -FilePath "$env:SystemRoot\System32\msiexec.exe" -ArgumentList @('/x', $code, '/qn', '/norestart') -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0 -and $p.ExitCode -ne 3010 -and $p.ExitCode -ne 1605) { exit $p.ExitCode }
}
exit 0
"#;
    let out = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .creation_flags(0x08000000)
        .output()
        .await
        .map_err(|e| format!("Failed to launch uninstaller: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(if stderr.is_empty() {
            format!("AmneziaWG uninstall failed ({})", out.status)
        } else {
            stderr
        })
    }
}

#[cfg(not(windows))]
pub async fn uninstall_amneziawg() -> Result<(), String> {
    Err("Uninstalling AmneziaWG automatically is only supported on Windows".into())
}

#[cfg(not(windows))]
fn package_command(manager: &str, id: &str) -> Option<&'static [&'static str]> {
    match (manager, id) {
        ("pacman", "openvpn") => Some(&["/usr/bin/pacman", "-S", "--needed", "--noconfirm", "openvpn", "openresolv"]),
        ("pacman", "amneziawg") => Some(&["/usr/bin/pacman", "-S", "--needed", "--noconfirm", "amneziawg-tools", "amneziawg-dkms"]),
        ("apt", "openvpn") => Some(&["/usr/bin/apt-get", "-y", "install", "openvpn"]),
        ("apt", "amneziawg") => Some(&["/usr/bin/apt-get", "-y", "install", "amneziawg-tools", "amneziawg-dkms"]),
        ("dnf", "openvpn") => Some(&["/usr/bin/dnf", "-y", "install", "openvpn"]),
        _ => None,
    }
}

/// Run repository installs in the background with the desktop's normal
/// authorization dialog. Return false if the user needs to review AUR builds.
#[cfg(not(windows))]
pub async fn install(id: &str) -> Result<bool, String> {
    let manager = [("pacman", "/usr/bin/pacman"), ("apt", "/usr/bin/apt-get"), ("dnf", "/usr/bin/dnf")]
        .into_iter().find(|(_, path)| std::path::Path::new(path).is_file())
        .map(|(name, _)| name).ok_or("Unsupported package manager")?;
    let args = package_command(manager, id).ok_or("Component unavailable for this package manager")?;
    let aur = manager == "pacman" && id == "amneziawg" &&
        !Command::new("/usr/bin/pacman").args(["-Si", "amneziawg-tools", "amneziawg-dkms"])
            .output().await.map_err(|e| e.to_string())?.status.success();
    if !aur {
        let result = Command::new("/usr/bin/pkexec").args(args)
            .stdin(std::process::Stdio::null()).output().await.map_err(|e| format!("pkexec: {e}"))?;
        if result.status.success() { return Ok(true); }
        return Err(format!("{}: {}", result.status, String::from_utf8_lossy(&result.stderr).trim()));
    }
    // AUR builds run as the desktop user and require an explicit review.
    let helper = ["/usr/bin/paru", "/usr/bin/yay"].into_iter()
        .find(|bin| std::path::Path::new(bin).is_file())
        .ok_or("AmneziaWG requires paru / yay (AUR)")?;
    let args = [helper, "-S", "--needed", "amneziawg-tools", "amneziawg-dkms"];
    for (terminal, flag) in [
        ("xdg-terminal-exec", ""),
        ("konsole", "-e"),
        ("gnome-terminal", "--"),
        ("kitty", ""),
        ("alacritty", "-e"),
        ("foot", ""),
        ("xterm", "-e"),
    ] {
        let bin = PathBuf::from("/usr/bin").join(terminal);
        if bin.is_file() {
            let mut cmd = Command::new(bin);
            if !flag.is_empty() {
                cmd.arg(flag);
            }
            cmd.args(args).spawn().map_err(|e| e.to_string())?;
            return Ok(false);
        }
    }
    Err("No supported terminal".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn background_packages_are_fixed_and_noninteractive() {
        for manager in ["apt", "pacman", "dnf"] {
            let args = package_command(manager, "openvpn").unwrap();
            assert!(args.contains(&"openvpn"));
            assert!(args.contains(&"-y") || args.contains(&"--noconfirm"));
            assert!(package_command(manager, "openvpn --extra").is_none());
        }
        assert!(package_command("pacman", "amneziawg").unwrap().contains(&"amneziawg-dkms"));
    }

    #[cfg(windows)]
    #[test]
    fn silent_install_preserves_existing_openvpn_features() {
        for fresh in [true, false] {
            let args = openvpn_options(fresh);
            assert!(args.contains(&"--silent") && args.contains(&"--disable-interactivity"));
            assert_eq!(args.iter().any(|a| a.starts_with("REMOVE=")), fresh);
        }
    }
    #[test]
    fn component_version_strings() {
        assert_eq!(
            version("sing-box version 1.14.10").as_deref(),
            Some("1.14.10")
        );
        assert_eq!(version("OpenVPN 2.7.10 x86_64").as_deref(), Some("2.7.10"));
        assert_eq!(
            version("amneziawg-tools v3.1.20260812").as_deref(),
            Some("3.1.20260812")
        );
        assert_eq!(version("unavailable"), None);
    }
    #[cfg(windows)]
    #[tokio::test]
    async fn component_download_check_only() {
        if std::env::var_os("ZHUB_VERIFY_COMPONENT_DOWNLOAD").is_some() {
            let versions = versions(&AppPaths::discover(), true).await.unwrap();
            for id in ["singbox", "amneziawg", "openvpn"] {
                assert!(
                    versions[id]["latest"].as_str().is_some(),
                    "{id}: {versions}"
                );
            }
            let bytes = awg_package().await.unwrap();
            assert!(bytes.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]));
        }
    }
}
