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

fn version(s: &str) -> Option<String> {
    regex::Regex::new(r"\b[vV]?(\d+\.\d+(?:\.\d+){0,2})\b")
        .ok()?
        .captures(s)?
        .get(1)
        .map(|v| v.as_str().into())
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
            let current = installed_version(id, bin).await;
            let latest = if online {
                updater::fetch_release_latest(&client, url, id)
                    .await
                    .ok()
                    .and_then(|r| version(&r.tag_name))
            } else {
                None
            };
            let update = current
                .as_ref()
                .zip(latest.as_ref())
                .is_some_and(|(a, b)| updater::is_newer_version(a, b));
            json!({"found":found,"current":current,"latest":latest,"update":update})
        }
    };
    let (a, b, c) = tokio::join!(
        check("singbox", sb, updater::SINGBOX_REPO_API),
        check("amneziawg", platform::find_amneziawg(paths), AWG),
        check("openvpn", platform::find_openvpn(paths), OVPN)
    );
    Ok(json!({"singbox":a,"amneziawg":b,"openvpn":c}))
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
pub async fn install(id: &str) -> Result<(), String> {
    let status = match id {
        "amneziawg" => {
            let msi = awg_package().await?;
            let path = std::env::temp_dir().join(format!("zhub-awg-{}.msi", uuid::Uuid::new_v4()));
            platform::atomic_write_bytes(&path, &msi, true).map_err(|e| e.to_string())?;
            let result = Command::new(r"C:\Windows\System32\msiexec.exe")
                .arg("/i")
                .arg(&path)
                .arg("/norestart")
                .status()
                .await;
            let _ = tokio::fs::remove_file(path).await;
            result
        }
        "openvpn" => {
            let exe = std::env::var_os("LOCALAPPDATA")
                .map(PathBuf::from)
                .ok_or("Missing LOCALAPPDATA")?
                .join(r"Microsoft\WindowsApps\winget.exe");
            Command::new(exe)
                .args([
                    "install",
                    "--id",
                    "OpenVPNTechnologies.OpenVPN",
                    "--exact",
                    "--source",
                    "winget",
                    "--interactive",
                ])
                .status()
                .await
        }
        _ => return Err("Invalid component".into()),
    }
    .map_err(|e| e.to_string())?;
    if status.success() || status.code() == Some(3010) {
        Ok(())
    } else {
        Err(format!("Installer: {status}"))
    }
}

#[cfg(not(windows))]
pub async fn install(id: &str) -> Result<(), String> {
    let args: &[&str] = match id {
        "openvpn" => &[
            "/usr/bin/sudo",
            "/usr/bin/pacman",
            "-S",
            "--needed",
            "openvpn",
            "openresolv",
        ],
        "amneziawg" => {
            let helper = if std::path::Path::new("/usr/bin/paru").exists() {
                "/usr/bin/paru"
            } else if std::path::Path::new("/usr/bin/yay").exists() {
                "/usr/bin/yay"
            } else {
                return Err("AmneziaWG requires paru / yay (AUR)".into());
            };
            &[
                helper,
                "-S",
                "--needed",
                "amneziawg-tools",
                "amneziawg-dkms",
            ]
        }
        _ => return Err("Invalid component".into()),
    };
    if !std::path::Path::new("/usr/bin/pacman").exists() {
        return Err("Arch Linux / pacman required".into());
    }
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
            return Ok(());
        }
    }
    Err("No supported terminal".into())
}

#[cfg(test)]
mod tests {
    use super::*;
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
