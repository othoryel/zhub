use super::updater::{build_api_client, build_download_client, GithubRelease, ZHUB_REPO_API};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::Command;

const LIMIT: usize = 128 * 1024 * 1024;
const REPO: &str = "https://github.com/othoryel/zhub/releases/download";

pub struct Package {
    pub tag: String,
    bytes: Vec<u8>,
    digest: String,
}

fn select(
    release: &GithubRelease,
    current: &str,
    windows: bool,
) -> Result<(String, String), String> {
    let v = release
        .tag_name
        .strip_prefix('v')
        .ok_or("Invalid release tag")?;
    let parsed = semver::Version::parse(&if v.matches('.').count() == 1 {
        format!("{v}.0")
    } else {
        v.into()
    })
    .map_err(|_| "Invalid version")?;
    if !parsed.pre.is_empty()
        || !parsed.build.is_empty()
        || !super::updater::is_newer_version(current, v)
    {
        return Err("No newer stable release".into());
    }
    let suffix = if windows {
        "Setup-x64.exe"
    } else {
        "Linux-x86_64.tar.gz"
    };
    let name = format!("ZHub-{v}-{suffix}");
    let url = format!("{REPO}/v{v}/{name}");
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == name && a.browser_download_url == url)
        .ok_or("Release package unavailable")?;
    let digest = asset
        .digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or("Missing GitHub SHA-256")?;
    Ok((url, digest.to_ascii_lowercase()))
}

fn check(bytes: &[u8], digest: &str) -> Result<(), String> {
    if bytes.is_empty() || hex::encode(Sha256::digest(bytes)) != digest {
        return Err("SHA-256 mismatch".into());
    }
    Ok(())
}

pub async fn download(tag: &str) -> Result<Package, String> {
    if !cfg!(all(
        target_arch = "x86_64",
        any(windows, target_os = "linux")
    )) {
        return Err("Unsupported platform".into());
    }
    let release: GithubRelease = build_api_client()
        .map_err(|e| e.to_string())?
        .get(ZHUB_REPO_API)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| e.to_string())?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if release.tag_name != tag {
        return Err("Release changed. Check for updates again.".into());
    }
    let (url, digest) = select(&release, crate::types::ZHUB_VERSION, cfg!(windows))?;
    let mut res = build_download_client()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|_| "Download failed")?;
    let mut bytes = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|_| "Download interrupted")? {
        if bytes.len() + chunk.len() > LIMIT {
            return Err("Package too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    check(&bytes, &digest)?;
    Ok(Package {
        tag: tag.to_owned(),
        bytes,
        digest,
    })
}

impl Package {
    pub fn install(&self) -> Result<(), String> {
        check(&self.bytes, &self.digest)?;
        let mut file = tempfile::Builder::new()
            .prefix("ZHub-")
            .suffix(if cfg!(windows) { ".exe" } else { ".tar.gz" })
            .tempfile()
            .map_err(|e| e.to_string())?;
        file.write_all(&self.bytes).map_err(|e| e.to_string())?;
        let path = file.into_temp_path();
        #[cfg(windows)]
        {
            Command::new(&path).spawn().map_err(|e| e.to_string())?;
            // Setup closes the running app. Keep its file alive until then.
            path.keep().map_err(|e| e.to_string())?;
            Ok(())
        }
        #[cfg(not(windows))]
        {
            if std::env::current_exe().ok().as_deref()
                != Some(std::path::Path::new("/usr/local/bin/zhub"))
            {
                return Err("Linux update requires a system installation in /usr/local/bin".into());
            }
            if !std::path::Path::new("/usr/bin/pkexec").is_file() {
                return Err("Не найден pkexec. Установите pkexec (Debian/Ubuntu) или polkit (Arch/Fedora) и повторите установку.".into());
            }
            // Copy into a root-only directory and check again before extracting.
            let status = Command::new("/usr/bin/pkexec")
                .args([
                    "/bin/bash",
                    "-c",
                    r#"
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
d=$(mktemp -d /var/tmp/zhub.XXXXXXXX)
trap 'rm -rf -- "$d"' EXIT
cd "$d"
cp -- "$1" package.tar.gz
printf '%s  package.tar.gz\n' "$2" | sha256sum --check -
tar --no-same-owner -xzf package.tar.gz
export ZHUB_TARGET_UID="${PKEXEC_UID:?}" ZHUB_BIN_DIR="$d/ZHub/bin"
export ZHUB_TARGET_USER="$(id -nu "$PKEXEC_UID")"
bash ZHub/scripts/install-linux.sh --internal-install
"#,
                    "zhub-update",
                ])
                .arg(&path)
                .arg(&self.digest)
                .status()
                .map_err(|e| e.to_string())?;
            match status.code() {
                Some(0) => {}
                Some(126) => return Err("Установка отменена.".into()),
                Some(127) => return Err("Нет разрешения. Проверьте, запущен ли агент Polkit в графической сессии.".into()),
                _ => return Err(format!("Установщик ZHub завершился с ошибкой ({status}).")),
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_update_requires_matching_platform_origin_and_hash() {
        let name = "ZHub-1.2-Setup-x64.exe";
        let mut r:GithubRelease=serde_json::from_value(serde_json::json!({
            "tag_name":"v1.2","assets":[{"name":name,"browser_download_url":format!("{REPO}/v1.2/{name}"),
            "digest":format!("sha256:{}",hex::encode(Sha256::digest(b"ok")))}]
        })).unwrap();
        let (_, hash) = select(&r, "1.1.1", true).unwrap();
        assert!(check(b"ok", &hash).is_ok());
        assert!(check(b"bad", &hash).is_err());
        assert!(select(&r, "1.2.0", true).is_err());
        assert!(select(&r, "1.1", false).is_err());
        r.assets[0].browser_download_url = "https://example.com/file".into();
        assert!(select(&r, "1.1", true).is_err());
    }
}
