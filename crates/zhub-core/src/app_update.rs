use super::updater::{build_api_client, build_download_client, GithubRelease, ZHUB_REPO_API};
use crate::types::AppUpdateMethod;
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

#[derive(Clone, Copy)]
pub(super) enum PackageTarget {
    WindowsX64,
    LinuxX64,
}

pub(super) fn host_target() -> Option<PackageTarget> {
    if cfg!(all(target_arch = "x86_64", windows)) {
        Some(PackageTarget::WindowsX64)
    } else if cfg!(all(target_arch = "x86_64", target_os = "linux")) {
        Some(PackageTarget::LinuxX64)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", test))]
fn linux_install_method(
    exe: Option<&std::path::Path>,
    pkexec_present: bool,
    native_arch: bool,
) -> AppUpdateMethod {
    use std::path::Path;
    if exe == Some(Path::new("/usr/bin/zhub")) {
        AppUpdateMethod::PackageManager
    } else if native_arch && exe == Some(Path::new("/usr/local/bin/zhub")) {
        if pkexec_present { AppUpdateMethod::Native } else { AppUpdateMethod::MissingPkexec }
    } else {
        AppUpdateMethod::Manual
    }
}

pub(crate) fn local_install_method() -> AppUpdateMethod {
    #[cfg(target_os = "linux")]
    {
        linux_install_method(
            std::env::current_exe().ok().as_deref(),
            crate::platform::is_executable_file(std::path::Path::new("/usr/bin/pkexec")),
            cfg!(target_arch = "x86_64"),
        )
    }
    #[cfg(not(target_os = "linux"))]
    {
        if cfg!(all(windows, target_arch = "x86_64")) {
            AppUpdateMethod::Native
        } else {
            AppUpdateMethod::Manual
        }
    }
}

fn require_native(method: AppUpdateMethod) -> Result<(), String> {
    match method {
        AppUpdateMethod::Native => Ok(()),
        AppUpdateMethod::PackageManager => Err("Use your package manager to update this installation.".into()),
        AppUpdateMethod::MissingPkexec => Err("Install pkexec to enable in-app updates.".into()),
        AppUpdateMethod::Manual => Err("Update this copy manually.".into()),
    }
}

pub(super) fn select(
    release: &GithubRelease,
    current: &str,
    target: Option<PackageTarget>,
) -> Result<(String, String), String> {
    let target = target.ok_or("Unsupported platform")?;
    if release.draft || release.prerelease {
        return Err("No newer stable release".into());
    }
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
    let suffix = match target {
        PackageTarget::WindowsX64 => "Setup-x64.exe",
        PackageTarget::LinuxX64 => "Linux-x86_64.tar.gz",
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

const RECHECK_RELEASE: &str = "Release changed. Check for updates again.";

fn update_http_error(status: Option<reqwest::StatusCode>, detail: &str) -> String {
    if matches!(status, Some(reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::GONE)) {
        RECHECK_RELEASE.into()
    } else {
        detail.into()
    }
}

pub async fn download(tag: &str) -> Result<Package, String> {
    require_native(local_install_method())?;
    let target = host_target();
    if target.is_none() {
        return Err("Unsupported platform".into());
    }
    let release: GithubRelease = build_api_client()
        .map_err(|e| e.to_string())?
        .get(ZHUB_REPO_API)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| update_http_error(e.status(), &e.to_string()))?
        .json()
        .await
        .map_err(|e| e.to_string())?;
    if release.tag_name != tag {
        return Err(RECHECK_RELEASE.into());
    }
    let (url, digest) = select(&release, crate::types::ZHUB_VERSION, target)?;
    let mut res = build_download_client()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| update_http_error(e.status(), "Download failed"))?;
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

#[cfg(windows)]
fn cleanup_stale_windows_installers() {
    let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
        return;
    };
    let cutoff = std::time::SystemTime::now()
        .checked_sub(std::time::Duration::from_secs(3600));
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !(name_str.starts_with("ZHub-update-") && name_str.ends_with(".exe")) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if let (Some(limit), Ok(modified)) = (cutoff, meta.modified()) {
            if modified < limit {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

impl Package {
    pub fn install(&self) -> Result<(), String> {
        require_native(local_install_method())?;
        check(&self.bytes, &self.digest)?;
        #[cfg(windows)]
        cleanup_stale_windows_installers();
        let mut file = tempfile::Builder::new()
            .prefix("ZHub-update-")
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
    fn app_update_contract_rechecks_removed_metadata_or_asset_only() {
        for status in [reqwest::StatusCode::NOT_FOUND, reqwest::StatusCode::GONE] {
            assert_eq!(update_http_error(Some(status), "download interrupted"), RECHECK_RELEASE);
        }
        assert_eq!(update_http_error(None, "offline"), "offline");
        assert_eq!(update_http_error(Some(reqwest::StatusCode::TOO_MANY_REQUESTS), "later"), "later");
    }

    #[test]
    fn stable_update_requires_matching_platform_origin_and_hash() {
        let name = "ZHub-1.2-Setup-x64.exe";
        let mut r:GithubRelease=serde_json::from_value(serde_json::json!({
            "tag_name":"v1.2","assets":[{"name":name,"browser_download_url":format!("{REPO}/v1.2/{name}"),
            "digest":format!("sha256:{}",hex::encode(Sha256::digest(b"ok")))}]
        })).unwrap();
        let (_, hash) = select(&r, "1.1.1", Some(PackageTarget::WindowsX64)).unwrap();
        assert!(check(b"ok", &hash).is_ok());
        assert!(check(b"bad", &hash).is_err());
        assert!(select(&r, "1.2.0", Some(PackageTarget::WindowsX64)).is_err());
        assert!(select(&r, "1.1", Some(PackageTarget::LinuxX64)).is_err());
        r.assets[0].browser_download_url = "https://example.com/file".into();
        assert!(select(&r, "1.1", Some(PackageTarget::WindowsX64)).is_err());
    }
}

#[cfg(test)]
mod local_install_tests {
    use super::*;
    use crate::types::AppUpdateMethod::*;
    use std::path::Path;

    #[test]
    fn old_or_unknown_install_method_is_not_native() {
        let mut old = serde_json::to_value(crate::types::Capabilities::default()).unwrap();
        old.as_object_mut().unwrap().remove("app_update_method");
        let read = |value| serde_json::from_value::<crate::types::Capabilities>(value)
            .unwrap().app_update_method;
        assert_eq!(read(old.clone()), Manual);
        old["app_update_method"] = serde_json::json!("unrecognized");
        assert_eq!(read(old), Manual);
    }

    #[test]
    fn linux_install_method_is_decided_by_gui_executable_before_downloading() {
        for (exe, pkexec, supports_native, expected) in [
            (Some("/usr/local/bin/zhub"), true, true, Native),
            (Some("/usr/local/bin/zhub"), false, true, MissingPkexec),
            (Some("/usr/local/bin/zhub"), true, false, Manual),
            (Some("/usr/bin/zhub"), true, true, PackageManager),
            (Some("/usr/bin/zhub"), false, false, PackageManager),
            (Some("/tmp/portable/zhub"), true, true, Manual),
            (Some("/usr/local/bin/zhub-daemon"), true, true, Manual),
            (Some("/usr/bin/zhub-daemon"), true, true, Manual),
            (None, true, true, Manual),
        ] {
            let method = linux_install_method(exe.map(Path::new), pkexec, supports_native);
            assert_eq!(method, expected);
            assert_eq!(require_native(method).is_ok(), expected == Native);
        }
    }
}
