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

pub fn installed() -> bool {
    #[cfg(windows)]
    {
        // Detection only. Never run a discovered third-party executable with ZHub's privileges.
        let mut roots = vec![];
        if let Some(local) = dirs::data_local_dir() {
            roots.push(local.join("Programs"));
        }
        if let Some(programs) = std::env::var_os("ProgramFiles") {
            roots.push(PathBuf::from(programs));
        }
        roots.iter().any(|root| {
            ["TeleDrive"].iter().any(|dir| {
                ["TeleDrive.exe"]
                    .iter()
                    .any(|file| root.join(dir).join(file).is_file())
            })
        })
    }
    #[cfg(not(windows))]
    {
        destination().is_ok_and(|path| path.is_file())
    }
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

pub async fn install(progress: impl Fn(u8)) -> Result<(), &'static str> {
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
        std::fs::rename(digest, target.with_extension("sha256")).map_err(|_| "storage")?;
        std::fs::rename(path, target).map_err(|_| "storage")?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn open() -> Result<(), &'static str> {
    use std::io::Read;
    let path = destination()?;
    let mut file = std::fs::File::open(&path).map_err(|_| "storage")?;
    let mut hasher = Sha256::new();
    let expected =
        std::fs::read_to_string(path.with_extension("sha256")).map_err(|_| "integrity")?;
    std::io::copy(&mut (&mut file).take(600 * 1024 * 1024 + 1), &mut hasher)
        .map_err(|_| "storage")?;
    if !expected.eq_ignore_ascii_case(&hex::encode(hasher.finalize())) {
        return Err("integrity");
    }
    let mut child = std::process::Command::new(path)
        .spawn()
        .map_err(|_| "launch")?;
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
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
