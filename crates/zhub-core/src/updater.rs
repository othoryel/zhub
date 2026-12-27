use crate::error::{ZhubError, ZhubResult};
use crate::platform::{atomic_write_bytes, detect_zapret_install_for_engine, AppPaths};
use crate::types::{
    DownloadProgress, StrategyUpdateReport, UpdateStatus, UpstreamStrategyItem,
    ZapretInstallStatus, ZHUB_VERSION,
};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use rand::Rng;
use reqwest::redirect::Policy;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tar::{Archive, EntryType};
use url::Url;


pub const ZHUB_REPO_API: &str = "https://api.github.com/repos/othoryel/zhub/releases/latest";
pub const ZHUB_TAGS_API: &str = "https://api.github.com/repos/othoryel/zhub/tags";
pub const ZAPRET_REPO_API: &str = "https://api.github.com/repos/bol-van/zapret/releases/latest";
pub const ZAPRET2_REPO_API: &str = "https://api.github.com/repos/bol-van/zapret2/releases/latest";
pub const SINGBOX_REPO_API: &str = "https://api.github.com/repos/Leadaxe/sing-box-lx/releases/latest";
const SINGBOX_DOWNLOAD_PREFIX: &str = "https://github.com/Leadaxe/sing-box-lx/releases/download/";

const USER_AGENT: &str = concat!("zhub/", env!("CARGO_PKG_VERSION"));
const GITHUB_ACCEPT: &str = "application/vnd.github+json";
const API_TIMEOUT_SECS: u64 = 12;
const DOWNLOAD_TIMEOUT_SECS: u64 = 180;
const MAX_SHA256SUM_BYTES: usize = 64 * 1024;
const MAX_ARCHIVE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BINARY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_SINGBOX_BYTES: u64 = 128 * 1024 * 1024;
const MAX_FAKE_BIN_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LUA_FILE_BYTES: u64 = 2 * 1024 * 1024;
const PROGRESS_EMIT_INTERVAL_BYTES: u64 = 256 * 1024;
const ZAPRET_DOWNLOAD_PREFIX: &str = "https://github.com/bol-van/zapret/releases/download/";
const ZAPRET2_DOWNLOAD_PREFIX: &str = "https://github.com/bol-van/zapret2/releases/download/";


#[derive(Debug, Deserialize)]
pub(super) struct GithubRelease {
    #[serde(default)]
    pub(super) tag_name: String,
    #[serde(default)]
    pub(super) draft: bool,
    #[serde(default)]
    pub(super) prerelease: bool,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    pub(super) assets: Vec<GithubAsset>,
}

#[derive(Debug, Deserialize)]
pub(super) struct GithubAsset {
    #[serde(default)]
    pub(super) name: String,
    #[serde(default)]
    pub(super) browser_download_url: String,
    #[serde(default)]
    pub(super) digest: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GithubTag {
    #[serde(default)]
    name: String,
}

struct TempFileGuard(PathBuf);

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
    out.push('…');
    out
}

fn parse_semver_lenient(raw: &str) -> Option<semver::Version> {
    let s = raw.trim();
    let s = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);
    if s.is_empty() {
        return None;
    }
    let split_idx = s.find(['-', '+']).unwrap_or(s.len());
    let (core, suffix) = s.split_at(split_idx);
    let parts: Vec<&str> = core.split('.').collect();
    let normalized_core = match parts.len() {
        1 => format!("{}.0.0", parts[0]),
        2 => format!("{}.{}.0", parts[0], parts[1]),
        3 => core.to_string(),
        _ => return None,
    };
    semver::Version::parse(&format!("{normalized_core}{suffix}")).ok()
}

fn parse_numeric_version(raw: &str) -> Option<(Vec<u64>, bool)> {
    let s = raw.trim();
    let s = s
        .strip_prefix('v')
        .or_else(|| s.strip_prefix('V'))
        .unwrap_or(s);
    if s.is_empty() {
        return None;
    }

    let split_idx = s.find(['-', '+']).unwrap_or(s.len());
    let (core, suffix) = s.split_at(split_idx);
    let mut parts = Vec::new();
    for part in core.split('.') {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(part.parse::<u64>().ok()?);
    }
    if parts.is_empty() {
        return None;
    }
    let is_prerelease = suffix.starts_with('-');
    Some((parts, is_prerelease))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    if let (Some(cur), Some(lat)) = (parse_semver_lenient(current), parse_semver_lenient(latest)) {
        return lat > cur;
    }
    let Some((cur_parts, cur_pre)) = parse_numeric_version(current) else {
        return false;
    };
    let Some((lat_parts, lat_pre)) = parse_numeric_version(latest) else {
        return false;
    };
    let len = cur_parts.len().max(lat_parts.len());
    for i in 0..len {
        let a = cur_parts.get(i).copied().unwrap_or(0);
        let b = lat_parts.get(i).copied().unwrap_or(0);
        if b != a {
            return b > a;
        }
    }
    cur_pre && !lat_pre
}

pub fn parse_sha256sum_txt(text: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() < 66 {
            continue;
        }
        let Some(hash_part) = line.get(..64) else {
            continue;
        };
        if !hash_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let rest = &line[64..];
        if !rest.starts_with(' ') && !rest.starts_with('\t') {
            continue;
        }
        let mut path_part = rest.trim_start_matches([' ', '\t']);
        if let Some(stripped) = path_part.strip_prefix('*') {
            path_part = stripped;
        }
        let mut normalized = path_part.trim().replace('\\', "/");
        while let Some(stripped) = normalized.strip_prefix("./") {
            normalized = stripped.to_string();
        }
        if !normalized.is_empty() {
            map.insert(normalized, hash_part.to_ascii_lowercase());
        }
    }
    map
}

fn is_allowed_github_download_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "github.com" || lower == "api.github.com" || lower.ends_with(".githubusercontent.com")
}

pub(crate) fn build_github_client(timeout_secs: u64) -> ZhubResult<reqwest::Client> {
    crate::init_crypto_provider();
    let redirect_policy = Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects");
        }
        let url = attempt.url();
        if url.scheme() != "https" {
            return attempt.error("Blocked non-HTTPS redirect");
        }
        match url.host_str() {
            Some(host) if is_allowed_github_download_host(host) => attempt.follow(),
            _ => attempt.error("Blocked redirect to untrusted host"),
        }
    });

    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(timeout_secs))
        .redirect(redirect_policy)
        .build()
        .map_err(|e| ZhubError::Network(format!("Failed to initialize GitHub HTTP client: {e}")))
}

pub(crate) async fn read_bounded_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> ZhubResult<Vec<u8>> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(ZhubError::Security(format!(
                "{label} response exceeds {max_bytes} byte safety limit"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ZhubError::Network(format!("Failed to read {label}: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(ZhubError::Security(format!(
                "{label} response exceeds {max_bytes} byte safety limit"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub(super) fn validate_download_url_prefix(raw_url: &str, allowed_prefix: &str) -> ZhubResult<Url> {
    let raw_lower = raw_url.to_ascii_lowercase();
    if raw_url.contains("..")
        || raw_url.contains('\\')
        || raw_lower.contains("%2e")
        || raw_lower.contains("%2f")
        || raw_lower.contains("%5c")
    {
        return Err(ZhubError::Security(
            "Download URL path contains traversal".to_string(),
        ));
    }
    if !raw_url.starts_with(allowed_prefix) {
        return Err(ZhubError::Security(format!(
            "Untrusted download URL (must start with {allowed_prefix}): {raw_url}"
        )));
    }
    let parsed = Url::parse(raw_url)
        .map_err(|e| ZhubError::Security(format!("Invalid download URL: {e}")))?;
    if parsed.scheme() != "https" {
        return Err(ZhubError::Security(
            "Download URL must use HTTPS".to_string(),
        ));
    }
    if parsed.host_str() != Some("github.com") {
        return Err(ZhubError::Security(
            "Download URL host must be github.com".to_string(),
        ));
    }
    if parsed.path().contains("..") || !parsed.as_str().starts_with(allowed_prefix) {
        return Err(ZhubError::Security(
            "Download URL path contains traversal".to_string(),
        ));
    }
    Ok(parsed)
}

fn validate_zapret_download_url(raw_url: &str) -> ZhubResult<Url> {
    validate_download_url_prefix(raw_url, ZAPRET_DOWNLOAD_PREFIX)
}

fn validate_zapret2_download_url(raw_url: &str) -> ZhubResult<Url> {
    validate_download_url_prefix(raw_url, ZAPRET2_DOWNLOAD_PREFIX)
}

pub(super) fn build_api_client() -> ZhubResult<reqwest::Client> {
    crate::init_crypto_provider();
    let redirect_policy = Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects");
        }
        let url = attempt.url();
        let host = url.host_str().unwrap_or("");
        if url.scheme() != "https"
            || !matches!(
                host,
                "api.github.com"
                    | "github.com"
                    | "objects.githubusercontent.com"
                    | "release-assets.githubusercontent.com"
                    | "codeload.github.com"
            )
        {
            return attempt.error("Redirect target is not an allowed HTTPS GitHub host");
        }
        attempt.follow()
    });
    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(API_TIMEOUT_SECS))
        .redirect(redirect_policy)
        .build()
        .map_err(|e| ZhubError::Network(format!("Failed to initialize HTTP client: {e}")))
}

pub(super) fn build_download_client() -> ZhubResult<reqwest::Client> {
    crate::init_crypto_provider();
    let redirect_policy = Policy::custom(|attempt| {
        if attempt.previous().len() >= 5 {
            return attempt.error("Too many redirects");
        }
        let url = attempt.url();
        if url.scheme() != "https" {
            return attempt.error("Blocked non-HTTPS redirect");
        }
        match url.host_str() {
            Some(host) if is_allowed_github_download_host(host) => attempt.follow(),
            _ => attempt.error("Blocked redirect to untrusted host"),
        }
    });

    reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(DOWNLOAD_TIMEOUT_SECS))
        .redirect(redirect_policy)
        .build()
        .map_err(|e| ZhubError::Network(format!("Failed to initialize download client: {e}")))
}

fn read_installed_zapret_version(paths: &AppPaths) -> Option<String> {
    let text = fs::read_to_string(paths.zapret_dir.join("zapret_version.txt")).ok()?;
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn read_installed_zapret2_version(paths: &AppPaths) -> Option<String> {
    let text = fs::read_to_string(paths.zapret2_dir.join("zapret2_version.txt")).ok()?;
    let trimmed = text.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

pub(crate) const RELEASE_POLL: Duration = Duration::from_secs(120);

const LATEST_PAGE: &str = "https://github.com/othoryel/zhub/releases/latest";
const TAG_PAGE: &str = "https://github.com/othoryel/zhub/releases/tag/";

fn stable_app_version(tag: &str) -> Option<semver::Version> {
    let raw = tag.strip_prefix('v')?;
    if !(2..=3).contains(&raw.split('.').count())
        || !raw.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return None;
    }
    parse_semver_lenient(raw)
}

pub(crate) fn newer_stable_app_tag(current: &str, tag: &str) -> bool {
    stable_app_version(tag).is_some() && is_newer_version(current, tag)
}

fn release_tag(location: &str) -> Option<&str> {
    let tag = location.strip_prefix(TAG_PAGE)?;
    stable_app_version(tag)?;
    Some(tag)
}

/// The public "latest" link redirects to a tag. Do not fetch the HTML or
/// spend the shared, unauthenticated API quota on unchanged releases.
pub(crate) async fn poll_release(current: Option<&str>) -> Result<Option<String>, Duration> {
    crate::init_crypto_provider();
    let client = reqwest::Client::builder()
        .user_agent(USER_AGENT)
        .timeout(Duration::from_secs(API_TIMEOUT_SECS))
        .redirect(Policy::none())
        .build().map_err(|_| RELEASE_POLL)?;
    poll_page(&client, LATEST_PAGE, current).await
}

async fn poll_page(
    client: &reqwest::Client,
    url: &str,
    current: Option<&str>,
) -> Result<Option<String>, Duration> {
    let response = client.head(url).send().await.map_err(|_| RELEASE_POLL)?;
    let headers = response.headers();
    if let Some(wait) = headers.get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<u64>().ok()) {
        return Err(Duration::from_secs(wait.max(RELEASE_POLL.as_secs())));
    }
    if matches!(response.status().as_u16(), 403 | 429) {
        return Err(Duration::from_secs(900));
    }
    if !response.status().is_redirection() { return Err(RELEASE_POLL); }
    let tag = headers.get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok()).and_then(release_tag).ok_or(RELEASE_POLL)?;
    Ok((current != Some(tag)).then(|| tag.to_owned()))
}

// Only a changed HEAD needs one metadata check. Never spend the API quota
// polling an unchanged tag, nor apply another tag's metadata to this one.
pub(crate) async fn polled_package_is_available(expected_tag: &str) -> bool {
    let Ok(client) = build_api_client() else { return false };
    let Ok(release) = fetch_release_latest(&client, ZHUB_REPO_API, "zhub").await else { return false };
    release.tag_name == expected_tag
        && crate::app_update::select(&release, ZHUB_VERSION, crate::app_update::host_target()).is_ok()
}

struct AppReleaseInfo {
    tag: String,
    url: String,
    notes: String,
    installable_tag: Option<String>,
}

fn app_release_info(
    release: &GithubRelease,
    current: &str,
    target: Option<crate::app_update::PackageTarget>,
) -> Option<AppReleaseInfo> {
    let tag = release.tag_name.as_str();
    stable_app_version(tag)?;
    if release.draft || release.prerelease { return None; }
    // Same exact platform, origin and digest contract used by download().
    let eligible = crate::app_update::select(release, current, target).is_ok();
    Some(AppReleaseInfo {
        tag: tag.to_owned(),
        url: format!("{TAG_PAGE}{tag}"),
        notes: release.body.as_deref().map(|b| truncate_chars(b, 800)).unwrap_or_default(),
        installable_tag: eligible.then(|| tag.to_owned()),
    })
}

fn tag_only_info(tags: Vec<GithubTag>) -> Option<AppReleaseInfo> {
    let (_, tag) = tags.into_iter().filter_map(|t| {
        let version = stable_app_version(&t.name)?;
        Some((version, t.name))
    }).max_by(|a, b| a.0.cmp(&b.0))?;
    Some(AppReleaseInfo {
        tag,
        url: "https://github.com/othoryel/zhub/tags".into(),
        notes: String::new(),
        // A Git tag is a discovery hint, never a package manifest.
        installable_tag: None,
    })
}

async fn fetch_zhub_latest(client: &reqwest::Client) -> Result<AppReleaseInfo, String> {
    fetch_zhub_latest_from(client, ZHUB_REPO_API, ZHUB_TAGS_API).await
}

async fn fetch_zhub_latest_from(
    client: &reqwest::Client,
    releases: &str,
    tags_url: &str,
) -> Result<AppReleaseInfo, String> {
    let resp = client
        .get(releases)
        .header(reqwest::header::ACCEPT, GITHUB_ACCEPT)
        .send()
        .await
        .map_err(|e| format!("zhub release check failed: {e}"))?;

    if resp.status().is_success() {
        if let Ok(rel) = resp.json::<GithubRelease>().await {
            if let Some(info) = app_release_info(&rel, ZHUB_VERSION, crate::app_update::host_target()) {
                return Ok(info);
            }
        }
    } else if matches!(resp.status().as_u16(), 403 | 429) {
        if let Some(rel) = fetch_release_page_fallback(client, releases).await {
            if let Some(info) = app_release_info(
                &rel,
                ZHUB_VERSION,
                crate::app_update::host_target(),
            ) {
                return Ok(info);
            }
        }
        return Err(format!("zhub release API returned HTTP {}", resp.status()));
    } else if resp.status() != reqwest::StatusCode::NOT_FOUND {
        return Err(format!("zhub release API returned HTTP {}", resp.status()));
    }

    // Fallback to tags API when releases/latest is 404 or empty
    let tags_resp = client
        .get(tags_url)
        .header(reqwest::header::ACCEPT, GITHUB_ACCEPT)
        .send()
        .await
        .map_err(|e| format!("zhub tags check failed: {e}"))?;

    if !tags_resp.status().is_success() {
        return Err(format!(
            "zhub tags API returned HTTP {}",
            tags_resp.status()
        ));
    }

    let tags: Vec<GithubTag> = tags_resp
        .json()
        .await
        .map_err(|e| format!("zhub tags parse failed: {e}"))?;

    tag_only_info(tags).ok_or_else(|| "No stable ZHub tags found".to_owned())
}

pub(super) async fn fetch_release_latest(
    client: &reqwest::Client,
    api_url: &str,
    label: &str,
) -> Result<GithubRelease, String> {
    let resp = client
        .get(api_url)
        .header(reqwest::header::ACCEPT, GITHUB_ACCEPT)
        .send()
        .await
        .map_err(|e| format!("{label} release check failed: {e}"))?;

    if !resp.status().is_success() {
        if matches!(resp.status().as_u16(), 403 | 429) {
            if let Some(release) = fetch_release_page_fallback(client, api_url).await {
                return Ok(release);
            }
        }
        return Err(format!(
            "{label} release API returned HTTP {}",
            resp.status()
        ));
    }

    let rel: GithubRelease = resp
        .json()
        .await
        .map_err(|e| format!("{label} release parse failed: {e}"))?;

    if rel.tag_name.trim().is_empty() {
        return Err(format!("{label} release missing tag_name"));
    }
    Ok(rel)
}

async fn fetch_release_page_fallback(
    client: &reqwest::Client,
    api_url: &str,
) -> Option<GithubRelease> {
    let page_url = github_release_page_url(api_url)?;
    let page = client.get(page_url).send().await.ok()?;
    if !page.status().is_success() {
        return None;
    }
    let tag = release_tag_from_url(page.url())?;
    Some(GithubRelease {
        tag_name: tag,
        draft: false,
        prerelease: false,
        html_url: page.url().to_string(),
        body: None,
        assets: Vec::new(),
    })
}

fn github_release_page_url(api_url: &str) -> Option<String> {
    let repo = api_url
        .strip_prefix("https://api.github.com/repos/")?
        .strip_suffix("/releases/latest")?;
    if repo.is_empty() || repo.contains('/') && repo.split('/').count() != 2 {
        return None;
    }
    Some(format!("https://github.com/{repo}/releases/latest"))
}

fn release_tag_from_url(url: &Url) -> Option<String> {
    if url.scheme() != "https" || url.host_str() != Some("github.com") {
        return None;
    }
    let parts: Vec<_> = url.path_segments()?.collect();
    if parts.len() >= 4
        && parts[parts.len() - 2] == "tag"
        && parts[0] != ""
        && parts[1] != ""
        && parts[2] == "releases"
    {
        let tag = parts.last()?.trim();
        if !tag.is_empty() {
            return Some(tag.to_string());
        }
    }
    None
}

fn is_github_rate_limit_error(error: &str) -> bool {
    error.contains("HTTP 403") || error.contains("HTTP 429")
}

async fn fetch_zapret_latest(client: &reqwest::Client) -> Result<GithubRelease, String> {
    fetch_release_latest(client, ZAPRET_REPO_API, "zapret").await
}

async fn fetch_zapret2_latest(client: &reqwest::Client) -> Result<GithubRelease, String> {
    fetch_release_latest(client, ZAPRET2_REPO_API, "zapret2").await
}

async fn fetch_singbox_latest(client: &reqwest::Client) -> Result<GithubRelease, String> {
    fetch_release_latest(client, SINGBOX_REPO_API, "sing-box").await
}

fn find_release_archive_asset_with_ext<'a>(
    rel: &'a GithubRelease,
    prefix: &str,
    ext: &str,
) -> Option<&'a GithubAsset> {
    let tag = rel.tag_name.trim();
    let exact = format!("{prefix}-{tag}{ext}");
    rel.assets
        .iter()
        .find(|a| a.name == exact)
        .or_else(|| {
            let stripped = tag
                .strip_prefix('v')
                .or_else(|| tag.strip_prefix('V'))
                .unwrap_or(tag);
            let alt = format!("{prefix}-v{stripped}{ext}");
            let alt2 = format!("{prefix}-{stripped}{ext}");
            rel.assets
                .iter()
                .find(|a| a.name == alt || a.name == alt2)
        })
        .or_else(|| {
            let pfx = format!("{prefix}-");
            rel.assets
                .iter()
                .find(|a| {
                    a.name.starts_with(&pfx)
                        && a.name.ends_with(ext)
                        && !a.name.to_ascii_lowercase().contains("openwrt")
                })
                .or_else(|| {
                    rel.assets
                        .iter()
                        .find(|a| a.name.starts_with(&pfx) && a.name.ends_with(ext))
                })
        })
}

fn find_release_archive_asset_for_platform<'a>(
    rel: &'a GithubRelease,
    prefix: &str,
    prefer_tar_gz: bool,
) -> Option<&'a GithubAsset> {
    if prefer_tar_gz {
        find_release_archive_asset_with_ext(rel, prefix, ".tar.gz")
            .or_else(|| find_release_archive_asset_with_ext(rel, prefix, ".zip"))
    } else {
        find_release_archive_asset_with_ext(rel, prefix, ".zip")
            .or_else(|| find_release_archive_asset_with_ext(rel, prefix, ".tar.gz"))
    }
}

fn find_release_archive_asset<'a>(rel: &'a GithubRelease, prefix: &str) -> Option<&'a GithubAsset> {
    find_release_archive_asset_for_platform(rel, prefix, cfg!(not(target_os = "windows")))
}

fn find_zapret_archive_asset(rel: &GithubRelease) -> Option<&GithubAsset> {
    find_release_archive_asset(rel, "zapret")
}

fn find_zapret2_archive_asset(rel: &GithubRelease) -> Option<&GithubAsset> {
    find_release_archive_asset(rel, "zapret2")
}

pub async fn check_all_updates(
    paths: &AppPaths,
    installed_zapret_version: Option<&str>,
) -> UpdateStatus {
    check_all_updates_for_engine(paths, "zapret2", None, installed_zapret_version).await
}

pub async fn check_all_updates_for_engine(
    paths: &AppPaths,
    active_engine: &str,
    v1_installed: Option<&str>,
    v2_installed: Option<&str>,
) -> UpdateStatus {
    let active_is_v2 = active_engine != "zapret1";

    let v1_ver = v1_installed
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| read_installed_zapret_version(paths));
    let v2_ver = v2_installed
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| read_installed_zapret2_version(paths));

    let mut status = UpdateStatus {
        zhub_current: ZHUB_VERSION.to_string(),
        zapret_installed: if active_is_v2 {
            v2_ver.clone()
        } else {
            v1_ver.clone()
        },
        zapret2_installed: v2_ver.clone(),
        zapret_release_url: if active_is_v2 {
            "https://github.com/bol-van/zapret2/releases".to_string()
        } else {
            "https://github.com/bol-van/zapret/releases".to_string()
        },
        zapret2_release_url: "https://github.com/bol-van/zapret2/releases".to_string(),
        checked_at: Some(unix_now()),
        ..UpdateStatus::default()
    };

    let (singbox_ver, singbox_needs_lx) = crate::components::installed_singbox_version(paths).await;
    status.singbox_installed = singbox_ver.clone();
    status.singbox_release_url = "https://github.com/Leadaxe/sing-box-lx/releases".to_string();

    let client = match build_api_client() {
        Ok(c) => c,
        Err(e) => {
            status.error = e.to_string();
            return status;
        }
    };

    let (zhub_res, zapret2_res, zapret1_res, singbox_res) = tokio::join!(
        fetch_zhub_latest(&client),
        fetch_zapret2_latest(&client),
        fetch_zapret_latest(&client),
        fetch_singbox_latest(&client)
    );

    let mut errors = Vec::new();

    match zhub_res {
        Ok(info) => {
            status.zhub_update_available = is_newer_version(ZHUB_VERSION, &info.tag);
            status.zhub_latest = Some(info.tag);
            status.zhub_release_url = info.url;
            status.zhub_release_notes = info.notes;
            status.zhub_installable_tag = info.installable_tag;
        }
        Err(err) if !is_github_rate_limit_error(&err) => errors.push(err),
        Err(_) => {}
    }

    let mut v2_asset_name = String::new();
    match zapret2_res {
        Ok(rel) => {
            let tag = rel.tag_name.trim().to_string();
            let asset = find_zapret2_archive_asset(&rel);
            status.zapret2_update_available = status
                .zapret2_installed
                .as_deref()
                .map(|cur| is_newer_version(cur, &tag))
                .unwrap_or(false)
                && asset.is_some();
            status.zapret2_latest = Some(tag);
            if !rel.html_url.trim().is_empty() {
                status.zapret2_release_url = rel.html_url.clone();
            }
            if let Some(asset) = asset {
                v2_asset_name = asset.name.clone();
            }
        }
        Err(err) if !is_github_rate_limit_error(&err) => errors.push(err),
        Err(_) => {}
    }

    let mut v1_latest: Option<String> = None;
    let mut v1_update_available = false;
    let mut v1_release_url = "https://github.com/bol-van/zapret/releases".to_string();
    let mut v1_asset_name = String::new();
    match zapret1_res {
        Ok(rel) => {
            let tag = rel.tag_name.trim().to_string();
            let asset = find_zapret_archive_asset(&rel);
            v1_update_available = v1_ver
                .as_deref()
                .map(|cur| is_newer_version(cur, &tag))
                .unwrap_or(false)
                && asset.is_some();
            v1_latest = Some(tag);
            if !rel.html_url.trim().is_empty() {
                v1_release_url = rel.html_url.clone();
            }
            if let Some(asset) = asset {
                v1_asset_name = asset.name.clone();
            }
        }
        Err(err) if !is_github_rate_limit_error(&err) => errors.push(err),
        Err(_) => {}
    }

    // Mirror active engine into primary zapret_* fields
    if active_is_v2 {
        status.zapret_installed = status.zapret2_installed.clone();
        status.zapret_latest = status.zapret2_latest.clone();
        status.zapret_update_available = status.zapret2_update_available;
        status.zapret_release_url = status.zapret2_release_url.clone();
        status.zapret_asset_name = v2_asset_name;
    } else {
        status.zapret_installed = v1_ver;
        status.zapret_latest = v1_latest;
        status.zapret_update_available = v1_update_available;
        status.zapret_release_url = v1_release_url;
        status.zapret_asset_name = v1_asset_name;
    }

    match singbox_res {
        Ok(rel) => {
            let latest = crate::components::version(&rel.tag_name)
                .unwrap_or_else(|| rel.tag_name.trim().to_string());
            status.singbox_update_available = singbox_needs_lx
                || singbox_ver
                    .as_deref()
                    .is_some_and(|cur| is_newer_version(cur, &latest));
            status.singbox_update_available &= !rel.assets.is_empty();
            status.singbox_latest = Some(latest);
            if !rel.html_url.trim().is_empty() {
                status.singbox_release_url = rel.html_url;
            }
        }
        Err(err) if !is_github_rate_limit_error(&err) => {
            status.singbox_update_available = singbox_needs_lx;
            errors.push(err);
        }
        Err(_) => {
            status.singbox_update_available = singbox_needs_lx;
        }
    }

    if !errors.is_empty() {
        status.error = errors.join("; ");
    }

    status
}

#[cfg_attr(windows, allow(dead_code))]
fn linux_zapret_arch_dir(arch: &str) -> ZhubResult<&'static str> {
    match arch {
        "x86_64" => Ok("linux-x86_64"),
        "aarch64" => Ok("linux-arm64"),
        "arm" => Ok("linux-arm"),
        "x86" => Ok("linux-x86"),
        other => Err(ZhubError::Platform(format!(
            "Unsupported Linux architecture: {other}"
        ))),
    }
}

fn target_binary_spec_for_engine(is_v2: bool) -> ZhubResult<(&'static str, &'static [&'static str])> {
    #[cfg(target_os = "windows")]
    {
        if is_v2 {
            Ok((
                "windows-x86_64",
                &[
                    "winws2.exe",
                    "WinDivert.dll",
                    "WinDivert64.sys",
                    "cygwin1.dll",
                ],
            ))
        } else {
            Ok((
                "windows-x86_64",
                &[
                    "winws.exe",
                    "WinDivert.dll",
                    "WinDivert64.sys",
                    "cygwin1.dll",
                ],
            ))
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let arch_dir = linux_zapret_arch_dir(std::env::consts::ARCH)?;
        if is_v2 {
            Ok((arch_dir, &["nfqws2"]))
        } else {
            Ok((arch_dir, &["nfqws"]))
        }
    }
}

#[cfg(test)]
fn target_binary_spec() -> (&'static str, &'static [&'static str]) {
    target_binary_spec_for_engine(false).expect("supported test target architecture")
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    bool::from(ab.ct_eq(bb))
}

fn lookup_archive_expected_hash<'a>(
    hashes: &'a HashMap<String, String>,
    archive_name: &str,
) -> Option<&'a str> {
    if let Some(h) = hashes.get(archive_name) {
        return Some(h.as_str());
    }
    for (k, v) in hashes {
        if k.rsplit('/').next() == Some(archive_name) {
            return Some(v.as_str());
        }
    }
    None
}

// Zapret releases may list only the extracted binaries in sha256sum.txt.
// Bind the whole archive to its selected official GitHub release asset.
fn resolve_zapret_hashes(
    manifest: &str,
    name: &str,
    digest: Option<&str>,
) -> ZhubResult<HashMap<String, String>> {
    let mut hashes = parse_sha256sum_txt(manifest);
    if hashes.is_empty() {
        return Err(ZhubError::Security("Empty Zapret checksum manifest".into()));
    }
    let asset_hash = parse_github_asset_sha256_digest(digest);
    match (lookup_archive_expected_hash(&hashes, name), asset_hash) {
        (Some(listed), Some(asset)) if !constant_time_hex_eq(listed, &asset) => {
            return Err(ZhubError::Security(format!("Conflicting SHA-256 checksums for {name}")));
        }
        (None, Some(asset)) => {
            hashes.insert(name.to_owned(), asset);
        }
        (None, None) => {
            return Err(ZhubError::Security(format!("No verified SHA-256 checksum for {name}")));
        }
        _ => {}
    }
    Ok(hashes)
}

fn verify_archive_sha256(
    archive_name: &str,
    computed_hex: &str,
    hashes: &HashMap<String, String>,
) -> ZhubResult<()> {
    let expected = lookup_archive_expected_hash(hashes, archive_name).ok_or_else(|| {
        ZhubError::Security(format!(
            "Missing SHA-256 entry in sha256sum.txt for archive {archive_name} — refusing unverified install"
        ))
    })?;
    if !constant_time_hex_eq(computed_hex, expected) {
        return Err(ZhubError::Security(format!(
            "Archive SHA-256 mismatch for {archive_name}: expected {expected}, got {computed_hex}"
        )));
    }
    Ok(())
}

#[cfg(test)]
fn verify_archive_file_sha256(
    archive_path: &Path,
    archive_name: &str,
    hashes: &HashMap<String, String>,
) -> ZhubResult<()> {
    let mut file = File::open(archive_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let computed = hex::encode(hasher.finalize());
    verify_archive_sha256(archive_name, &computed, hashes)
}

fn sanitize_archive_rel_path(raw: &Path) -> Option<PathBuf> {
    let raw_str = raw.to_string_lossy();
    if raw_str.is_empty()
        || raw_str.contains('\0')
        || raw_str.starts_with('/')
        || raw_str.starts_with('\\')
    {
        return None;
    }

    let mut clean = PathBuf::new();
    for segment in raw_str.split(['/', '\\']) {
        if segment.is_empty() || segment == "." {
            continue;
        }
        if segment == ".." {
            return None;
        }
        let bytes = segment.as_bytes();
        // Reject Windows drive-letter prefixes (e.g. "C:") across all OSes
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return None;
        }
        clean.push(segment);
    }

    for comp in raw.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
            Component::CurDir | Component::Normal(_) => {}
        }
    }

    Some(clean)
}

/// Atomically writes an executable binary, setting mode `0o755` BEFORE rename on Unix.
fn atomic_write_executable(path: &Path, bytes: &[u8]) -> ZhubResult<()> {
    #[cfg(not(unix))]
    {
        atomic_write_bytes(path, bytes, false)
    }

    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("zhub-bin");
        let pid = std::process::id();
        let rand_id: u64 = rand::thread_rng().gen();
        let tmp_path = parent.join(format!("{file_name}.tmp.{pid}.{rand_id:016x}"));

        let write_res = (|| -> ZhubResult<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o755)
                .open(&tmp_path)?;
            file.write_all(bytes)?;
            file.flush()?;
            file.sync_all()?;
            // Explicitly set 0o755 (overriding process umask) BEFORE atomic rename and propagate errors
            file.set_permissions(fs::Permissions::from_mode(0o755))?;
            drop(file);

            fs::rename(&tmp_path, path)?;
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if write_res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_res
    }
}

fn lookup_expected_hash<'a>(
    hashes: &'a HashMap<String, String>,
    norm_entry_path: &str,
    suffix: &str,
) -> Option<&'a str> {
    if let Some(h) = hashes.get(norm_entry_path) {
        return Some(h.as_str());
    }
    if let Some(h) = hashes.get(suffix) {
        return Some(h.as_str());
    }
    let slash_suffix = format!("/{suffix}");
    for (k, v) in hashes {
        if k.ends_with(&slash_suffix) {
            return Some(v.as_str());
        }
    }
    None
}

fn verify_and_extract_archive(
    zip_path: &Path,
    hashes: &HashMap<String, String>,
    archive_verified: bool,
    staging_dir: &Path,
    fake_dir: &Path,
    lua_dir: Option<&Path>,
    is_v2: bool,
    changes: &mut crate::platform::FileChanges,
) -> ZhubResult<Vec<String>> {
    let (arch_dir, required_files) = target_binary_spec_for_engine(is_v2)?;
    let file = File::open(zip_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| ZhubError::Security(format!("Invalid zip archive: {e}")))?;

    fs::create_dir_all(staging_dir)?;
    fs::create_dir_all(fake_dir)?;
    if let Some(ld) = lua_dir {
        fs::create_dir_all(ld)?;
    }

    let mut verified_binaries: HashSet<String> = HashSet::new();
    let mut extracted_files: Vec<String> = Vec::new();
    let mut assets = Vec::new();

    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| ZhubError::Security(format!("Failed reading zip entry {i}: {e}")))?;

        let raw_name = entry.name().to_string();
        // Reject zip-slip (`..`, absolute paths, drive prefixes) across the entire archive
        let enclosed = entry.enclosed_name().ok_or_else(|| {
            ZhubError::Security(format!("Unsafe zip-slip entry path detected: {raw_name}"))
        })?;

        if entry.is_dir() {
            continue;
        }

        let norm_path = enclosed
            .to_string_lossy()
            .replace('\\', "/");

        // Check if this entry is one of our required platform binaries
        let mut matched_binary: Option<(&str, String)> = None;
        for &req_name in required_files {
            let suffix = format!("binaries/{arch_dir}/{req_name}");
            if norm_path == suffix || norm_path.ends_with(&format!("/{suffix}")) {
                matched_binary = Some((req_name, suffix));
                break;
            }
        }

        if let Some((req_name, suffix)) = matched_binary {
            if entry.is_symlink() {
                return Err(ZhubError::Security(format!(
                    "Symlink not allowed for binary entry: {norm_path}"
                )));
            }
            if entry.size() > MAX_BINARY_BYTES {
                return Err(ZhubError::Security(format!(
                    "Binary {req_name} exceeds 32 MiB limit"
                )));
            }

            let mut bytes = Vec::with_capacity(entry.size().min(MAX_BINARY_BYTES) as usize);
            entry
                .take(MAX_BINARY_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_BINARY_BYTES {
                return Err(ZhubError::Security(format!(
                    "Binary {req_name} decompressed size exceeds 32 MiB limit"
                )));
            }

            if let Some(expected_hash) = lookup_expected_hash(hashes, &norm_path, &suffix) {
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let computed_hash = hex::encode(hasher.finalize());

                if !constant_time_hex_eq(&computed_hash, expected_hash) {
                    return Err(ZhubError::Security(format!(
                        "SHA-256 mismatch for {req_name}: expected {expected_hash}, got {computed_hash}"
                    )));
                }
            } else if !archive_verified {
                return Err(ZhubError::Security(format!(
                    "Missing SHA-256 entry in sha256sum.txt for {norm_path}"
                )));
            }

            let dest = staging_dir.join(req_name);
            atomic_write_bytes(&dest, &bytes, false)?;
            verified_binaries.insert(req_name.to_string());
            extracted_files.push(req_name.to_string());
            continue;
        }

        // Safely extract lua/*.lua scripts for Zapret 2
        if let Some(target_lua_dir) = lua_dir {
            let is_top_lua = norm_path
                .strip_prefix("lua/")
                .map(|rest| !rest.contains('/'))
                .unwrap_or(false)
                || norm_path
                    .split_once("/lua/")
                    .map(|(_, rest)| !rest.contains('/'))
                    .unwrap_or(false);

            if is_top_lua {
                if entry.is_symlink() {
                    return Err(ZhubError::Security(format!(
                        "Symlink not allowed in lua/: {norm_path}"
                    )));
                }
                let Some(file_name) = enclosed.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !file_name.to_ascii_lowercase().ends_with(".lua")
                    || file_name.contains('/')
                    || file_name.contains('\\')
                    || file_name.contains("..")
                {
                    continue;
                }
                if entry.size() > MAX_LUA_FILE_BYTES {
                    return Err(ZhubError::Security(format!(
                        "Lua script {file_name} exceeds 2 MiB limit"
                    )));
                }
                let mut bytes = Vec::with_capacity(entry.size().min(MAX_LUA_FILE_BYTES) as usize);
                entry
                    .take(MAX_LUA_FILE_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_LUA_FILE_BYTES {
                    return Err(ZhubError::Security(format!(
                        "Lua script {file_name} decompressed size exceeds 2 MiB limit"
                    )));
                }
                let temp = staging_dir.join(format!(".asset-{}", assets.len()));
            atomic_write_bytes(&temp, &bytes, false)?;
            assets.push((temp, target_lua_dir.join(file_name)));
                continue;
            }
        }

        // Safely extract files/fake/*.bin payloads
        if norm_path.contains("/files/fake/") || norm_path.starts_with("files/fake/") {
            if entry.is_symlink() {
                return Err(ZhubError::Security(format!(
                    "Symlink not allowed in files/fake/: {norm_path}"
                )));
            }
            let Some(file_name) = enclosed.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !file_name.to_ascii_lowercase().ends_with(".bin")
                || file_name.contains('/')
                || file_name.contains('\\')
                || file_name.contains("..")
            {
                continue;
            }
            if entry.size() > MAX_FAKE_BIN_BYTES {
                return Err(ZhubError::Security(format!(
                    "Fake payload {file_name} exceeds 2 MiB limit"
                )));
            }
            let mut bytes = Vec::with_capacity(entry.size().min(MAX_FAKE_BIN_BYTES) as usize);
            entry
                .take(MAX_FAKE_BIN_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_FAKE_BIN_BYTES {
                return Err(ZhubError::Security(format!(
                    "Fake payload {file_name} decompressed size exceeds 2 MiB limit"
                )));
            }
            let temp = staging_dir.join(format!(".asset-{}", assets.len()));
            atomic_write_bytes(&temp, &bytes, false)?;
            assets.push((temp, fake_dir.join(file_name)));
        }
    }

    // Fail closed if ANY required binary was missing from the archive
    let missing: Vec<&str> = required_files
        .iter()
        .copied()
        .filter(|req| !verified_binaries.contains(*req))
        .collect();
    if !missing.is_empty() {
        return Err(ZhubError::Security(format!(
            "Required {} binaries missing from archive: {}",
            if is_v2 { "zapret2" } else { "zapret" },
            missing.join(", ")
        )));
    }

    for (temp, target) in assets {
        changes.write(&target, &fs::read(temp)?)?;
    }
    Ok(extracted_files)
}

fn extract_zapret_tar_gz(
    tar_gz_path: &Path,
    hashes: &HashMap<String, String>,
    archive_verified: bool,
    staging_dir: &Path,
    fake_dir: &Path,
    lua_dir: Option<&Path>,
    is_v2: bool,
    changes: &mut crate::platform::FileChanges,
) -> ZhubResult<Vec<String>> {
    let (arch_dir, required_files) = target_binary_spec_for_engine(is_v2)?;
    let file = File::open(tar_gz_path)?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);

    fs::create_dir_all(staging_dir)?;
    fs::create_dir_all(fake_dir)?;
    if let Some(ld) = lua_dir {
        fs::create_dir_all(ld)?;
    }

    let mut verified_binaries: HashSet<String> = HashSet::new();
    let mut extracted_files: Vec<String> = Vec::new();
    let mut assets = Vec::new();

    let entries = archive
        .entries()
        .map_err(|e| ZhubError::Security(format!("Invalid tar.gz archive: {e}")))?;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| ZhubError::Security(format!("Failed reading tar.gz entry: {e}")))?;

        let entry_type = entry.header().entry_type();
        if entry_type.is_pax_global_extensions() || entry_type.is_pax_local_extensions() {
            continue;
        }

        let raw_path = entry
            .path()
            .map_err(|e| ZhubError::Security(format!("Invalid tar.gz entry path: {e}")))?
            .into_owned();
        let raw_name = raw_path.to_string_lossy().into_owned();

        // Reject tar-slip (`..`, absolute paths, drive letters) across the entire archive
        let enclosed = sanitize_archive_rel_path(&raw_path).ok_or_else(|| {
            ZhubError::Security(format!("Unsafe tar-slip entry path detected: {raw_name}"))
        })?;

        if entry_type.is_dir() {
            continue;
        }

        // Reject symlinks, hardlinks, devices, FIFOs, and any non-regular-file entries
        if !entry_type.is_file() {
            return Err(ZhubError::Security(format!(
                "Disallowed tar entry type ({entry_type:?}) in archive: {raw_name}"
            )));
        }

        if enclosed.as_os_str().is_empty() {
            return Err(ZhubError::Security(format!(
                "Empty file entry path in tar.gz archive: {raw_name}"
            )));
        }

        let norm_path = enclosed.to_string_lossy().replace('\\', "/");
        let declared_size = entry.header().size().unwrap_or(0);

        // Check if this entry is one of our required platform binaries
        let mut matched_binary: Option<(&str, String)> = None;
        for &req_name in required_files {
            let suffix = format!("binaries/{arch_dir}/{req_name}");
            if norm_path == suffix || norm_path.ends_with(&format!("/{suffix}")) {
                matched_binary = Some((req_name, suffix));
                break;
            }
        }

        if let Some((req_name, suffix)) = matched_binary {
            if declared_size > MAX_BINARY_BYTES {
                return Err(ZhubError::Security(format!(
                    "Binary {req_name} exceeds 32 MiB limit"
                )));
            }

            let mut bytes = Vec::with_capacity(declared_size.min(MAX_BINARY_BYTES) as usize);
            (&mut entry)
                .take(MAX_BINARY_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_BINARY_BYTES {
                return Err(ZhubError::Security(format!(
                    "Binary {req_name} decompressed size exceeds 32 MiB limit"
                )));
            }

            if let Some(expected_hash) = lookup_expected_hash(hashes, &norm_path, &suffix) {
                let mut hasher = Sha256::new();
                hasher.update(&bytes);
                let computed_hash = hex::encode(hasher.finalize());

                if !constant_time_hex_eq(&computed_hash, expected_hash) {
                    return Err(ZhubError::Security(format!(
                        "SHA-256 mismatch for {req_name}: expected {expected_hash}, got {computed_hash}"
                    )));
                }
            } else if !archive_verified {
                return Err(ZhubError::Security(format!(
                    "Missing SHA-256 entry in sha256sum.txt for {norm_path}"
                )));
            }

            let dest = staging_dir.join(req_name);
            atomic_write_bytes(&dest, &bytes, false)?;
            verified_binaries.insert(req_name.to_string());
            extracted_files.push(req_name.to_string());
            continue;
        }

        // Safely extract lua/*.lua scripts for Zapret 2
        if let Some(target_lua_dir) = lua_dir {
            let is_top_lua = norm_path
                .strip_prefix("lua/")
                .map(|rest| !rest.contains('/'))
                .unwrap_or(false)
                || norm_path
                    .split_once("/lua/")
                    .map(|(_, rest)| !rest.contains('/'))
                    .unwrap_or(false);

            if is_top_lua {
                let Some(file_name) = enclosed.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if !file_name.to_ascii_lowercase().ends_with(".lua")
                    || file_name.contains('/')
                    || file_name.contains('\\')
                    || file_name.contains("..")
                {
                    continue;
                }
                if declared_size > MAX_LUA_FILE_BYTES {
                    return Err(ZhubError::Security(format!(
                        "Lua script {file_name} exceeds 2 MiB limit"
                    )));
                }
                let mut bytes = Vec::with_capacity(declared_size.min(MAX_LUA_FILE_BYTES) as usize);
                (&mut entry)
                    .take(MAX_LUA_FILE_BYTES + 1)
                    .read_to_end(&mut bytes)?;
                if bytes.len() as u64 > MAX_LUA_FILE_BYTES {
                    return Err(ZhubError::Security(format!(
                        "Lua script {file_name} decompressed size exceeds 2 MiB limit"
                    )));
                }
                let temp = staging_dir.join(format!(".asset-{}", assets.len()));
            atomic_write_bytes(&temp, &bytes, false)?;
            assets.push((temp, target_lua_dir.join(file_name)));
                continue;
            }
        }

        // Safely extract files/fake/*.bin payloads
        if norm_path.contains("/files/fake/") || norm_path.starts_with("files/fake/") {
            let Some(file_name) = enclosed.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !file_name.to_ascii_lowercase().ends_with(".bin")
                || file_name.contains('/')
                || file_name.contains('\\')
                || file_name.contains("..")
            {
                continue;
            }
            if declared_size > MAX_FAKE_BIN_BYTES {
                return Err(ZhubError::Security(format!(
                    "Fake payload {file_name} exceeds 2 MiB limit"
                )));
            }
            let mut bytes = Vec::with_capacity(declared_size.min(MAX_FAKE_BIN_BYTES) as usize);
            (&mut entry)
                .take(MAX_FAKE_BIN_BYTES + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_FAKE_BIN_BYTES {
                return Err(ZhubError::Security(format!(
                    "Fake payload {file_name} decompressed size exceeds 2 MiB limit"
                )));
            }
            let temp = staging_dir.join(format!(".asset-{}", assets.len()));
            atomic_write_bytes(&temp, &bytes, false)?;
            assets.push((temp, fake_dir.join(file_name)));
        }
    }

    // Fail closed if ANY required binary was missing from the archive
    let missing: Vec<&str> = required_files
        .iter()
        .copied()
        .filter(|req| !verified_binaries.contains(*req))
        .collect();
    if !missing.is_empty() {
        return Err(ZhubError::Security(format!(
            "Required {} binaries missing from archive: {}",
            if is_v2 { "zapret2" } else { "zapret" },
            missing.join(", ")
        )));
    }

    for (temp, target) in assets {
        changes.write(&target, &fs::read(temp)?)?;
    }
    Ok(extracted_files)
}

#[cfg(test)]
fn extract_test_tar(
    archive: &Path,
    hashes: &HashMap<String, String>,
    verified: bool,
    staging: &Path,
    fake: &Path,
    lua: Option<&Path>,
    v2: bool,
) -> ZhubResult<Vec<String>> {
    crate::platform::FileChanges::apply(|changes| {
        extract_zapret_tar_gz(archive, hashes, verified, staging, fake, lua, v2, changes)
    })
}

#[cfg(test)]
fn verify_and_extract_zapret_zip(
    zip_path: &Path,
    hashes: &HashMap<String, String>,
    staging_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<Vec<String>> {
    crate::platform::FileChanges::apply(|changes| {
        verify_and_extract_archive(zip_path, hashes, false, staging_dir, fake_dir, None, false, changes)
    })
}

#[cfg(test)]
fn verify_and_extract_zapret2_zip(
    zip_path: &Path,
    hashes: &HashMap<String, String>,
    staging_dir: &Path,
    lua_dir: &Path,
    fake_dir: &Path,
) -> ZhubResult<Vec<String>> {
    crate::platform::FileChanges::apply(|changes| {
        verify_and_extract_archive(zip_path, hashes, false, staging_dir, fake_dir, Some(lua_dir), true, changes)
    })
}

pub async fn install_official_zapret<F>(
    paths: &AppPaths,
    on_progress: F,
) -> ZhubResult<ZapretInstallStatus>
where
    F: Fn(DownloadProgress) + Send + Sync,
{
    install_official_zapret_for_engine(paths, "zapret2", on_progress).await
}

pub async fn install_official_zapret_for_engine<F>(
    paths: &AppPaths,
    engine: &str,
    on_progress: F,
) -> ZhubResult<ZapretInstallStatus>
where
    F: Fn(DownloadProgress) + Send + Sync,
{
    let is_v2 = engine != "zapret1";
    let repo_label = if is_v2 {
        "bol-van/zapret2"
    } else {
        "bol-van/zapret"
    };
    let display_name = if is_v2 { "Zapret 2" } else { "Zapret" };

    // Fail fast on unsupported platform architectures before making network calls
    let _ = target_binary_spec_for_engine(is_v2)?;

    paths.ensure_dirs()?;

    on_progress(DownloadProgress {
        stage: "checking".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
        percent: 0.0,
        message: format!("Checking latest official {repo_label} release..."),
    });

    let api_client = build_api_client()?;
    let release = if is_v2 {
        fetch_zapret2_latest(&api_client).await
    } else {
        fetch_zapret_latest(&api_client).await
    }
    .map_err(ZhubError::Network)?;

    let tag = release.tag_name.trim().to_string();
    if tag.is_empty()
        || !tag
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    {
        return Err(ZhubError::Security(format!(
            "Invalid {display_name} release tag: {tag}"
        )));
    }

    let sha_asset = release
        .assets
        .iter()
        .find(|a| a.name == "sha256sum.txt")
        .ok_or_else(|| {
            ZhubError::Security(format!(
                "Official {repo_label} release is missing sha256sum.txt"
            ))
        })?;
    let archive_asset = if is_v2 {
        find_zapret2_archive_asset(&release)
    } else {
        find_zapret_archive_asset(&release)
    }
    .ok_or_else(|| {
        ZhubError::Security(format!(
            "Official {repo_label} release is missing {}-{tag} archive asset (.tar.gz or .zip)",
            if is_v2 { "zapret2" } else { "zapret" }
        ))
    })?;

    let is_tar_gz = archive_asset.name.to_ascii_lowercase().ends_with(".tar.gz")
        || archive_asset.name.to_ascii_lowercase().ends_with(".tgz");

    let (sha_url, archive_url) = if is_v2 {
        (
            validate_zapret2_download_url(&sha_asset.browser_download_url)?,
            validate_zapret2_download_url(&archive_asset.browser_download_url)?,
        )
    } else {
        (
            validate_zapret_download_url(&sha_asset.browser_download_url)?,
            validate_zapret_download_url(&archive_asset.browser_download_url)?,
        )
    };

    let dl_client = build_download_client()?;

    // Download sha256sum.txt with 64 KiB cap
    let sha_resp = dl_client
        .get(sha_url)
        .send()
        .await
        .map_err(|e| ZhubError::Network(format!("Failed to download sha256sum.txt: {e}")))?;
    if !sha_resp.status().is_success() {
        return Err(ZhubError::Network(format!(
            "sha256sum.txt download failed with HTTP {}",
            sha_resp.status()
        )));
    }

    let mut sha_bytes = Vec::new();
    let mut sha_stream = sha_resp.bytes_stream();
    while let Some(chunk_res) = sha_stream.next().await {
        let chunk = chunk_res
            .map_err(|e| ZhubError::Network(format!("Error reading sha256sum.txt: {e}")))?;
        if sha_bytes.len() + chunk.len() > MAX_SHA256SUM_BYTES {
            return Err(ZhubError::Security(
                "sha256sum.txt exceeds 64 KiB security cap".to_string(),
            ));
        }
        sha_bytes.extend_from_slice(&chunk);
    }

    let sha_text = String::from_utf8(sha_bytes)
        .map_err(|_| ZhubError::Security("sha256sum.txt is not valid UTF-8".to_string()))?;
    let hashes = resolve_zapret_hashes(
        &sha_text, &archive_asset.name, archive_asset.digest.as_deref(),
    )?;

    // Stream-download archive into temp file inside paths.data_dir (100 MiB cap)
    let rand_id: u64 = rand::thread_rng().gen();
    let temp_archive_path = paths.data_dir.join(format!(
        "{}-dl-{}-{rand_id:016x}.{}.part",
        if is_v2 { "zapret2" } else { "zapret" },
        std::process::id(),
        if is_tar_gz { "tar.gz" } else { "zip" }
    ));
    let _archive_guard = TempFileGuard(temp_archive_path.clone());

    let archive_resp = dl_client
        .get(archive_url)
        .send()
        .await
        .map_err(|e| {
            ZhubError::Network(format!("Failed to download {}: {e}", archive_asset.name))
        })?;
    if !archive_resp.status().is_success() {
        return Err(ZhubError::Network(format!(
            "{} download failed with HTTP {}",
            archive_asset.name,
            archive_resp.status()
        )));
    }

    let total_bytes = archive_resp.content_length();
    if let Some(len) = total_bytes {
        if len > MAX_ARCHIVE_BYTES {
            return Err(ZhubError::Security(format!(
                "Archive {} exceeds 100 MiB cap ({len} bytes)",
                archive_asset.name
            )));
        }
    }

    on_progress(DownloadProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: 0,
        total_bytes,
        percent: 0.0,
        message: format!("Downloading {}...", archive_asset.name),
    });

    let mut out_file = File::create(&temp_archive_path)?;
    let mut archive_hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emitted: u64 = 0;
    let mut archive_stream = archive_resp.bytes_stream();

    while let Some(chunk_res) = archive_stream.next().await {
        let chunk = chunk_res
            .map_err(|e| ZhubError::Network(format!("Download interrupted: {e}")))?;
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_ARCHIVE_BYTES {
            return Err(ZhubError::Security(
                "Downloaded archive exceeded 100 MiB security cap".to_string(),
            ));
        }
        out_file.write_all(&chunk)?;
        archive_hasher.update(&chunk);

        if downloaded.saturating_sub(last_emitted) >= PROGRESS_EMIT_INTERVAL_BYTES {
            last_emitted = downloaded;
            let percent = total_bytes
                .filter(|&t| t > 0)
                .map(|t| ((downloaded as f64 / t as f64) * 100.0).min(100.0) as f32)
                .unwrap_or(0.0);
            on_progress(DownloadProgress {
                stage: "downloading".to_string(),
                downloaded_bytes: downloaded,
                total_bytes,
                percent,
                message: format!("Downloading {}...", archive_asset.name),
            });
        }
    }
    out_file.flush()?;
    out_file.sync_all()?;
    drop(out_file);

    on_progress(DownloadProgress {
        stage: "verifying".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: 100.0,
        message: "Verifying SHA-256 checksums...".to_string(),
    });

    // Mandatory whole-archive SHA-256 verification (fail closed if missing or mismatched)
    let computed_archive_hash = hex::encode(archive_hasher.finalize());
    verify_archive_sha256(&archive_asset.name, &computed_archive_hash, &hashes)?;

    on_progress(DownloadProgress {
        stage: "extracting".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: 100.0,
        message: if is_v2 {
            "Extracting verified Zapret 2 binaries, Lua scripts, and payloads...".to_string()
        } else {
            "Extracting verified binaries and fake payloads...".to_string()
        },
    });

    let target_dir = if is_v2 {
        &paths.zapret2_dir
    } else {
        &paths.zapret_dir
    };

    let staging_dir = target_dir.join(format!(".staging-{:016x}", rand::thread_rng().gen::<u64>()));
    let _staging_guard = TempDirGuard(staging_dir.clone());

    let lua_dir = if is_v2 {
        Some(paths.lua_dir.as_path())
    } else {
        None
    };

    crate::platform::FileChanges::apply(|changes| {
        let extracted_files = if is_tar_gz {
            extract_zapret_tar_gz(
                &temp_archive_path,
                &hashes,
                true,
                &staging_dir,
                &paths.fake_dir,
                lua_dir,
                is_v2,
                changes,
            )?
        } else {
            verify_and_extract_archive(
                &temp_archive_path,
                &hashes,
                true,
                &staging_dir,
                &paths.fake_dir,
                lua_dir,
                is_v2,
                changes,
            )?
        };

        on_progress(DownloadProgress {
            stage: "installing".to_string(),
            downloaded_bytes: downloaded,
            total_bytes: total_bytes.or(Some(downloaded)),
            percent: 100.0,
            message: format!("Installing {display_name} {tag}..."),
        });

        // The manager has already stopped our process. A locked file must
        // surface as an install error, never stop another user's WinDivert.
        for file_name in &extracted_files {
            let src = staging_dir.join(file_name);
            let dst = target_dir.join(file_name);

            let bytes = fs::read(&src)?;
            if file_name == "nfqws" || file_name == "nfqws2" {
                changes.change(&dst, || atomic_write_executable(&dst, &bytes))?;
            } else {
                changes.write(&dst, &bytes)?;
            }
        }

        if is_v2 {
            crate::catalog::install_zapret2_assets(
                &paths.lua_dir,
                &paths.lists_dir,
                &paths.fake_dir,
                changes,
            )?;
            changes.write(
                &paths.zapret2_dir.join("zapret2_version.txt"),
                format!("{tag}\n").as_bytes(),
            )?;
        } else {
            changes.write(
                &paths.zapret_dir.join("zapret_version.txt"),
                format!("{tag}\n").as_bytes(),
            )?;
        }

        Ok(())
    })?;

    // Explicitly drop guards so temp files are cleaned before final status
    drop(_staging_guard);
    drop(_archive_guard);

    on_progress(DownloadProgress {
        stage: "done".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: 100.0,
        message: format!("Installed official {display_name} {tag}"),
    });

    Ok(detect_zapret_install_for_engine(
        paths,
        if is_v2 { "zapret2" } else { "zapret1" },
    ))
}

#[cfg_attr(windows, allow(dead_code))]
fn singbox_linux_asset_suffix(arch: &str) -> ZhubResult<&'static str> {
    match arch {
        "x86_64" => Ok("-linux-amd64.tar.gz"),
        "aarch64" => Ok("-linux-arm64.tar.gz"),
        "arm" => Ok("-linux-armv7.tar.gz"),
        "x86" => Ok("-linux-386.tar.gz"),
        "riscv64" => Ok("-linux-riscv64.tar.gz"),
        other => Err(ZhubError::Platform(format!(
            "Unsupported Linux architecture for sing-box: {other}"
        ))),
    }
}

pub(super) fn parse_github_asset_sha256_digest(digest: Option<&str>) -> Option<String> {
    let raw = digest?.trim();
    let hex_part = raw
        .strip_prefix("sha256:")
        .or_else(|| raw.strip_prefix("SHA256:"))?
        .trim();
    if hex_part.len() == 64 && hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex_part.to_ascii_lowercase())
    } else {
        None
    }
}

fn find_singbox_checksum_asset(rel: &GithubRelease) -> Option<&GithubAsset> {
    rel.assets.iter().find(|a| {
        let n = a.name.to_ascii_lowercase();
        (n.contains("checksums") || n.contains("sha256"))
            && (n.ends_with(".txt") || !n.contains('.'))
    })
}

#[cfg_attr(windows, allow(dead_code))]
fn extract_singbox_from_tar_gz(archive_path: &Path) -> ZhubResult<Vec<u8>> {
    let file = File::open(archive_path)?;
    let gz = GzDecoder::new(file);
    let mut archive = Archive::new(gz);

    let entries = archive
        .entries()
        .map_err(|e| ZhubError::Security(format!("Invalid sing-box tar.gz archive: {e}")))?;

    let mut found: Option<Vec<u8>> = None;

    for entry_res in entries {
        let mut entry = entry_res
            .map_err(|e| ZhubError::Security(format!("Failed reading sing-box tar entry: {e}")))?;

        let entry_type = entry.header().entry_type();
        if entry_type.is_pax_global_extensions() || entry_type.is_pax_local_extensions() {
            continue;
        }

        let raw_path = entry
            .path()
            .map_err(|e| ZhubError::Security(format!("Invalid sing-box tar entry path: {e}")))?
            .into_owned();
        let raw_name = raw_path.to_string_lossy().into_owned();

        let enclosed = sanitize_archive_rel_path(&raw_path).ok_or_else(|| {
            ZhubError::Security(format!(
                "Unsafe tar-slip entry path in sing-box archive: {raw_name}"
            ))
        })?;

        if entry_type.is_dir() {
            continue;
        }

        if entry_type != EntryType::Regular {
            return Err(ZhubError::Security(format!(
                "Disallowed tar entry type ({entry_type:?}) in sing-box archive: {raw_name}"
            )));
        }

        if enclosed.as_os_str().is_empty() {
            return Err(ZhubError::Security(format!(
                "Empty file entry path in sing-box archive: {raw_name}"
            )));
        }

        let norm_path = enclosed.to_string_lossy().replace('\\', "/");
        if norm_path == "sing-box" || norm_path.ends_with("/sing-box") {
            let declared_size = entry.header().size().unwrap_or(0);
            if declared_size > MAX_SINGBOX_BYTES {
                return Err(ZhubError::Security(
                    "sing-box binary exceeds 80 MiB limit".to_string(),
                ));
            }
            let mut buf = Vec::with_capacity(declared_size.min(MAX_SINGBOX_BYTES) as usize);
            (&mut entry)
                .take(MAX_SINGBOX_BYTES + 1)
                .read_to_end(&mut buf)?;
            if buf.len() as u64 > MAX_SINGBOX_BYTES {
                return Err(ZhubError::Security(
                    "sing-box binary decompressed size exceeds 80 MiB limit".to_string(),
                ));
            }
            found = Some(buf);
        }
    }

    found.ok_or_else(|| {
        ZhubError::NotFound("sing-box binary not found in official release archive".to_string())
    })
}

/// Downloads and installs the `sing-box-lx` binary (with native AmneziaWG 2.0/3.x, MASQUE, XHTTP/REALITY) into `paths.data_dir/bin/`.
pub async fn install_singbox<F>(paths: &AppPaths, mut on_progress: F) -> ZhubResult<String>
where
    F: FnMut(DownloadProgress),
{
    #[cfg(windows)]
    let expected_suffix = match std::env::consts::ARCH {
        "x86_64" => "-windows-amd64.zip",
        "aarch64" => "-windows-arm64.zip",
        "x86" => "-windows-386.zip",
        other => {
            return Err(ZhubError::Platform(format!(
                "Unsupported Windows architecture for sing-box: {other}"
            )));
        }
    };
    #[cfg(not(windows))]
    let expected_suffix = singbox_linux_asset_suffix(std::env::consts::ARCH)?;

    paths.ensure_dirs()?;
    let bin_dir = paths.data_dir.join("bin");
    fs::create_dir_all(&bin_dir)?;

    on_progress(DownloadProgress {
        stage: "fetching_release".to_string(),
        downloaded_bytes: 0,
        total_bytes: None,
        percent: 0.0,
        message: "Fetching latest sing-box-lx release...".to_string(),
    });

    let api_client = build_api_client()?;
    let rel: GithubRelease = api_client
        .get(SINGBOX_REPO_API)
        .header(reqwest::header::ACCEPT, GITHUB_ACCEPT)
        .send()
        .await
        .map_err(|e| ZhubError::Network(format!("Failed to query sing-box release: {e}")))?
        .error_for_status()
        .map_err(|e| ZhubError::Network(format!("sing-box release API error: {e}")))?
        .json()
        .await
        .map_err(|e| ZhubError::Network(format!("Failed to parse sing-box release JSON: {e}")))?;

    let tag = if rel.tag_name.trim().is_empty() {
        "latest".to_string()
    } else {
        rel.tag_name.trim().to_string()
    };

    let asset = rel
        .assets
        .iter()
        .find(|a| {
            let n = a.name.to_ascii_lowercase();
            n.starts_with("sing-box-") && n.ends_with(expected_suffix) && !n.contains("legacy")
        })
        .ok_or_else(|| {
            ZhubError::NotFound(format!(
                "No official sing-box asset ending with '{expected_suffix}' in release {tag}"
            ))
        })?;

    let download_url =
        validate_download_url_prefix(&asset.browser_download_url, SINGBOX_DOWNLOAD_PREFIX)?;

    let dl_client = build_download_client()?;

    // Resolve authoritative SHA-256 digest from GitHub asset metadata or release checksum file (fail closed)
    let expected_sha256 = if let Some(d) = parse_github_asset_sha256_digest(asset.digest.as_deref())
    {
        d
    } else if let Some(cs_asset) = find_singbox_checksum_asset(&rel) {
        let cs_url =
            validate_download_url_prefix(&cs_asset.browser_download_url, SINGBOX_DOWNLOAD_PREFIX)?;
        let cs_resp = dl_client
            .get(cs_url)
            .send()
            .await
            .map_err(|e| {
                ZhubError::Network(format!(
                    "Failed to download sing-box checksums ({}): {e}",
                    cs_asset.name
                ))
            })?;
        if !cs_resp.status().is_success() {
            return Err(ZhubError::Network(format!(
                "sing-box checksums download failed with HTTP {}",
                cs_resp.status()
            )));
        }
        let mut cs_bytes = Vec::new();
        let mut cs_stream = cs_resp.bytes_stream();
        while let Some(chunk_res) = cs_stream.next().await {
            let chunk = chunk_res.map_err(|e| {
                ZhubError::Network(format!("Error reading sing-box checksums: {e}"))
            })?;
            if cs_bytes.len() + chunk.len() > MAX_SHA256SUM_BYTES {
                return Err(ZhubError::Security(
                    "sing-box checksum file exceeds 64 KiB security cap".to_string(),
                ));
            }
            cs_bytes.extend_from_slice(&chunk);
        }
        let cs_text = String::from_utf8(cs_bytes).map_err(|_| {
            ZhubError::Security("sing-box checksum file is not valid UTF-8".to_string())
        })?;
        let cs_hashes = parse_sha256sum_txt(&cs_text);
        lookup_archive_expected_hash(&cs_hashes, &asset.name)
            .map(str::to_string)
            .ok_or_else(|| {
                ZhubError::Security(format!(
                    "Missing SHA-256 entry for {} in {} — refusing unverified sing-box install",
                    asset.name, cs_asset.name
                ))
            })?
    } else {
        return Err(ZhubError::Security(format!(
            "Official sing-box release {tag} provides no authoritative SHA-256 digest or checksum file for {} — refusing unverified install",
            asset.name
        )));
    };

    let rand_id: u64 = rand::thread_rng().gen();
    let archive_path = paths
        .data_dir
        .join(format!("singbox-dl-{rand_id:016x}.tmp"));
    let _archive_guard = TempFileGuard(archive_path.clone());

    let resp = dl_client
        .get(download_url)
        .send()
        .await
        .map_err(|e| ZhubError::Network(format!("Failed to download sing-box: {e}")))?
        .error_for_status()
        .map_err(|e| ZhubError::Network(format!("sing-box download HTTP error: {e}")))?;

    let total_bytes = resp.content_length();
    if let Some(len) = total_bytes {
        if len > MAX_ARCHIVE_BYTES {
            return Err(ZhubError::Security(
                "sing-box archive exceeds maximum allowed size".to_string(),
            ));
        }
    }

    on_progress(DownloadProgress {
        stage: "downloading".to_string(),
        downloaded_bytes: 0,
        total_bytes,
        percent: 2.0,
        message: format!("Downloading official sing-box {tag}..."),
    });

    let mut out_file = File::create(&archive_path)?;
    let mut archive_hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut last_emitted: u64 = 0;
    let mut stream = resp.bytes_stream();
    while let Some(chunk_res) = stream.next().await {
        let chunk = chunk_res
            .map_err(|e| ZhubError::Network(format!("sing-box download interrupted: {e}")))?;
        downloaded = downloaded.saturating_add(chunk.len() as u64);
        if downloaded > MAX_ARCHIVE_BYTES {
            return Err(ZhubError::Security(
                "sing-box archive exceeded maximum allowed size".to_string(),
            ));
        }
        out_file.write_all(&chunk)?;
        archive_hasher.update(&chunk);
        if downloaded.saturating_sub(last_emitted) >= PROGRESS_EMIT_INTERVAL_BYTES {
            last_emitted = downloaded;
            let pct = total_bytes
                .filter(|&t| t > 0)
                .map(|t| ((downloaded as f64 / t as f64) * 86.0).clamp(2.0, 88.0) as f32)
                .unwrap_or(50.0);
            on_progress(DownloadProgress {
                stage: "downloading".to_string(),
                downloaded_bytes: downloaded,
                total_bytes,
                percent: pct,
                message: format!("Downloading sing-box {tag}..."),
            });
        }
    }
    out_file.flush()?;
    out_file.sync_all()?;
    drop(out_file);

    on_progress(DownloadProgress {
        stage: "verifying".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: 90.0,
        message: format!("Verifying SHA-256 checksum for sing-box {tag}..."),
    });

    let computed_sha256 = hex::encode(archive_hasher.finalize());
    if !constant_time_hex_eq(&computed_sha256, &expected_sha256) {
        return Err(ZhubError::Security(format!(
            "SHA-256 mismatch for {}: expected {expected_sha256}, got {computed_sha256}",
            asset.name
        )));
    }

    on_progress(DownloadProgress {
        stage: "extracting".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: 92.0,
        message: format!("Extracting verified sing-box {tag}..."),
    });

    #[cfg(windows)]
    {
        let f = File::open(&archive_path)?;
        let mut archive = zip::ZipArchive::new(f)
            .map_err(|e| ZhubError::Security(format!("Invalid sing-box zip archive: {e}")))?;
        let mut extracted_bytes: Option<Vec<u8>> = None;
        for idx in 0..archive.len() {
            let entry = archive
                .by_index(idx)
                .map_err(|e| ZhubError::Security(format!("Failed reading zip entry: {e}")))?;
            let raw_name = entry.name().to_string();
            let enclosed = entry.enclosed_name().ok_or_else(|| {
                ZhubError::Security(format!(
                    "Unsafe zip-slip entry path in sing-box archive: {raw_name}"
                ))
            })?;
            if entry.is_dir() {
                continue;
            }
            let name = enclosed.to_string_lossy().replace('\\', "/");
            if name.ends_with("/sing-box.exe") || name == "sing-box.exe" {
                if entry.is_symlink() {
                    return Err(ZhubError::Security(format!(
                        "Symlink not allowed for sing-box.exe: {name}"
                    )));
                }
                if entry.size() > MAX_SINGBOX_BYTES {
                    return Err(ZhubError::Security(
                        "sing-box.exe exceeds 80 MiB limit".to_string(),
                    ));
                }
                let mut buf = Vec::with_capacity(entry.size().min(MAX_SINGBOX_BYTES) as usize);
                entry.take(MAX_SINGBOX_BYTES + 1).read_to_end(&mut buf)?;
                if buf.len() as u64 > MAX_SINGBOX_BYTES {
                    return Err(ZhubError::Security(
                        "sing-box.exe decompressed size exceeds 80 MiB limit".to_string(),
                    ));
                }
                extracted_bytes = Some(buf);
            }
        }
        let bytes = extracted_bytes.ok_or_else(|| {
            ZhubError::NotFound(
                "sing-box.exe not found inside official release archive".to_string(),
            )
        })?;
        atomic_write_bytes(&bin_dir.join("sing-box.exe"), &bytes, false)?;
    }

    #[cfg(not(windows))]
    {
        let bytes = extract_singbox_from_tar_gz(&archive_path)?;
        atomic_write_executable(&bin_dir.join("sing-box"), &bytes)?;
    }

    on_progress(DownloadProgress {
        stage: "done".to_string(),
        downloaded_bytes: downloaded,
        total_bytes: total_bytes.or(Some(downloaded)),
        percent: 100.0,
        message: format!("Installed official sing-box {tag}"),
    });

    Ok(tag)
}

const FLOWSEAL_REPO: &str = "Flowseal/zapret-discord-youtube";
const ZAPRET2_REPO: &str = "bol-van/zapret2";
const ZAPRET1_REPO: &str = "bol-van/zapret";
const FLOWSEAL_RAW_PREFIX: &str =
    "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/";
const MAX_PRESET_FILE_BYTES: usize = 256 * 1024;
const MAX_REPO_HTML_BYTES: usize = 2 * 1024 * 1024;
const MAX_CONTENTS_API_BYTES: usize = 1024 * 1024;
const MAX_SYNC_FILENAMES: usize = 64;
const INLINE_ZERO256_LUA_CANONICAL: &str = "--lua-init=\"zero256=string.rep(string.char(0),256)\"";

pub(crate) fn parse_tag_from_redirect_location_for_repo(
    location: &str,
    repo: &str,
) -> Option<String> {
    let expected_prefix = format!("https://github.com/{repo}/releases/tag/");
    let tail = location.strip_prefix(&expected_prefix)?;
    let tag = tail.split(['?', '#', '/']).next()?.trim();
    if tag.is_empty() {
        None
    } else {
        Some(tag.to_string())
    }
}

async fn fetch_latest_tag_via_redirect(repo: &str) -> Result<String, String> {
    crate::init_crypto_provider();
    let client = reqwest::Client::builder()
        .redirect(Policy::none())
        .timeout(Duration::from_secs(10))
        .user_agent(USER_AGENT)
        .build()
        .map_err(|e| format!("HTTP client build failed: {e}"))?;
    let url = format!("https://github.com/{repo}/releases/latest");
    let mut resp = client
        .head(&url)
        .send()
        .await
        .map_err(|e| format!("{repo} redirect request failed: {e}"))?;
    if resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED {
        resp = client
            .get(&url)
            .send()
            .await
            .map_err(|e| format!("{repo} redirect GET fallback failed: {e}"))?;
    }
    let location = resp
        .headers()
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| format!("{repo} missing redirect Location (HTTP {})", resp.status()))?;
    parse_tag_from_redirect_location_for_repo(location, repo)
        .ok_or_else(|| format!("{repo} redirect Location did not match expected release tag URL"))
}

pub(crate) fn is_safe_flowseal_bat_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 96
        && name.starts_with("general")
        && name.ends_with(".bat")
        && !name.contains("..")
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

pub(crate) fn parse_flowseal_bat_filenames_from_html(html: &str) -> Vec<String> {
    static FLOWSEAL_BAT_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = FLOWSEAL_BAT_RE.get_or_init(|| {
        regex::Regex::new(r#""name":"(general[^"\\/]{0,80}\.bat)""#)
            .expect("valid flowseal filename regex")
    });
    let mut names = std::collections::BTreeSet::new();
    for cap in re.captures_iter(html) {
        if let Some(m) = cap.get(1) {
            let name = m.as_str();
            if is_safe_flowseal_bat_filename(name) {
                names.insert(name.to_string());
            }
        }
    }
    names.into_iter().collect()
}

async fn fetch_flowseal_preset_filenames(client: &reqwest::Client) -> Result<Vec<String>, String> {
    let html_url = format!("https://github.com/{FLOWSEAL_REPO}");
    if let Ok(resp) = client
        .get(&html_url)
        .header(reqwest::header::ACCEPT, "text/html")
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(bytes) =
                read_bounded_bytes(resp, MAX_REPO_HTML_BYTES, "Flowseal repo page").await
            {
                if let Ok(html) = String::from_utf8(bytes) {
                    let parsed = parse_flowseal_bat_filenames_from_html(&html);
                    if !parsed.is_empty() {
                        return Ok(parsed);
                    }
                }
            }
        }
    }

    #[derive(Deserialize)]
    struct GhContentEntry {
        name: String,
    }
    let api_url = format!("https://api.github.com/repos/{FLOWSEAL_REPO}/contents?ref=main");
    let resp = client
        .get(&api_url)
        .header(reqwest::header::ACCEPT, GITHUB_ACCEPT)
        .send()
        .await
        .map_err(|e| format!("Flowseal contents API failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Flowseal contents API returned HTTP {}",
            resp.status()
        ));
    }
    let body = read_bounded_bytes(resp, MAX_CONTENTS_API_BYTES, "Flowseal contents API")
        .await
        .map_err(|e| e.to_string())?;
    let entries: Vec<GhContentEntry> = serde_json::from_slice(&body)
        .map_err(|e| format!("Flowseal contents parse failed: {e}"))?;
    let mut names: Vec<String> = entries
        .into_iter()
        .map(|e| e.name)
        .filter(|n| is_safe_flowseal_bat_filename(n))
        .collect();
    names.sort();
    names.dedup();
    Ok(names)
}

pub(crate) fn sanitize_upstream_flowseal_bat(raw: &str) -> String {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines: Vec<String> = Vec::new();
    let mut prev_blank = false;
    let mut in_discord_voice = false;
    for line in normalized.lines() {
        let stripped = line.trim().trim_end_matches('^').trim_end();
        let compact: String = stripped.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact == INLINE_ZERO256_LUA_CANONICAL {
            continue;
        }
        let is_blank = line.trim().is_empty();
        if is_blank && prev_blank {
            continue;
        }
        let mut updated = line.to_string();
        if updated.contains("--wf-udp-out=") && updated.contains("50000-50100") {
            updated = updated.replace("50000-50100", "50000-65535");
        }
        if updated.contains("--name=\"Discord Voice\"") {
            in_discord_voice = true;
        } else if in_discord_voice && updated.trim_start().starts_with("--new") {
            in_discord_voice = false;
        } else if in_discord_voice && updated.contains("--filter-udp=19294-19344,50000-50100") {
            updated = updated.replace("50000-50100", "50000-65535");
        }
        lines.push(updated);
        prev_blank = is_blank;
    }

    let has_voice = lines.iter().any(|l| l.contains("--name=\"Discord Voice\""));
    let has_stream = lines.iter().any(|l| l.contains("--name=\"Discord Stream\""));
    if has_voice && !has_stream {
        if let Some(media_idx) = lines.iter().position(|l| l.contains("--name=\"Discord Media\"")) {
            let block = [
                "--name=\"Discord Stream\" ^",
                "--filter-udp=19294-19344,50000-50100 ^",
                "--filter-l7=unknown ^",
                "--out-range=-n4 ^",
                "--payload=unknown ^",
                "--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 ^",
                "--new ^",
                "",
            ];
            for (offset, entry) in block.iter().enumerate() {
                lines.insert(media_idx + offset, (*entry).to_string());
            }
        }
    }

    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn normalize_strategy_for_compare(raw: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut prev_blank = false;
    let mut skipping_discord_stream = false;
    for raw_line in raw.replace("\r\n", "\n").replace('\r', "\n").lines() {
        let mut line = raw_line.trim_end().to_string();
        if skipping_discord_stream {
            if line.trim_start().starts_with("--new") {
                skipping_discord_stream = false;
            }
            continue;
        }
        if line.contains("--name=\"Discord Stream\"") {
            skipping_discord_stream = true;
            continue;
        }
        if (line.contains("--wf-udp-out=") && line.contains("50000-65535"))
            || line.contains("--filter-udp=19294-19344,50000-65535")
        {
            line = line.replace("50000-65535", "50000-50100");
        }
        let is_blank = line.trim().is_empty();
        if is_blank && prev_blank {
            continue;
        }
        out.push(line);
        prev_blank = is_blank;
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    out.join("\n")
}

fn flowseal_preset_stem(filename: &str) -> &str {
    filename.strip_suffix(".bat").unwrap_or(filename)
}

fn flowseal_target(dir: &std::path::Path, slug: &str) -> std::io::Result<Option<std::path::PathBuf>> {
    if dir.join(format!("{slug}.config")).try_exists()? {
        return Ok(None);
    }
    Ok(Some(dir.join(format!("{slug}.z2"))))
}

fn flowseal_preset_slug(stem: &str) -> String {
    let base = crate::zapret_config::slugify_strategy_name(stem).unwrap_or_else(|_| {
        stem.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    });
    format!("flowseal-{base}")
}

fn flowseal_raw_url(filename: &str) -> String {
    let mut encoded = String::with_capacity(filename.len() + 8);
    for b in filename.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => {
                encoded.push(b as char);
            }
            _ => encoded.push_str(&format!("%{b:02X}")),
        }
    }
    format!("{FLOWSEAL_RAW_PREFIX}{encoded}")
}

fn validate_compiled_flowseal_bat(raw: &str) -> bool {
    let win_lua = Path::new(r"C:\Users\Test\AppData\Local\zhub\zapret2\lua");
    let win_lists = Path::new(r"C:\Users\Test\AppData\Local\zhub\lists");
    let win_fake = Path::new(r"C:\Users\Test\AppData\Local\zhub\fake");
    let lin_lua = Path::new("/var/lib/zhub/zapret2/lua");
    let lin_lists = Path::new("/var/lib/zhub/lists");
    let lin_fake = Path::new("/var/lib/zhub/fake");
    crate::zapret_config::compile_zapret2_args(raw, win_lua, win_lists, win_fake, true).is_ok()
        && crate::zapret_config::compile_zapret2_args(raw, lin_lua, lin_lists, lin_fake, false)
            .is_ok()
}

async fn download_flowseal_bat(
    client: &reqwest::Client,
    filename: &str,
) -> Result<String, String> {
    let url = flowseal_raw_url(filename);
    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| format!("{filename}: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("{filename}: HTTP {}", resp.status()));
    }
    let bytes = read_bounded_bytes(resp, MAX_PRESET_FILE_BYTES, filename)
        .await
        .map_err(|e| e.to_string())?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("{filename}: invalid UTF-8"))?;
    Ok(sanitize_upstream_flowseal_bat(&text))
}

fn build_local_flowseal_map(paths: &AppPaths) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for item in crate::catalog::list_strategies(Some(&paths.custom_strategies_dir)) {
        if let Some(stem) = item.name.strip_prefix("Flowseal: ") {
            if let Ok(raw) =
                crate::catalog::read_strategy_text(&item.id, Some(&paths.custom_strategies_dir))
            {
                let slug = flowseal_preset_slug(stem);
                map.insert(slug, normalize_strategy_for_compare(&raw));
            }
        }
    }
    if let Ok(entries) = fs::read_dir(&paths.custom_strategies_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("z2") {
                continue;
            }
            let Some(slug) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !slug.starts_with("flowseal-") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&path) {
                map.insert(slug.to_string(), normalize_strategy_for_compare(&raw));
            }
        }
    }
    map
}

pub async fn check_strategy_updates(paths: &AppPaths) -> StrategyUpdateReport {
    let v2_installed = read_installed_zapret2_version(paths);
    let v1_installed = read_installed_zapret_version(paths);
    let mut report = StrategyUpdateReport {
        checked_at: unix_now(),
        zapret2_installed: v2_installed.clone(),
        zapret1_installed: v1_installed.clone(),
        ..StrategyUpdateReport::default()
    };

    let client = match build_github_client(12) {
        Ok(c) => c,
        Err(e) => {
            report.error = e.to_string();
            return report;
        }
    };

    let (fs_tag_res, z2_tag_res, z1_tag_res, list_res) = tokio::join!(
        fetch_latest_tag_via_redirect(FLOWSEAL_REPO),
        fetch_latest_tag_via_redirect(ZAPRET2_REPO),
        fetch_latest_tag_via_redirect(ZAPRET1_REPO),
        fetch_flowseal_preset_filenames(&client),
    );

    if let Ok(tag) = fs_tag_res {
        report.flowseal_tag = Some(tag);
    }
    if let Ok(tag) = z2_tag_res {
        report.zapret2_update_available = match v2_installed.as_deref() {
            Some(cur) => is_newer_version(cur, &tag),
            None => false,
        };
        report.zapret2_latest = Some(tag);
    }
    if let Ok(tag) = z1_tag_res {
        report.zapret1_update_available = match v1_installed.as_deref() {
            Some(cur) => is_newer_version(cur, &tag),
            None => false,
        };
        report.zapret1_latest = Some(tag);
    }

    let filenames = match list_res {
        Ok(list) => list,
        Err(e) => {
            report.error = e;
            return report;
        }
    };
    report.remote_count = filenames.len();

    let local_map = build_local_flowseal_map(paths);
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(6));
    let mut handles = Vec::with_capacity(filenames.len());
    for filename in filenames {
        let client = client.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let sanitized = download_flowseal_bat(&client, &filename).await.ok()?;
            Some((filename, sanitized))
        }));
    }

    let mut failed_count = 0usize;
    for handle in handles {
        let Ok(Some((filename, sanitized))) = handle.await else {
            failed_count += 1;
            continue;
        };
        if !validate_compiled_flowseal_bat(&sanitized) {
            failed_count += 1;
            continue;
        }
        let stem = flowseal_preset_stem(&filename);
        let slug = flowseal_preset_slug(stem);
        let display_name = format!("Flowseal: {stem}");
        let norm_remote = normalize_strategy_for_compare(&sanitized);
        let url = flowseal_raw_url(&filename);
        match local_map.get(&slug) {
            None => report.new_presets.push(UpstreamStrategyItem {
                filename,
                name: display_name,
                slug,
                status: "new".to_string(),
                download_url: url,
            }),
            Some(norm_local) if norm_local != &norm_remote => {
                report.updated_presets.push(UpstreamStrategyItem {
                    filename,
                    name: display_name,
                    slug,
                    status: "updated".to_string(),
                    download_url: url,
                });
            }
            Some(_) => {
                report.up_to_date_count += 1;
            }
        }
    }

    if report.remote_count > 0
        && report.new_presets.is_empty()
        && report.updated_presets.is_empty()
        && report.up_to_date_count == 0
        && failed_count > 0
    {
        report.error = format!(
            "Failed to fetch or validate upstream Flowseal presets ({failed_count}/{})",
            report.remote_count
        );
    }

    report.new_presets.sort_by(|a, b| a.name.cmp(&b.name));
    report.updated_presets.sort_by(|a, b| a.name.cmp(&b.name));
    report
}

pub async fn sync_upstream_strategies(
    paths: &AppPaths,
    filenames: &[String],
) -> ZhubResult<(usize, usize, usize)> {
    if filenames.len() > MAX_SYNC_FILENAMES {
        return Err(ZhubError::validation(
            "filenames",
            format!("too many strategies requested (max {MAX_SYNC_FILENAMES})"),
        ));
    }
    let client = build_github_client(12)?;
    let local_map = build_local_flowseal_map(paths);

    fs::create_dir_all(&paths.custom_strategies_dir)?;
    let mut added = 0usize;
    let mut updated = 0usize;
    let mut skipped = 0usize;

    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(6));
    let mut handles = Vec::with_capacity(filenames.len());
    for raw_name in filenames {
        if !is_safe_flowseal_bat_filename(raw_name) {
            skipped += 1;
            continue;
        }
        let filename = raw_name.clone();
        let client = client.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            let sanitized = download_flowseal_bat(&client, &filename).await.ok()?;
            Some((filename, sanitized))
        }));
    }

    for handle in handles {
        let Ok(Some((filename, sanitized))) = handle.await else {
            skipped += 1;
            continue;
        };
        if !validate_compiled_flowseal_bat(&sanitized) {
            skipped += 1;
            continue;
        }
        let stem = flowseal_preset_stem(&filename);
        let slug = flowseal_preset_slug(stem);
        let Some(target) = flowseal_target(&paths.custom_strategies_dir, &slug)? else {
            skipped += 1;
            continue;
        };
        let existed = target.is_file() || local_map.contains_key(&slug);
        atomic_write_bytes(&target, sanitized.as_bytes(), false)?;
        if existed {
            updated += 1;
        } else {
            added += 1;
        }
    }

    Ok((added, updated, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;

    #[test]
    fn github_release_page_fallback_maps_api_url_and_redirect_tag() {
        assert_eq!(
            github_release_page_url(SINGBOX_REPO_API).as_deref(),
            Some("https://github.com/Leadaxe/sing-box-lx/releases/latest")
        );
        assert!(github_release_page_url("https://api.github.com/repos/a/b/issues/latest").is_none());
        let url = Url::parse("https://github.com/Leadaxe/sing-box-lx/releases/tag/1.14.11-lx.61").unwrap();
        assert_eq!(release_tag_from_url(&url).as_deref(), Some("1.14.11-lx.61"));
        assert!(release_tag_from_url(&Url::parse("https://evil.example/Leadaxe/sing-box-lx/releases/tag/1.14.11-lx.61").unwrap()).is_none());
    }

    #[test]
    fn github_rate_limit_errors_are_silent_for_update_banner() {
        assert!(is_github_rate_limit_error("sing-box release API returned HTTP 403 Forbidden"));
        assert!(is_github_rate_limit_error("zapret release API returned HTTP 429 Too Many Requests"));
        assert!(!is_github_rate_limit_error("timeout"));
    }

    #[test]
    fn flowseal_skips_classic_strategy_names() {
        let dir = TempDir::new().unwrap();
        let slug = flowseal_preset_slug(flowseal_preset_stem("general (ALT10).bat"));
        let target = flowseal_target(dir.path(), &slug).unwrap().unwrap();
        std::fs::write(target.with_extension("config"), "classic").unwrap();
        assert!(flowseal_target(dir.path(), &slug).unwrap().is_none());
    }

    #[test]
    fn flowseal_compare_ignores_zhub_discord_overlay_and_detects_real_changes() {
        let upstream = "\
start \"zapret: %~n0\" /min \"%BIN%winws2.exe\" --wf-tcp-out=80,443,%GameFilterTCP% --wf-udp-out=443,19294-19344,50000-50100,%GameFilterUDP% %YoutubeWSOptions% ^\n\
\n\
--name=\"Discord Voice\" ^\n\
--filter-udp=19294-19344,50000-50100 ^\n\
--filter-l7=discord,stun ^\n\
--payload=discord_ip_discovery,stun ^\n\
--lua-desync=fake:blob=ACTIVE_DISCORD:repeats=6 ^\n\
--new ^\n\
\n\
--name=\"Discord Media\" ^\n\
--filter-tcp=443 ^\n\
--lua-desync=multisplit:pos=1 ^\n\
--new ^\n";

        let patched = sanitize_upstream_flowseal_bat(upstream);
        assert!(patched.contains("--wf-udp-out=443,19294-19344,50000-65535"));
        assert!(patched.contains("--filter-udp=19294-19344,50000-65535"));
        assert!(patched.contains("--name=\"Discord Stream\""));
        assert_eq!(
            normalize_strategy_for_compare(&patched),
            normalize_strategy_for_compare(upstream),
        );

        let changed = upstream.replace("repeats=6", "repeats=8");
        assert_ne!(
            normalize_strategy_for_compare(&patched),
            normalize_strategy_for_compare(&changed),
        );
    }

    #[test]
    fn app_update_contract_requires_matching_host_package_and_digest() {
        use crate::app_update::PackageTarget::{LinuxX64, WindowsX64};
        let tag = "v1.2.4";
        let name = "ZHub-1.2.4-Setup-x64.exe";
        let url = format!("https://github.com/othoryel/zhub/releases/download/{tag}/{name}");
        let mut release: GithubRelease = serde_json::from_value(serde_json::json!({
            "tag_name": tag, "html_url": "https://example.invalid",
            "assets": [{"name": name, "browser_download_url": url, "digest": format!("sha256:{}", "a".repeat(64))}]
        })).unwrap();
        let info = |r: &GithubRelease, platform| app_release_info(r, "1.2.3", platform).unwrap();
        assert_eq!(info(&release, Some(WindowsX64)).installable_tag.as_deref(), Some(tag));
        assert_eq!(info(&release, Some(WindowsX64)).url, format!("{TAG_PAGE}{tag}"));
        assert!(info(&release, Some(LinuxX64)).installable_tag.is_none());
        assert!(info(&release, None).installable_tag.is_none());
        release.assets[0].digest = None;
        assert!(info(&release, Some(WindowsX64)).installable_tag.is_none());
        release.assets.clear();
        let found = info(&release, Some(WindowsX64));
        assert_eq!(found.tag, tag);
        assert!(found.installable_tag.is_none());
        let linux_name = "ZHub-1.2.4-Linux-x86_64.tar.gz";
        release.assets.push(GithubAsset {
            name: linux_name.into(),
            browser_download_url: format!("https://github.com/othoryel/zhub/releases/download/{tag}/{linux_name}"),
            digest: Some(format!("sha256:{}", "b".repeat(64))),
        });
        assert_eq!(info(&release, Some(LinuxX64)).installable_tag.as_deref(), Some(tag));
        assert!(info(&release, Some(WindowsX64)).installable_tag.is_none());
        release.prerelease = true;
        assert!(app_release_info(&release, "1.2.3", Some(WindowsX64)).is_none());
        release.prerelease = false;
        release.draft = true;
        assert!(app_release_info(&release, "1.2.3", Some(WindowsX64)).is_none());
    }

    #[tokio::test]
    async fn app_update_contract_http_fallback_does_not_authorize_an_installer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // Isolated HTTP metadata; the real package URL is never requested or executed.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (endpoint, status, body) in [
                ("/latest", "404 Not Found", "{}"),
                ("/tags", "200 OK", r#"[{"name":"v2.0.0-rc.1"},{"name":"v1.2.4"}]"#),
                ("/latest", "200 OK", r#"{"tag_name":"v1.2.4","assets":[]}"#),
            ] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    assert!(header.len() < 4096);
                    header.push(socket.read_u8().await.unwrap());
                }
                assert!(String::from_utf8(header).unwrap().starts_with(&format!("GET {endpoint} ")));
                socket.write_all(format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                ).as_bytes()).await.unwrap();
            }
        });
        crate::init_crypto_provider();
        let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(3)).build().unwrap();
        let latest = format!("{base}/latest");
        let tags = format!("{base}/tags");
        let first = fetch_zhub_latest_from(&client, &latest, &tags).await.unwrap();
        assert_eq!(first.tag, "v1.2.4");
        assert!(first.url.ends_with("/tags") && first.installable_tag.is_none());
        let second = fetch_zhub_latest_from(&client, &latest, &tags).await.unwrap();
        assert_eq!(second.tag, "v1.2.4");
        assert!(second.url.ends_with("/releases/tag/v1.2.4") && second.installable_tag.is_none());
        server.await.unwrap();
    }

    #[test]
    fn app_update_contract_tags_are_only_discovery_hints() {
        let tags = ["v9.0.0-beta.1", "nightly", "v1.3", "v1.2.4", "v1.2.10"]
            .into_iter().map(|name| GithubTag { name: name.into() }).collect();
        let found = tag_only_info(tags).unwrap();
        assert_eq!(found.tag, "v1.3");
        assert_eq!(found.url, "https://github.com/othoryel/zhub/tags");
        assert!(found.installable_tag.is_none());
        assert!(tag_only_info(vec![GithubTag { name: "v9.0-rc.2".into() }]).is_none());
    }

    #[tokio::test]
    async fn release_poll_uses_only_head_and_respects_rate_limits() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/latest", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for status in ["302 Found", "302 Found", "429 Too Many Requests"] {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                let mut used = 0;
                while !buf[..used].ends_with(b"\r\n\r\n") {
                    let n = socket.read(&mut buf[used..]).await.unwrap();
                    assert!(n > 0);
                    used += n;
                }
                assert!(buf.starts_with(b"HEAD /latest "));
                let header = if status.starts_with("429") {
                    "Retry-After: 600".to_string()
                } else { format!("Location: {TAG_PAGE}v9.0.1") };
                let response = format!("HTTP/1.1 {status}\r\n{header}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                socket.write_all(response.as_bytes()).await.unwrap();
            }
        });
        crate::init_crypto_provider();
        let client = reqwest::Client::builder().no_proxy().redirect(Policy::none())
            .timeout(Duration::from_secs(3)).build().unwrap();
        let tag = poll_page(&client, &url, None).await.unwrap().unwrap();
        assert_eq!(tag, "v9.0.1");
        assert!(poll_page(&client, &url, Some(&tag)).await.unwrap().is_none());
        assert_eq!(poll_page(&client, &url, None).await.unwrap_err(), Duration::from_secs(600));
        server.await.unwrap();
        assert_eq!(release_tag(&format!("{TAG_PAGE}v1.1")), Some("v1.1"));
        for bad in ["v2.0.0-beta", "v2.0.0/extra", "v2.3.4?test", "v1..3"] {
            assert!(release_tag(&format!("{TAG_PAGE}{bad}")).is_none());
        }
        assert!(release_tag("https://example.org/releases/tag/v2.0.0").is_none());
    }

    #[tokio::test]
    #[ignore = "requires live GitHub"]
    async fn release_poll_live() {
        let tag = poll_release(None).await.unwrap().unwrap();
        eprintln!("GitHub latest: {tag}");
        assert_eq!(poll_release(Some(&tag)).await.unwrap(), None);
    }

    fn sha256_hex(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    #[test]
    fn is_newer_version_handles_two_part_and_three_part_versions() {
        assert!(is_newer_version("v72.12", "v72.13"));
        assert!(is_newer_version("72.12", "v72.13"));
        assert!(!is_newer_version("v72.13", "v72.13"));
        assert!(!is_newer_version("v72.13", "72.12"));

        assert!(!is_newer_version("3.0.0", "v2.0.0"));
        assert!(is_newer_version("2.0.0", "2.1.0"));
        assert!(is_newer_version("v3.0.0", "v3.0.1"));
        assert!(is_newer_version("v0.9.4.5", "v0.9.4.6"));
        assert!(!is_newer_version("v0.9.4.5", "v0.9.4.5"));
        assert!(!is_newer_version("invalid", "3.0.0"));
    }

    #[test]
    fn zapret_release_manifest_and_asset_must_agree() {
        let name = "zapret2-v1.0.9.tar.gz";
        let hash = "a".repeat(64);
        let digest = format!("sha256:{hash}");
        let binaries = format!("{}  zapret2-v1.0.9/binaries/linux-x86_64/nfqws2", "b".repeat(64));
        let map = resolve_zapret_hashes(&binaries, name, Some(&digest)).unwrap();
        assert_eq!(map.len(), 2);
        verify_archive_sha256(name, &hash, &map).unwrap();
        assert!(verify_archive_sha256(name, &"c".repeat(64), &map).is_err());
        assert!(resolve_zapret_hashes(&binaries, name, None).is_err());
        assert!(resolve_zapret_hashes(&binaries, name, Some("sha256:bad")).is_err());
        let listed = format!("{hash}  {name}");
        assert!(resolve_zapret_hashes(&listed, name, None).is_ok());
        assert!(resolve_zapret_hashes(&listed, name, Some(&digest)).is_ok());
        let different = format!("sha256:{}", "c".repeat(64));
        assert!(resolve_zapret_hashes(&listed, name, Some(&different)).is_err());
    }

    #[test]
    fn zapret_release_local_fixture() {
        let Some(dir) = std::env::var_os("ZHUB_TEST_ZAPRET_RELEASE") else { return };
        let dir = Path::new(&dir);
        let name = "zapret2-v1.0.9.tar.gz";
        let digest = "sha256:00144e38f19ad1a82e5671310fcf854f0a27a7af3a17e2038b027336eb8caac6";
        let manifest = fs::read_to_string(dir.join("zsha.txt")).unwrap();
        let hashes = resolve_zapret_hashes(&manifest, name, Some(digest)).unwrap();
        let archive = dir.join("zreal.tar.gz");
        verify_archive_file_sha256(&archive, name, &hashes).unwrap();
        let temp = tempfile::tempdir().unwrap();
        let stage = temp.path().join("stage");
        let lua = temp.path().join("lua");
        let files = extract_test_tar(&archive, &hashes, true, &stage,
            &temp.path().join("fake"), Some(&lua), true).unwrap();
        assert!(!files.is_empty());
        assert!(fs::read_dir(lua).unwrap().next().is_some());
        #[cfg(target_os = "linux")]
        assert!(stage.join("nfqws2").is_file());
    }

    #[test]
    fn parse_sha256sum_txt_parses_standard_and_binary_formats() {
        let h1 = "a".repeat(64);
        let h2 = "B".repeat(64);
        let sample = format!(
            "# comment line\n\
             {h1}  zapret-v72.13/binaries/windows-x86_64/winws.exe\n\
             {h2} *./zapret-v72.13\\binaries\\windows-x86_64\\WinDivert.dll\n\
             not_a_hash  foo.bin\n"
        );
        let map = parse_sha256sum_txt(&sample);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get("zapret-v72.13/binaries/windows-x86_64/winws.exe")
                .map(String::as_str),
            Some(h1.as_str())
        );
        assert_eq!(
            map.get("zapret-v72.13/binaries/windows-x86_64/WinDivert.dll")
                .map(String::as_str),
            Some("b".repeat(64).as_str())
        );
    }

    #[test]
    fn validate_zapret_download_url_blocks_untrusted_hosts() {
        assert!(validate_zapret_download_url(
            "https://github.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13.zip"
        )
        .is_ok());
        assert!(validate_zapret_download_url(
            "http://github.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13.zip"
        )
        .is_err());
        assert!(validate_zapret_download_url(
            "https://evil.example.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13.zip"
        )
        .is_err());

        assert!(validate_zapret2_download_url(
            "https://github.com/bol-van/zapret2/releases/download/v0.9.4.5/zapret2-v0.9.4.5.zip"
        )
        .is_ok());
        assert!(validate_zapret2_download_url(
            "https://github.com/bol-van/zapret/releases/download/v72.13/zapret-v72.13.zip"
        )
        .is_err());
        assert!(validate_zapret_download_url(
            "https://github.com/bol-van/zapret/releases/download/../../../../attacker/repo/releases/download/v1/evil.zip"
        )
        .is_err());
        assert!(validate_zapret_download_url(
            "https://github.com/bol-van/zapret/releases/download/%2e%2e/%2e%2e/attacker/repo/evil.zip"
        )
        .is_err());
    }

    #[test]
    fn verify_and_extract_rejects_zip_slip() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("slip.zip");
        let file = File::create(&zip_path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        writer
            .start_file("../evil.exe", SimpleFileOptions::default())
            .unwrap();
        writer.write_all(b"pwned").unwrap();
        writer.finish().unwrap();

        let hashes = HashMap::new();
        let res = verify_and_extract_zapret_zip(
            &zip_path,
            &hashes,
            &dir.path().join("staging"),
            &dir.path().join("fake"),
        );
        assert!(matches!(res, Err(ZhubError::Security(_))));
    }

    #[test]
    fn verify_and_extract_passes_valid_sha256_and_fails_on_tamper() {
        let dir = TempDir::new().unwrap();
        let (arch, required) = target_binary_spec();

        let build_zip = |path: &Path, tamper: bool| -> HashMap<String, String> {
            let f = File::create(path).unwrap();
            let mut writer = zip::ZipWriter::new(f);
            let mut hashes = HashMap::new();

            for (idx, &name) in required.iter().enumerate() {
                let entry_path = format!("zapret-v72.13/binaries/{arch}/{name}");
                let good_bytes = format!("payload-{name}-{idx}").into_bytes();
                hashes.insert(entry_path.clone(), sha256_hex(&good_bytes));

                writer
                    .start_file(&entry_path, SimpleFileOptions::default())
                    .unwrap();
                if tamper && idx == 0 {
                    writer.write_all(b"tampered-bytes").unwrap();
                } else {
                    writer.write_all(&good_bytes).unwrap();
                }
            }

            writer
                .start_file(
                    "zapret-v72.13/files/fake/tls_clienthello_www_google_com.bin",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"\x16\x03\x01fake").unwrap();

            writer.finish().unwrap();
            hashes
        };

        // 1. Valid archive passes verification and extracts binaries + fake .bin
        let good_zip = dir.path().join("good.zip");
        let good_hashes = build_zip(&good_zip, false);
        let staging = dir.path().join("staging-ok");
        let fake_dir = dir.path().join("fake-ok");
        let extracted =
            verify_and_extract_zapret_zip(&good_zip, &good_hashes, &staging, &fake_dir).unwrap();
        assert_eq!(extracted.len(), required.len());
        for &name in required {
            assert!(staging.join(name).is_file());
        }
        assert!(fake_dir
            .join("tls_clienthello_www_google_com.bin")
            .is_file());

        // 2. Tampered archive fails closed with ZhubError::Security
        let bad_zip = dir.path().join("tampered.zip");
        let bad_hashes = build_zip(&bad_zip, true);
        let staging_bad = dir.path().join("staging-bad");
        let fake_bad = dir.path().join("fake-bad");
        let res = verify_and_extract_zapret_zip(&bad_zip, &bad_hashes, &staging_bad, &fake_bad);
        assert!(matches!(res, Err(ZhubError::Security(_))));
    }

    #[test]
    fn verify_and_extract_zapret2_extracts_lua_and_rejects_tamper() {
        let dir = TempDir::new().unwrap();
        let (arch, required) = target_binary_spec_for_engine(true).unwrap();

        let build_zip = |path: &Path, tamper: bool| -> HashMap<String, String> {
            let f = File::create(path).unwrap();
            let mut writer = zip::ZipWriter::new(f);
            let mut hashes = HashMap::new();

            for (idx, &name) in required.iter().enumerate() {
                let entry_path = format!("zapret2-v0.9.4.5/binaries/{arch}/{name}");
                let good_bytes = format!("z2-payload-{name}-{idx}").into_bytes();
                hashes.insert(entry_path.clone(), sha256_hex(&good_bytes));

                writer
                    .start_file(&entry_path, SimpleFileOptions::default())
                    .unwrap();
                if tamper && idx == 0 {
                    writer.write_all(b"tampered-z2").unwrap();
                } else {
                    writer.write_all(&good_bytes).unwrap();
                }
            }

            writer
                .start_file(
                    "zapret2-v0.9.4.5/lua/zapret-lib.lua",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"function DLOG() end\n").unwrap();

            writer
                .start_file(
                    "zapret2-v0.9.4.5/lua/zapret-antidpi.lua",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"function multisplit() end\n").unwrap();

            writer
                .start_file(
                    "zapret2-v0.9.4.5/files/fake/tls_clienthello_www_google_com.bin",
                    SimpleFileOptions::default(),
                )
                .unwrap();
            writer.write_all(b"\x16\x03\x01z2fake").unwrap();

            writer.finish().unwrap();
            hashes
        };

        let good_zip = dir.path().join("z2-good.zip");
        let good_hashes = build_zip(&good_zip, false);
        let staging = dir.path().join("staging-z2");
        let lua_dir = dir.path().join("lua-z2");
        let fake_dir = dir.path().join("fake-z2");

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            fs::create_dir_all(&lua_dir).unwrap();
            let first = lua_dir.join("zapret-lib.lua");
            let second = lua_dir.join("zapret-antidpi.lua");
            fs::write(&first, b"old").unwrap();
            fs::write(&second, b"old").unwrap();
            let _lock = fs::OpenOptions::new().read(true).share_mode(1).open(&second).unwrap();
            verify_and_extract_zapret2_zip(&good_zip, &good_hashes, &staging, &lua_dir, &fake_dir)
                .unwrap_err();
            assert_eq!(fs::read(&first).unwrap(), b"old");
            assert_eq!(fs::read(&second).unwrap(), b"old");
        }
        let extracted = verify_and_extract_zapret2_zip(
            &good_zip,
            &good_hashes,
            &staging,
            &lua_dir,
            &fake_dir,
        )
        .unwrap();
        assert_eq!(extracted.len(), required.len());
        for &name in required {
            assert!(staging.join(name).is_file());
        }
        assert!(lua_dir.join("zapret-lib.lua").is_file());
        assert!(lua_dir.join("zapret-antidpi.lua").is_file());
        assert!(fake_dir.join("tls_clienthello_www_google_com.bin").is_file());

        let bad_zip = dir.path().join("z2-bad.zip");
        let bad_hashes = build_zip(&bad_zip, true);
        let res = verify_and_extract_zapret2_zip(
            &bad_zip,
            &bad_hashes,
            &dir.path().join("staging-z2-bad"),
            &dir.path().join("lua-z2-bad"),
            &dir.path().join("fake-z2-bad"),
        );
        assert!(matches!(res, Err(ZhubError::Security(_))));
    }

    fn append_tar_file<W: Write>(builder: &mut tar::Builder<W>, path: &str, data: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append_data(&mut header, path, data).unwrap();
    }

    #[test]
    fn tar_gz_happy_path_and_archive_sha256_verification() {
        let dir = TempDir::new().unwrap();
        let (arch, required) = target_binary_spec_for_engine(true).unwrap();
        let archive_name = "zapret2-v0.9.4.5.tar.gz";
        let tar_gz_path = dir.path().join(archive_name);

        {
            let file = File::create(&tar_gz_path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);

            for (idx, &name) in required.iter().enumerate() {
                let entry_path = format!("zapret2-v0.9.4.5/binaries/{arch}/{name}");
                let payload = format!("tar-z2-payload-{name}-{idx}").into_bytes();
                append_tar_file(&mut builder, &entry_path, &payload);
            }
            append_tar_file(
                &mut builder,
                "zapret2-v0.9.4.5/lua/zapret-lib.lua",
                b"function DLOG() end\n",
            );
            append_tar_file(
                &mut builder,
                "zapret2-v0.9.4.5/files/fake/tls_clienthello_www_google_com.bin",
                b"\x16\x03\x01tarfake",
            );

            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap();
        }

        // Standard GitHub release sha256sum.txt hashes the archive itself
        let archive_bytes = fs::read(&tar_gz_path).unwrap();
        let mut archive_hashes = HashMap::new();
        archive_hashes.insert(archive_name.to_string(), sha256_hex(&archive_bytes));

        // 1. Valid archive SHA-256 passes
        verify_archive_file_sha256(&tar_gz_path, archive_name, &archive_hashes).unwrap();

        // 2. Missing archive entry fails closed with ZhubError::Security
        let empty_hashes = HashMap::new();
        assert!(matches!(
            verify_archive_file_sha256(&tar_gz_path, archive_name, &empty_hashes),
            Err(ZhubError::Security(_))
        ));

        // 3. Mismatched archive hash fails closed with ZhubError::Security
        let mut wrong_hashes = HashMap::new();
        wrong_hashes.insert(archive_name.to_string(), "0".repeat(64));
        assert!(matches!(
            verify_archive_file_sha256(&tar_gz_path, archive_name, &wrong_hashes),
            Err(ZhubError::Security(_))
        ));

        // 4. Verified archive extracts cleanly even when sha256sum.txt only has archive hash
        let staging = dir.path().join("staging-tar-ok");
        let lua_dir = dir.path().join("lua-tar-ok");
        let fake_dir = dir.path().join("fake-tar-ok");
        let extracted = extract_test_tar(
            &tar_gz_path,
            &archive_hashes,
            true,
            &staging,
            &fake_dir,
            Some(&lua_dir),
            true,
        )
        .unwrap();
        assert_eq!(extracted.len(), required.len());
        for &name in required {
            assert!(staging.join(name).is_file());
        }
        assert!(lua_dir.join("zapret-lib.lua").is_file());
        assert!(fake_dir
            .join("tls_clienthello_www_google_com.bin")
            .is_file());
    }

    #[test]
    fn tar_gz_rejects_symlinks() {
        let dir = TempDir::new().unwrap();
        let tar_gz_path = dir.path().join("symlink.tar.gz");

        {
            let file = File::create(&tar_gz_path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);

            let mut header = tar::Header::new_gnu();
            header.set_entry_type(EntryType::Symlink);
            header.set_size(0);
            header.set_mode(0o777);
            builder
                .append_link(&mut header, "zapret-v72.13/evil_link", "/etc/passwd")
                .unwrap();

            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap();
        }

        let hashes = HashMap::new();
        let res = extract_test_tar(
            &tar_gz_path,
            &hashes,
            true,
            &dir.path().join("staging"),
            &dir.path().join("fake"),
            None,
            false,
        );
        assert!(matches!(res, Err(ZhubError::Security(_))));

        let sb_res = extract_singbox_from_tar_gz(&tar_gz_path);
        assert!(matches!(sb_res, Err(ZhubError::Security(_))));
    }

    #[test]
    fn tar_gz_rejects_tar_slip() {
        let dir = TempDir::new().unwrap();
        let tar_gz_path = dir.path().join("tarslip.tar.gz");

        {
            let file = File::create(&tar_gz_path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);

            let mut header = tar::Header::new_gnu();
            let evil_path = b"../evil.bin";
            header.as_old_mut().name[..evil_path.len()].copy_from_slice(evil_path);
            header.set_entry_type(EntryType::Regular);
            header.set_size(5);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append(&header, &b"pwned"[..]).unwrap();

            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap();
        }

        let hashes = HashMap::new();
        let res = extract_test_tar(
            &tar_gz_path,
            &hashes,
            true,
            &dir.path().join("staging"),
            &dir.path().join("fake"),
            None,
            false,
        );
        assert!(matches!(res, Err(ZhubError::Security(_))));

        let sb_res = extract_singbox_from_tar_gz(&tar_gz_path);
        assert!(matches!(sb_res, Err(ZhubError::Security(_))));
    }

    #[test]
    fn tar_gz_enforces_size_caps() {
        let dir = TempDir::new().unwrap();
        let (arch, required) = target_binary_spec_for_engine(true).unwrap();
        let tar_gz_path = dir.path().join("oversize.tar.gz");

        {
            let file = File::create(&tar_gz_path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);

            for &name in required {
                let entry_path = format!("zapret2-v0.9.4.5/binaries/{arch}/{name}");
                append_tar_file(&mut builder, &entry_path, b"bin");
            }
            let oversized_lua = vec![b'a'; (MAX_LUA_FILE_BYTES as usize) + 1];
            append_tar_file(
                &mut builder,
                "zapret2-v0.9.4.5/lua/huge.lua",
                &oversized_lua,
            );

            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap();
        }

        let hashes = HashMap::new();
        let res = extract_test_tar(
            &tar_gz_path,
            &hashes,
            true,
            &dir.path().join("staging"),
            &dir.path().join("fake"),
            Some(&dir.path().join("lua")),
            true,
        );
        assert!(matches!(res, Err(ZhubError::Security(_))));
    }

    #[test]
    fn singbox_tar_gz_extracts_binary_and_arch_and_digest_helpers_work() {
        let dir = TempDir::new().unwrap();
        let tar_gz_path = dir.path().join("sing-box-1.12.0-linux-amd64.tar.gz");

        {
            let file = File::create(&tar_gz_path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::default());
            let mut builder = tar::Builder::new(gz);
            append_tar_file(
                &mut builder,
                "sing-box-1.12.0-linux-amd64/LICENSE",
                b"GPLv3",
            );
            append_tar_file(
                &mut builder,
                "sing-box-1.12.0-linux-amd64/sing-box",
                b"\x7fELF-singbox",
            );
            let gz = builder.into_inner().unwrap();
            gz.finish().unwrap();
        }

        let extracted = extract_singbox_from_tar_gz(&tar_gz_path).unwrap();
        assert_eq!(extracted, b"\x7fELF-singbox");

        // Arch mappings fail closed on unsupported architectures
        assert_eq!(linux_zapret_arch_dir("x86_64").unwrap(), "linux-x86_64");
        assert_eq!(linux_zapret_arch_dir("aarch64").unwrap(), "linux-arm64");
        assert_eq!(linux_zapret_arch_dir("arm").unwrap(), "linux-arm");
        assert_eq!(linux_zapret_arch_dir("x86").unwrap(), "linux-x86");
        assert!(matches!(
            linux_zapret_arch_dir("riscv64"),
            Err(ZhubError::Platform(_))
        ));

        assert_eq!(
            singbox_linux_asset_suffix("x86_64").unwrap(),
            "-linux-amd64.tar.gz"
        );
        assert_eq!(
            singbox_linux_asset_suffix("aarch64").unwrap(),
            "-linux-arm64.tar.gz"
        );
        assert_eq!(
            singbox_linux_asset_suffix("arm").unwrap(),
            "-linux-armv7.tar.gz"
        );
        assert_eq!(
            singbox_linux_asset_suffix("x86").unwrap(),
            "-linux-386.tar.gz"
        );
        assert_eq!(
            singbox_linux_asset_suffix("riscv64").unwrap(),
            "-linux-riscv64.tar.gz"
        );
        assert!(matches!(
            singbox_linux_asset_suffix("powerpc64"),
            Err(ZhubError::Platform(_))
        ));

        // GitHub asset digest parsing
        let valid_hex = "a".repeat(64);
        assert_eq!(
            parse_github_asset_sha256_digest(Some(&format!("sha256:{}", valid_hex.to_uppercase())))
                .as_deref(),
            Some(valid_hex.as_str())
        );
        assert_eq!(parse_github_asset_sha256_digest(Some("sha512:abc")), None);
        assert_eq!(parse_github_asset_sha256_digest(Some("sha256:short")), None);
        assert_eq!(parse_github_asset_sha256_digest(None), None);

        // Archive preference: Linux prefers .tar.gz, Windows prefers .zip
        let rel = GithubRelease {
            tag_name: "v72.13".to_string(),
            draft: false,
            prerelease: false,
            html_url: String::new(),
            body: None,
            assets: vec![
                GithubAsset {
                    name: "zapret-v72.13.zip".to_string(),
                    browser_download_url: String::new(),
                    digest: None,
                },
                GithubAsset {
                    name: "zapret-v72.13.tar.gz".to_string(),
                    browser_download_url: String::new(),
                    digest: None,
                },
            ],
        };
        assert_eq!(
            find_release_archive_asset_for_platform(&rel, "zapret", true)
                .unwrap()
                .name,
            "zapret-v72.13.tar.gz"
        );
        assert_eq!(
            find_release_archive_asset_for_platform(&rel, "zapret", false)
                .unwrap()
                .name,
            "zapret-v72.13.zip"
        );

        // Path traversal / drive letter rejection
        assert!(sanitize_archive_rel_path(Path::new("../evil")).is_none());
        assert!(sanitize_archive_rel_path(Path::new("/etc/passwd")).is_none());
        assert!(sanitize_archive_rel_path(Path::new("C:\\Windows\\evil.dll")).is_none());
        assert!(sanitize_archive_rel_path(Path::new("a/b/../../evil")).is_none());
        assert!(sanitize_archive_rel_path(Path::new("zapret-v72.13/binaries/linux-x86_64/nfqws")).is_some());
    }

    #[test]
    fn upstream_strategy_update_helpers_sanitize_and_filter() {
        assert_eq!(
            parse_tag_from_redirect_location_for_repo(
                "https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0",
                FLOWSEAL_REPO,
            ),
            Some("2.0.0".to_string())
        );
        assert_eq!(
            parse_tag_from_redirect_location_for_repo(
                "https://github.com/bol-van/zapret2/releases/tag/v1.0.9?foo=bar",
                ZAPRET2_REPO,
            ),
            Some("v1.0.9".to_string())
        );
        // Reject foreign repo redirect
        assert_eq!(
            parse_tag_from_redirect_location_for_repo(
                "https://github.com/evil/repo/releases/tag/v9.9.9",
                ZAPRET2_REPO,
            ),
            None
        );
        assert_eq!(
            parse_tag_from_redirect_location_for_repo(
                "https://github.com/bol-van/zapret2/releases",
                ZAPRET2_REPO,
            ),
            None
        );

        let html = r#"{"items":[{"name":"general (ALT5).bat"},{"name":"general (ALT5).bat"},{"name":"general.bat"},{"name":"general/../evil.bat"},{"name":"service.bat"}]}"#;
        assert_eq!(
            parse_flowseal_bat_filenames_from_html(html),
            vec!["general (ALT5).bat".to_string(), "general.bat".to_string()]
        );

        // Handles whitespace and optional trailing caret variants of zero256 line
        let cleaned = sanitize_upstream_flowseal_bat(
            "--lua-init=@\"%LUA%blobs.lua\" ^\r\n  --lua-init=\"zero256 = string.rep(string.char(0), 256)\" ^\r\n--lua-init=\"zero256=string.rep(string.char(0),256)\"\r\n\r\n\r\n--new ^\r\n",
        );
        assert!(!cleaned.contains("zero256="));
        assert!(cleaned.contains("--lua-init=@\"%LUA%blobs.lua\" ^"));

        let unsafe_raw = "--lua-init=\"os.execute('whoami')\" ^\n";
        assert!(sanitize_upstream_flowseal_bat(unsafe_raw).contains("os.execute"));
        assert!(!validate_compiled_flowseal_bat(unsafe_raw));
    }
}
