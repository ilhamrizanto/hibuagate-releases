use crate::error::{AppError, AppResult};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

/// Endpoint default GitHub Releases untuk distribusi installer MSI HibuaGate.
pub const DEFAULT_GITHUB_RELEASES_API: &str =
    "https://api.github.com/repos/ilhamrizanto/hibuagate-releases/releases/latest";

#[derive(Debug, Deserialize)]
struct PlatformAsset {
    url: String,
    signature: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UpdateManifest {
    version: String,
    notes: Option<String>,
    pub_date: Option<String>,
    platforms: Option<HashMap<String, PlatformAsset>>,
}

#[derive(Debug, Deserialize)]
struct GitHubReleaseAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    body: Option<String>,
    published_at: Option<String>,
    assets: Vec<GitHubReleaseAsset>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub release_notes: Option<String>,
    pub published_at: Option<String>,
    pub download_url: Option<String>,
    pub has_ed25519_signature: bool,
    pub message: String,
}

fn parse_semver_triplet(raw: &str) -> Option<(u64, u64, u64)> {
    let cleaned = raw.trim().trim_start_matches('v');
    let core = cleaned.split('-').next()?;
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next().unwrap_or("0").parse().ok()?;
    let patch = parts.next().unwrap_or("0").parse().ok()?;
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_triplet(current), parse_semver_triplet(latest)) {
        (Some(c), Some(l)) => l > c,
        _ => false,
    }
}

fn is_github_releases_api(url: &str) -> bool {
    url.starts_with("https://api.github.com/repos/") && url.contains("/releases")
}

pub async fn check_for_updates(endpoint: Option<&str>) -> AppResult<UpdateCheckResult> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let url = endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_GITHUB_RELEASES_API);

    if !url.starts_with("https://") {
        return Err(AppError::Validation(
            "Endpoint pembaruan wajib menggunakan HTTPS.".into(),
        ));
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(format!("HibuaGate-Updater/{current}"))
        .build()
        .map_err(|e| AppError::Internal(format!("Gagal membuat HTTP client updater: {e}")))?;

    let mut req = client.get(url);
    if is_github_releases_api(url) {
        req = req.header("Accept", "application/vnd.github+json");
    }

    let resp = req
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Gagal menghubungi server pembaruan: {e}")))?;

    if resp.status().as_u16() == 404 && is_github_releases_api(url) {
        return Ok(UpdateCheckResult {
            current_version: current.clone(),
            latest_version: None,
            update_available: false,
            release_notes: None,
            published_at: None,
            download_url: None,
            has_ed25519_signature: false,
            message: format!(
                "Belum ada rilis dipublikasikan di GitHub Releases (terpasang v{current})."
            ),
        });
    }

    if !resp.status().is_success() {
        return Err(AppError::Internal(format!(
            "Server pembaruan mengembalikan status HTTP {}.",
            resp.status()
        )));
    }

    if is_github_releases_api(url) {
        let rel: GitHubRelease = resp
            .json()
            .await
            .map_err(|e| AppError::Internal(format!("Format JSON GitHub Release tidak valid: {e}")))?;

        let msi_asset = rel
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(".msi"));
        let sig_asset = rel
            .assets
            .iter()
            .find(|a| a.name.to_ascii_lowercase().ends_with(".msi.sig"));

        let update_available = is_newer_version(&current, &rel.tag_name);
        let message = if update_available {
            format!(
                "Versi baru v{} tersedia di GitHub Releases.",
                rel.tag_name.trim_start_matches('v')
            )
        } else {
            format!("HibuaGate sudah menggunakan versi terbaru (v{current}).")
        };

        return Ok(UpdateCheckResult {
            current_version: current,
            latest_version: Some(rel.tag_name),
            update_available,
            release_notes: rel.body.filter(|s| !s.trim().is_empty()),
            published_at: rel.published_at,
            download_url: msi_asset.map(|a| a.browser_download_url.clone()),
            has_ed25519_signature: sig_asset.is_some(),
            message,
        });
    }

    let manifest: UpdateManifest = resp
        .json()
        .await
        .map_err(|e| AppError::Internal(format!("Format JSON manifest rilis tidak valid: {e}")))?;

    let win_asset = manifest
        .platforms
        .as_ref()
        .and_then(|map| map.get("windows-x86_64"));

    let update_available = is_newer_version(&current, &manifest.version);
    let message = if update_available {
        format!(
            "Versi baru v{} tersedia.",
            manifest.version.trim_start_matches('v')
        )
    } else {
        format!("HibuaGate sudah menggunakan versi terbaru (v{current}).")
    };

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: Some(manifest.version),
        update_available,
        release_notes: manifest.notes,
        published_at: manifest.pub_date,
        download_url: win_asset.map(|a| a.url.clone()),
        has_ed25519_signature: win_asset
            .and_then(|a| a.signature.as_deref())
            .map(|s| !s.trim().is_empty())
            .unwrap_or(false),
        message,
    })
}

/// Mengunduh file `.msi` pembaruan ke direktori sementara sistem dan mengembalikan path lokalnya.
pub async fn download_msi_installer(download_url: &str) -> AppResult<PathBuf> {
    if !download_url.starts_with("https://") {
        return Err(AppError::Validation(
            "URL unduhan pembaruan wajib menggunakan HTTPS.".into(),
        ));
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(180))
        .user_agent(format!("HibuaGate-Updater/{}", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| AppError::Internal(format!("Gagal membuat HTTP client unduhan: {e}")))?;

    let resp = client
        .get(download_url)
        .send()
        .await
        .map_err(|e| AppError::Internal(format!("Gagal mengunduh installer MSI: {e}")))?;

    if !resp.status().is_success() {
        return Err(AppError::Internal(format!(
            "Unduhan installer MSI gagal (HTTP {}).",
            resp.status()
        )));
    }

    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AppError::Internal(format!("Gagal membaca data installer MSI: {e}")))?;

    let target_path = std::env::temp_dir().join("HibuaGate-update.msi");
    std::fs::write(&target_path, &bytes)
        .map_err(|e| AppError::Storage(format!("Gagal menyimpan installer MSI sementara: {e}")))?;

    Ok(target_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_semver_versions_accurately() {
        assert!(is_newer_version("0.1.0", "0.2.0"));
        assert!(is_newer_version("0.1.0", "v1.0.0"));
        assert!(!is_newer_version("0.2.0", "0.2.0"));
        assert!(!is_newer_version("1.0.0", "0.9.9"));
    }

    #[test]
    fn detects_github_releases_api_urls() {
        assert!(is_github_releases_api(DEFAULT_GITHUB_RELEASES_API));
        assert!(!is_github_releases_api("https://example.com/latest.json"));
    }
}
