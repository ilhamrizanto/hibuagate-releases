use crate::error::{AppError, AppResult};
use crate::platform_win::vault::write_atomic;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

pub const PRESET_FORTINET_ID: &str = "bps-fortinet-default";
pub const PRESET_GLOBALPROTECT_ID: &str = "bps-gp-default";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolKind {
    Fortinet,
    GlobalProtect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMode {
    HeadlessAuto,
    InAppWebView,
    ExternalBrowser,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VpnProfile {
    pub id: String,
    pub name: String,
    pub protocol: ProtocolKind,
    pub is_preset: bool,
    pub is_default: bool,
    pub host: String,
    pub port: u16,
    pub portal_host: Option<String>,
    pub username: String,
    pub auth_mode: AuthMode,
    pub dns_servers: Vec<String>,
    pub dns_suffixes: Vec<String>,
    pub allow_insecure_tls: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileInput {
    pub name: String,
    pub protocol: ProtocolKind,
    pub host: String,
    pub port: u16,
    pub portal_host: Option<String>,
    pub username: String,
    pub auth_mode: AuthMode,
    pub dns_servers: Vec<String>,
    pub dns_suffixes: Vec<String>,
    pub allow_insecure_tls: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProfilesFile {
    version: u32,
    profiles: Vec<VpnProfile>,
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_string()
}

fn normalize_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn validate_profile_input(input: &ProfileInput) -> AppResult<(String, String, Option<String>)> {
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err(AppError::Validation("Nama profil tidak boleh kosong.".into()));
    }
    if name.len() > 80 {
        return Err(AppError::Validation(
            "Nama profil maksimal 80 karakter.".into(),
        ));
    }

    let host = normalize_host(&input.host);
    if host.is_empty() {
        return Err(AppError::Validation(
            "Host gateway tidak boleh kosong.".into(),
        ));
    }
    if host.contains(char::is_whitespace) {
        return Err(AppError::Validation(
            "Host gateway tidak boleh mengandung spasi.".into(),
        ));
    }

    if input.port == 0 {
        return Err(AppError::Validation(
            "Port gateway harus berada di antara 1 sampai 65535.".into(),
        ));
    }

    let portal_host = match input.protocol {
        ProtocolKind::GlobalProtect => {
            let portal = input
                .portal_host
                .as_deref()
                .map(normalize_host)
                .filter(|s| !s.is_empty());
            if let Some(ref p) = portal {
                if p.contains(char::is_whitespace) {
                    return Err(AppError::Validation(
                        "Portal host GlobalProtect tidak boleh mengandung spasi.".into(),
                    ));
                }
            }
            portal
        }
        ProtocolKind::Fortinet => None,
    };

    Ok((name, host, portal_host))
}

pub fn default_bps_presets() -> Vec<VpnProfile> {
    let now = Utc::now().to_rfc3339();
    vec![
        VpnProfile {
            id: PRESET_FORTINET_ID.to_string(),
            name: "BPS Fortinet SSL-VPN".to_string(),
            protocol: ProtocolKind::Fortinet,
            is_preset: true,
            is_default: false,
            host: "akses.bps.go.id".to_string(),
            port: 443,
            portal_host: None,
            username: String::new(),
            auth_mode: AuthMode::HeadlessAuto,
            dns_servers: vec!["10.10.11.11".into(), "10.10.11.12".into()],
            dns_suffixes: vec![".bps.go.id".into()],
            allow_insecure_tls: false,
            created_at: now.clone(),
            updated_at: now.clone(),
        },
        VpnProfile {
            id: PRESET_GLOBALPROTECT_ID.to_string(),
            name: "BPS GlobalProtect".to_string(),
            protocol: ProtocolKind::GlobalProtect,
            is_preset: true,
            is_default: true,
            host: "vpn-gw01.bps.go.id".to_string(),
            port: 443,
            portal_host: Some("vpn.bps.go.id".to_string()),
            username: String::new(),
            auth_mode: AuthMode::InAppWebView,
            dns_servers: vec!["10.10.11.11".into(), "10.10.11.12".into()],
            dns_suffixes: vec![".bps.go.id".into()],
            allow_insecure_tls: false,
            created_at: now.clone(),
            updated_at: now,
        },
    ]
}

/// Mengunci parameter jaringan profil preset BPS ke nilai baku. Preset GlobalProtect juga
/// dikunci ke WebView SSO karena Keycloak BPS (SPA + Passkey/OTP) tidak bisa diautentikasi headless.
fn enforce_preset_locks(profile: &mut VpnProfile) {
    if !profile.is_preset {
        return;
    }
    let Some(canonical) = default_bps_presets().into_iter().find(|p| p.id == profile.id) else {
        return;
    };
    profile.protocol = canonical.protocol;
    profile.host = canonical.host;
    profile.port = canonical.port;
    profile.portal_host = canonical.portal_host;
    profile.dns_servers = canonical.dns_servers;
    profile.dns_suffixes = canonical.dns_suffixes;
    profile.allow_insecure_tls = canonical.allow_insecure_tls;
    if profile.protocol == ProtocolKind::GlobalProtect {
        profile.auth_mode = AuthMode::InAppWebView;
    }
}

#[derive(Debug)]
pub struct ProfileManager {
    path: PathBuf,
    profiles: Vec<VpnProfile>,
}

impl ProfileManager {
    pub fn load_or_init(path: PathBuf) -> AppResult<Self> {
        if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                AppError::Storage(format!("Gagal membaca file profil {:?}: {e}", path))
            })?;
            let parsed: ProfilesFile = serde_json::from_str(&raw).map_err(|e| {
                AppError::Storage(format!("Format file profil tidak valid: {e}"))
            })?;

            let mut manager = Self {
                path,
                profiles: parsed.profiles,
            };
            for p in &mut manager.profiles {
                enforce_preset_locks(p);
            }
            if manager.profiles.is_empty() {
                manager.profiles = default_bps_presets();
                manager.persist()?;
            } else if !manager.profiles.iter().any(|p| p.is_default) {
                manager.profiles[0].is_default = true;
                manager.persist()?;
            }
            return Ok(manager);
        }

        let manager = Self {
            path,
            profiles: default_bps_presets(),
        };
        manager.persist()?;
        Ok(manager)
    }

    fn persist(&self) -> AppResult<()> {
        let payload = ProfilesFile {
            version: 1,
            profiles: self.profiles.clone(),
        };
        let serialized = serde_json::to_string_pretty(&payload)
            .map_err(|e| AppError::Storage(format!("Gagal serialisasi profil: {e}")))?;
        write_atomic(&self.path, serialized.as_bytes())
    }

    pub fn list(&self) -> Vec<VpnProfile> {
        self.profiles.clone()
    }

    pub fn get(&self, id: &str) -> Option<&VpnProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn default_profile(&self) -> Option<&VpnProfile> {
        self.profiles
            .iter()
            .find(|p| p.is_default)
            .or_else(|| self.profiles.first())
    }

    pub fn create(&mut self, input: ProfileInput) -> AppResult<VpnProfile> {
        let (name, host, portal_host) = validate_profile_input(&input)?;
        let now = Utc::now().to_rfc3339();
        let profile = VpnProfile {
            id: Uuid::new_v4().to_string(),
            name,
            protocol: input.protocol,
            is_preset: false,
            is_default: self.profiles.is_empty(),
            host,
            port: input.port,
            portal_host,
            username: input.username.trim().to_string(),
            auth_mode: input.auth_mode,
            dns_servers: normalize_list(input.dns_servers),
            dns_suffixes: normalize_list(input.dns_suffixes),
            allow_insecure_tls: input.allow_insecure_tls,
            created_at: now.clone(),
            updated_at: now,
        };

        self.profiles.push(profile.clone());
        self.persist()?;
        Ok(profile)
    }

    pub fn update(&mut self, id: &str, input: ProfileInput) -> AppResult<VpnProfile> {
        let (name, host, portal_host) = validate_profile_input(&input)?;
        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| AppError::NotFound(format!("Profil '{id}' tidak ditemukan.")))?;

        let target = &mut self.profiles[idx];
        target.name = name;
        target.protocol = input.protocol;
        target.host = host;
        target.port = input.port;
        target.portal_host = portal_host;
        target.username = input.username.trim().to_string();
        target.auth_mode = input.auth_mode;
        target.dns_servers = normalize_list(input.dns_servers);
        target.dns_suffixes = normalize_list(input.dns_suffixes);
        target.allow_insecure_tls = input.allow_insecure_tls;
        enforce_preset_locks(target);
        target.updated_at = Utc::now().to_rfc3339();

        let updated = target.clone();
        self.persist()?;
        Ok(updated)
    }

    pub fn duplicate(&mut self, id: &str) -> AppResult<VpnProfile> {
        let source = self
            .get(id)
            .cloned()
            .ok_or_else(|| AppError::NotFound(format!("Profil '{id}' tidak ditemukan.")))?;

        let now = Utc::now().to_rfc3339();
        let copy = VpnProfile {
            id: Uuid::new_v4().to_string(),
            name: format!("{} (Salinan)", source.name),
            is_preset: false,
            is_default: false,
            created_at: now.clone(),
            updated_at: now,
            ..source
        };

        self.profiles.push(copy.clone());
        self.persist()?;
        Ok(copy)
    }

    pub fn set_default(&mut self, id: &str) -> AppResult<VpnProfile> {
        if !self.profiles.iter().any(|p| p.id == id) {
            return Err(AppError::NotFound(format!(
                "Profil '{id}' tidak ditemukan."
            )));
        }

        let mut selected = None;
        for profile in &mut self.profiles {
            if profile.id == id {
                profile.is_default = true;
                profile.updated_at = Utc::now().to_rfc3339();
                selected = Some(profile.clone());
            } else {
                profile.is_default = false;
            }
        }

        self.persist()?;
        selected.ok_or_else(|| AppError::NotFound(format!("Profil '{id}' tidak ditemukan.")))
    }

    pub fn delete(&mut self, id: &str) -> AppResult<()> {
        if self.profiles.len() <= 1 {
            return Err(AppError::Validation(
                "Minimal satu profil VPN harus tetap tersedia.".into(),
            ));
        }

        let idx = self
            .profiles
            .iter()
            .position(|p| p.id == id)
            .ok_or_else(|| AppError::NotFound(format!("Profil '{id}' tidak ditemukan.")))?;

        let was_default = self.profiles[idx].is_default;
        self.profiles.remove(idx);

        if was_default {
            if let Some(first) = self.profiles.first_mut() {
                first.is_default = true;
            }
        }

        self.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_profiles_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!("hibuagate-test-profiles-{}", Uuid::new_v4()))
            .join("profiles.json")
    }

    #[test]
    fn seeds_two_bps_presets_on_first_run() {
        let path = temp_profiles_path();
        let mgr = ProfileManager::load_or_init(path.clone()).expect("init profiles");

        let list = mgr.list();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, PRESET_FORTINET_ID);
        assert_eq!(list[0].host, "akses.bps.go.id");
        assert!(!list[0].is_default);
        assert!(list[1].is_default);
        assert_eq!(list[1].auth_mode, AuthMode::InAppWebView);
        assert_eq!(list[1].id, PRESET_GLOBALPROTECT_ID);
        assert_eq!(list[1].portal_host.as_deref(), Some("vpn.bps.go.id"));
        assert_eq!(list[1].host, "vpn-gw01.bps.go.id");

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn crud_duplicate_set_default_and_delete_guard_work() {
        let path = temp_profiles_path();
        let mut mgr = ProfileManager::load_or_init(path.clone()).expect("init profiles");

        // Create custom profile with URL normalization
        let created = mgr
            .create(ProfileInput {
                name: "Gateway Cadangan".into(),
                protocol: ProtocolKind::Fortinet,
                host: "https://vpn-alt.bps.go.id/".into(),
                port: 8443,
                portal_host: None,
                username: "pegawai".into(),
                auth_mode: AuthMode::InAppWebView,
                dns_servers: vec!["10.10.11.11".into()],
                dns_suffixes: vec![".bps.go.id".into()],
                allow_insecure_tls: false,
            })
            .expect("create profile");
        assert_eq!(created.host, "vpn-alt.bps.go.id");
        assert_eq!(mgr.list().len(), 3);

        // Duplicate
        let dup = mgr.duplicate(&created.id).expect("duplicate profile");
        assert!(dup.name.contains("(Salinan)"));
        assert!(!dup.is_default);

        // Set default
        let def = mgr.set_default(&created.id).expect("set default");
        assert!(def.is_default);
        assert_eq!(mgr.default_profile().unwrap().id, created.id);

        // Update
        let updated = mgr
            .update(
                &created.id,
                ProfileInput {
                    name: "Gateway Cadangan Rev2".into(),
                    protocol: ProtocolKind::GlobalProtect,
                    host: "gw2.bps.go.id".into(),
                    port: 443,
                    portal_host: Some("https://portal2.bps.go.id/".into()),
                    username: "pegawai2".into(),
                    auth_mode: AuthMode::HeadlessAuto,
                    dns_servers: vec!["10.10.11.11".into()],
                    dns_suffixes: vec![".bps.go.id".into()],
                    allow_insecure_tls: true,
                },
            )
            .expect("update profile");
        assert_eq!(updated.portal_host.as_deref(), Some("portal2.bps.go.id"));

        // Delete until 1 remains, then ensure delete guard triggers
        mgr.delete(&dup.id).unwrap();
        mgr.delete(&created.id).unwrap();
        assert!(mgr.default_profile().is_some());
        mgr.delete(PRESET_GLOBALPROTECT_ID).unwrap();

        let err = mgr
            .delete(PRESET_FORTINET_ID)
            .expect_err("cannot delete last remaining profile");
        assert_eq!(err.code(), "VALIDATION_ERROR");

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn rejects_invalid_profile_input() {
        let path = temp_profiles_path();
        let mut mgr = ProfileManager::load_or_init(path.clone()).expect("init profiles");

        let err = mgr
            .create(ProfileInput {
                name: "   ".into(),
                protocol: ProtocolKind::Fortinet,
                host: "akses.bps.go.id".into(),
                port: 443,
                portal_host: None,
                username: String::new(),
                auth_mode: AuthMode::HeadlessAuto,
                dns_servers: vec![],
                dns_suffixes: vec![],
                allow_insecure_tls: false,
            })
            .expect_err("empty name must fail");
        assert_eq!(err.code(), "VALIDATION_ERROR");

        let err_port = mgr
            .create(ProfileInput {
                name: "Port Nol".into(),
                protocol: ProtocolKind::Fortinet,
                host: "akses.bps.go.id".into(),
                port: 0,
                portal_host: None,
                username: String::new(),
                auth_mode: AuthMode::HeadlessAuto,
                dns_servers: vec![],
                dns_suffixes: vec![],
                allow_insecure_tls: false,
            })
            .expect_err("port 0 must fail");
        assert_eq!(err_port.code(), "VALIDATION_ERROR");

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
