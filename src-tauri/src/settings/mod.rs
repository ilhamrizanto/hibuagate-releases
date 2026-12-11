use crate::error::{AppError, AppResult};
use crate::platform_win::vault::write_atomic;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppSettings {
    /// Menutup panel tray otomatis sesaat setelah tunnel terhubung.
    #[serde(alias = "autoMinimizeOnConnect")]
    pub auto_hide_on_connect: bool,
    pub auto_reconnect: bool,
    /// Menyambung otomatis ke profil default saat aplikasi dibuka (manual maupun Auto-Start).
    pub auto_connect_on_launch: bool,
    /// Internal: True setelah default "jalan saat startup" diterapkan sekali pada peluncuran pertama.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub autostart_initialized: bool,
    pub custom_openconnect_path: Option<String>,
    pub updater_endpoint: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            auto_hide_on_connect: true,
            auto_reconnect: true,
            auto_connect_on_launch: false,
            autostart_initialized: false,
            custom_openconnect_path: None,
            updater_endpoint: None,
        }
    }
}

#[derive(Debug)]
pub struct SettingsManager {
    path: PathBuf,
    settings: AppSettings,
}

impl SettingsManager {
    pub fn load_or_init(path: PathBuf) -> AppResult<Self> {
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| AppError::Storage(format!("Gagal membaca settings.json: {e}")))?;
            let parsed: AppSettings = serde_json::from_str(&raw).unwrap_or_default();
            return Ok(Self {
                path,
                settings: parsed,
            });
        }

        let mgr = Self {
            path,
            settings: AppSettings::default(),
        };
        mgr.persist()?;
        Ok(mgr)
    }

    fn persist(&self) -> AppResult<()> {
        let json = serde_json::to_string_pretty(&self.settings)
            .map_err(|e| AppError::Storage(format!("Gagal serialisasi settings: {e}")))?;
        write_atomic(&self.path, json.as_bytes())
    }

    pub fn get(&self) -> AppSettings {
        self.settings.clone()
    }

    pub fn update(&mut self, mut next: AppSettings) -> AppResult<AppSettings> {
        next.custom_openconnect_path = next
            .custom_openconnect_path
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        next.updater_endpoint = next
            .updater_endpoint
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let Some(ref endpoint) = next.updater_endpoint {
            if !endpoint.starts_with("https://") {
                return Err(AppError::Validation(
                    "Endpoint pembaruan wajib menggunakan protokol HTTPS.".into(),
                ));
            }
        }

        next.autostart_initialized = self.settings.autostart_initialized;
        self.settings = next;
        self.persist()?;
        Ok(self.settings.clone())
    }

    /// Menandai bahwa default Auto-Start pada peluncuran pertama sudah diterapkan.
    pub fn mark_autostart_initialized(&mut self) -> AppResult<()> {
        self.settings.autostart_initialized = true;
        self.persist()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn settings_defaults_persist_and_validate_https_endpoint() {
        let path = std::env::temp_dir()
            .join(format!("hibuagate-settings-{}", Uuid::new_v4()))
            .join("settings.json");

        let mut mgr = SettingsManager::load_or_init(path.clone()).expect("init settings");
        assert!(mgr.get().auto_hide_on_connect);
        assert!(mgr.get().auto_reconnect);

        let mut invalid = mgr.get();
        invalid.updater_endpoint = Some("http://insecure.local/latest.json".into());
        assert!(mgr.update(invalid).is_err());

        let mut valid = mgr.get();
        valid.auto_hide_on_connect = false;
        valid.updater_endpoint = Some("https://releases.internal.example/latest.json".into());
        let saved = mgr.update(valid).expect("save valid settings");
        assert!(!saved.auto_hide_on_connect);

        let reloaded = SettingsManager::load_or_init(path.clone()).expect("reload");
        assert_eq!(
            reloaded.get().updater_endpoint.as_deref(),
            Some("https://releases.internal.example/latest.json")
        );

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
