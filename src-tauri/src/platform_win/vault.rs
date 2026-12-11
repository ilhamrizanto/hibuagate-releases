use crate::auth::totp::{TotpAlgorithm, TotpConfig};
use crate::error::{AppError, AppResult};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSecrets {
    pub password: Option<String>,
    pub totp_secret: Option<String>,
    #[serde(default)]
    pub totp_algorithm: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    pub totp_digits: Option<u32>,
    #[serde(default)]
    #[zeroize(skip)]
    pub totp_period: Option<u64>,
    #[serde(default)]
    pub totp_label: Option<String>,
    pub gp_session_cookie: Option<String>,
}

impl ProfileSecrets {
    pub fn is_empty(&self) -> bool {
        self.password.as_deref().unwrap_or("").is_empty()
            && self.totp_secret.as_deref().unwrap_or("").is_empty()
            && self.gp_session_cookie.as_deref().unwrap_or("").is_empty()
    }

    pub fn flags(&self) -> SecretFlags {
        let has_totp = !self.totp_secret.as_deref().unwrap_or("").is_empty();
        SecretFlags {
            has_password: !self.password.as_deref().unwrap_or("").is_empty(),
            has_totp,
            totp_label: if has_totp {
                self.totp_label.clone()
            } else {
                None
            },
            has_session_cookie: !self.gp_session_cookie.as_deref().unwrap_or("").is_empty(),
        }
    }

    pub fn apply_totp(&mut self, cfg: &TotpConfig) {
        self.totp_secret = Some(cfg.secret_base32.clone());
        self.totp_algorithm = Some(cfg.algorithm.as_str().to_string());
        self.totp_digits = Some(cfg.digits);
        self.totp_period = Some(cfg.period);
        self.totp_label = Some(cfg.display_label());
    }

    pub fn clear_totp(&mut self) {
        self.totp_secret = None;
        self.totp_algorithm = None;
        self.totp_digits = None;
        self.totp_period = None;
        self.totp_label = None;
    }

    pub fn to_totp_config(&self) -> AppResult<Option<TotpConfig>> {
        let Some(secret) = self.totp_secret.as_deref().filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        let algorithm = TotpAlgorithm::from_label(self.totp_algorithm.as_deref().unwrap_or("SHA1"))?;
        let digits = self.totp_digits.unwrap_or(6);
        let period = self.totp_period.unwrap_or(30);
        let cfg = TotpConfig::from_manual(
            secret,
            self.totp_label.clone(),
            None,
            algorithm,
            digits,
            period,
        )?;
        Ok(Some(cfg))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SecretFlags {
    pub has_password: bool,
    pub has_totp: bool,
    pub totp_label: Option<String>,
    pub has_session_cookie: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct VaultFile {
    version: u32,
    entries: BTreeMap<String, String>,
}

#[cfg(windows)]
mod dpapi {
    use super::*;
    use std::ptr;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY_LABEL: &[u8] = b"HibuaGate-DPAPI-Vault-v1";

    pub fn protect(plaintext: &[u8]) -> AppResult<Vec<u8>> {
        let mut input = plaintext.to_vec();
        let mut entropy = ENTROPY_LABEL.to_vec();

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: input.len() as u32,
            pbData: input.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        let result = unsafe {
            CryptProtectData(
                &in_blob,
                PCWSTR::null(),
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };

        input.zeroize();

        if let Err(err) = result {
            return Err(AppError::Vault(format!(
                "CryptProtectData gagal mengenkripsi kredensial: {err}"
            )));
        }

        let protected = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
            vec
        };

        Ok(protected)
    }

    pub fn unprotect(ciphertext: &[u8]) -> AppResult<Vec<u8>> {
        let mut input = ciphertext.to_vec();
        let mut entropy = ENTROPY_LABEL.to_vec();

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: input.len() as u32,
            pbData: input.as_mut_ptr(),
        };
        let entropy_blob = CRYPT_INTEGER_BLOB {
            cbData: entropy.len() as u32,
            pbData: entropy.as_mut_ptr(),
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: ptr::null_mut(),
        };

        let result = unsafe {
            CryptUnprotectData(
                &in_blob,
                None,
                Some(&entropy_blob),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob,
            )
        };

        if let Err(err) = result {
            return Err(AppError::Vault(format!(
                "CryptUnprotectData gagal mendekripsi kredensial: {err}"
            )));
        }

        let decrypted = unsafe {
            let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
            let vec = slice.to_vec();
            std::ptr::write_bytes(out_blob.pbData, 0, out_blob.cbData as usize);
            let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut _)));
            vec
        };

        Ok(decrypted)
    }
}

#[cfg(not(windows))]
mod dpapi {
    use super::*;

    pub fn protect(_plaintext: &[u8]) -> AppResult<Vec<u8>> {
        Err(AppError::Vault(
            "Windows DPAPI hanya tersedia pada target Windows.".into(),
        ))
    }

    pub fn unprotect(_ciphertext: &[u8]) -> AppResult<Vec<u8>> {
        Err(AppError::Vault(
            "Windows DPAPI hanya tersedia pada target Windows.".into(),
        ))
    }
}

#[derive(Debug)]
pub struct DpapiVault {
    path: PathBuf,
    entries: BTreeMap<String, String>,
}

impl DpapiVault {
    pub fn new(path: PathBuf) -> AppResult<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                AppError::Storage(format!("Gagal membuat direktori vault {:?}: {e}", parent))
            })?;
        }

        let entries = if path.exists() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                AppError::Storage(format!("Gagal membaca file vault {:?}: {e}", path))
            })?;
            let parsed: VaultFile = serde_json::from_str(&raw).map_err(|e| {
                AppError::Vault(format!("Format file vault tidak valid: {e}"))
            })?;
            parsed.entries
        } else {
            BTreeMap::new()
        };

        Ok(Self { path, entries })
    }

    fn persist(&self) -> AppResult<()> {
        let payload = VaultFile {
            version: 1,
            entries: self.entries.clone(),
        };
        let serialized = serde_json::to_string_pretty(&payload)
            .map_err(|e| AppError::Storage(format!("Gagal serialisasi vault: {e}")))?;

        write_atomic(&self.path, serialized.as_bytes())
    }

    pub fn save_secrets(&mut self, profile_id: &str, secrets: &ProfileSecrets) -> AppResult<()> {
        if secrets.is_empty() {
            return self.delete_secrets(profile_id);
        }

        let mut json_bytes = serde_json::to_vec(secrets)
            .map_err(|e| AppError::Vault(format!("Gagal serialisasi secret: {e}")))?;
        let encrypted = dpapi::protect(&json_bytes);
        json_bytes.zeroize();

        let encoded = BASE64.encode(encrypted?);
        self.entries.insert(profile_id.to_string(), encoded);
        self.persist()
    }

    pub fn load_secrets(&self, profile_id: &str) -> AppResult<Option<ProfileSecrets>> {
        let Some(encoded) = self.entries.get(profile_id) else {
            return Ok(None);
        };

        let ciphertext = BASE64
            .decode(encoded)
            .map_err(|e| AppError::Vault(format!("Encoding ciphertext vault rusak: {e}")))?;
        let mut plaintext = dpapi::unprotect(&ciphertext)?;
        let parsed = serde_json::from_slice::<ProfileSecrets>(&plaintext)
            .map_err(|e| AppError::Vault(format!("Payload secret vault rusak: {e}")));
        plaintext.zeroize();

        Ok(Some(parsed?))
    }

    pub fn delete_secrets(&mut self, profile_id: &str) -> AppResult<()> {
        if self.entries.remove(profile_id).is_some() {
            self.persist()?;
        }
        Ok(())
    }

    pub fn secret_flags(&self, profile_id: &str) -> SecretFlags {
        self.load_secrets(profile_id)
            .ok()
            .flatten()
            .map(|s| s.flags())
            .unwrap_or_default()
    }
}

pub fn write_atomic(target: &Path, content: &[u8]) -> AppResult<()> {
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            AppError::Storage(format!("Gagal membuat direktori {:?}: {e}", parent))
        })?;
    }

    let tmp_path = target.with_extension("tmp");
    fs::write(&tmp_path, content)
        .map_err(|e| AppError::Storage(format!("Gagal menulis file sementara {:?}: {e}", tmp_path)))?;

    if target.exists() {
        fs::remove_file(target).map_err(|e| {
            AppError::Storage(format!("Gagal mengganti file lama {:?}: {e}", target))
        })?;
    }

    fs::rename(&tmp_path, target).map_err(|e| {
        AppError::Storage(format!("Gagal memindahkan file ke {:?}: {e}", target))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    fn temp_vault_path() -> PathBuf {
        std::env::temp_dir()
            .join(format!("hibuagate-test-vault-{}", Uuid::new_v4()))
            .join("vault.json")
    }

    #[test]
    fn dpapi_roundtrip_encrypts_on_disk_and_deletes_cleanly() {
        let path = temp_vault_path();
        let mut vault = DpapiVault::new(path.clone()).expect("init vault");

        let secrets = ProfileSecrets {
            password: Some("RahasiaBPS#2026".into()),
            totp_secret: Some("JBSWY3DPEHPK3PXP".into()),
            totp_algorithm: Some("SHA1".into()),
            totp_digits: Some(6),
            totp_period: Some(30),
            totp_label: Some("SSO BPS".into()),
            gp_session_cookie: Some("gp-cookie-72h-token".into()),
        };

        vault
            .save_secrets("bps-gp-default", &secrets)
            .expect("save secrets");

        // Pastikan tidak ada plaintext secret di disk
        let raw_on_disk = fs::read_to_string(&path).expect("read vault file");
        assert!(!raw_on_disk.contains("RahasiaBPS#2026"));
        assert!(!raw_on_disk.contains("JBSWY3DPEHPK3PXP"));
        assert!(!raw_on_disk.contains("gp-cookie-72h-token"));

        // Muat ulang dari disk dan verifikasi dekripsi
        let reloaded = DpapiVault::new(path.clone()).expect("reload vault");
        let loaded = reloaded
            .load_secrets("bps-gp-default")
            .expect("load secrets")
            .expect("secrets must exist");
        assert_eq!(loaded.password.as_deref(), Some("RahasiaBPS#2026"));
        assert_eq!(loaded.totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));
        assert_eq!(
            loaded.gp_session_cookie.as_deref(),
            Some("gp-cookie-72h-token")
        );

        let flags = reloaded.secret_flags("bps-gp-default");
        assert!(flags.has_password && flags.has_totp && flags.has_session_cookie);

        // Hapus secret dan pastikan hilang
        let mut vault2 = reloaded;
        vault2
            .delete_secrets("bps-gp-default")
            .expect("delete secrets");
        assert!(vault2.load_secrets("bps-gp-default").unwrap().is_none());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }
}
