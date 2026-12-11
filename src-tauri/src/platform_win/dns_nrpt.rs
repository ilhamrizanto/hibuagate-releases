use crate::error::{AppError, AppResult};
use std::net::Ipv4Addr;

pub const NRPT_KEY_PREFIX: &str = "HibuaGate-";
const NRPT_REGISTRY_PATH: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

pub fn normalize_dns_suffix(raw: &str) -> Option<String> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('.') {
        Some(trimmed)
    } else {
        Some(format!(".{trimmed}"))
    }
}

pub fn nrpt_key_name_for_suffix(suffix: &str) -> String {
    let slug: String = suffix
        .trim_start_matches('.')
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    format!("{NRPT_KEY_PREFIX}{slug}")
}

pub fn validate_dns_servers(servers: &[String]) -> AppResult<Vec<String>> {
    let mut valid = Vec::new();
    for s in servers {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Ipv4Addr = trimmed.parse().map_err(|_| {
            AppError::Validation(format!(
                "Alamat server DNS internal '{trimmed}' bukan IPv4 yang valid."
            ))
        })?;
        valid.push(parsed.to_string());
    }
    Ok(valid)
}

#[cfg(windows)]
pub fn flush_dns_resolver_cache() {
    use windows::core::{s, w};
    use windows::Win32::Foundation::FreeLibrary;
    use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    unsafe {
        if let Ok(module) = LoadLibraryW(w!("dnsapi.dll")) {
            if let Some(proc_addr) = GetProcAddress(module, s!("DnsFlushResolverCache")) {
                let func: unsafe extern "system" fn() -> i32 = std::mem::transmute(proc_addr);
                let _ = func();
            }
            let _ = FreeLibrary(module);
        }
    }
}

#[cfg(not(windows))]
pub fn flush_dns_resolver_cache() {}

#[cfg(windows)]
pub fn apply_nrpt_rules(suffixes: &[String], dns_servers: &[String]) -> AppResult<Vec<String>> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_WRITE};
    use winreg::RegKey;

    let valid_servers = validate_dns_servers(dns_servers)?;
    if valid_servers.is_empty() || suffixes.is_empty() {
        return Ok(Vec::new());
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = hklm
        .open_subkey_with_flags(NRPT_REGISTRY_PATH, KEY_WRITE)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                AppError::Tunnel(
                    "Split-DNS NRPT memerlukan hak Administrator. Jalankan HibuaGate sebagai Administrator."
                        .into(),
                )
            } else {
                AppError::Tunnel(format!("Gagal membuka registry NRPT: {e}"))
            }
        })?;

    let server_list = valid_servers.join(";");
    let mut created_keys = Vec::new();

    for raw_suffix in suffixes {
        let Some(suffix) = normalize_dns_suffix(raw_suffix) else {
            continue;
        };
        let key_name = nrpt_key_name_for_suffix(&suffix);
        let (subkey, _) = base.create_subkey(&key_name).map_err(|e| {
            AppError::Tunnel(format!("Gagal menulis aturan NRPT '{key_name}': {e}"))
        })?;

        subkey
            .set_value("Version", &2u32)
            .map_err(|e| AppError::Tunnel(format!("Gagal set Version NRPT: {e}")))?;
        subkey
            .set_value("Name", &vec![suffix])
            .map_err(|e| AppError::Tunnel(format!("Gagal set Name NRPT: {e}")))?;
        subkey
            .set_value("GenericDNSServers", &server_list)
            .map_err(|e| AppError::Tunnel(format!("Gagal set GenericDNSServers NRPT: {e}")))?;
        subkey
            .set_value("ConfigOptions", &8u32)
            .map_err(|e| AppError::Tunnel(format!("Gagal set ConfigOptions NRPT: {e}")))?;

        created_keys.push(key_name);
    }

    flush_dns_resolver_cache();
    Ok(created_keys)
}

/// Menghapus DNS global yang disetel `vpnc-script-win.js` pada adapter tunnel dan menaikkan
/// interface metric agar query DNS internet publik tetap memakai DNS Wi-Fi/lokal yang cepat,
/// sementara domain internal (mis. `*.bps.go.id`) tetap ditangani oleh aturan Split-DNS NRPT.
#[cfg(windows)]
pub fn deprioritize_tunnel_adapter_dns(interface_alias: &str) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "dnsservers",
            &format!("name={interface_alias}"),
            "source=dhcp",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let _ = std::process::Command::new("netsh")
        .args([
            "interface",
            "ipv4",
            "set",
            "interface",
            interface_alias,
            "metric=500",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    flush_dns_resolver_cache();
}

#[cfg(not(windows))]
pub fn deprioritize_tunnel_adapter_dns(_interface_alias: &str) {}

#[cfg(not(windows))]
pub fn apply_nrpt_rules(_suffixes: &[String], _dns_servers: &[String]) -> AppResult<Vec<String>> {
    Ok(Vec::new())
}

#[cfg(windows)]
pub fn cleanup_all_hibuagate_nrpt() -> AppResult<usize> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let base = match hklm.open_subkey_with_flags(NRPT_REGISTRY_PATH, KEY_READ | KEY_WRITE) {
        Ok(k) => k,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(AppError::Tunnel(
                "Tidak dapat membersihkan aturan NRPT tanpa hak Administrator.".into(),
            ));
        }
        Err(e) => {
            return Err(AppError::Tunnel(format!(
                "Gagal membuka registry NRPT untuk cleanup: {e}"
            )));
        }
    };

    let targets: Vec<String> = base
        .enum_keys()
        .filter_map(|k| k.ok())
        .filter(|name| name.starts_with(NRPT_KEY_PREFIX))
        .collect();

    let mut removed = 0usize;
    for key_name in targets {
        if base.delete_subkey_all(&key_name).is_ok() {
            removed += 1;
        }
    }

    if removed > 0 {
        flush_dns_resolver_cache();
    }
    Ok(removed)
}

#[cfg(not(windows))]
pub fn cleanup_all_hibuagate_nrpt() -> AppResult<usize> {
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_suffix_and_builds_safe_nrpt_key_name() {
        assert_eq!(normalize_dns_suffix("bps.go.id").as_deref(), Some(".bps.go.id"));
        assert_eq!(normalize_dns_suffix(" .BPS.GO.ID ").as_deref(), Some(".bps.go.id"));
        assert_eq!(nrpt_key_name_for_suffix(".bps.go.id"), "HibuaGate-bps-go-id");
    }

    #[test]
    fn validates_ipv4_dns_server_list() {
        let ok = validate_dns_servers(&["10.10.11.11".into(), "10.10.11.12".into()]).unwrap();
        assert_eq!(ok, vec!["10.10.11.11", "10.10.11.12"]);

        let err = validate_dns_servers(&["not-an-ip".into()]).unwrap_err();
        assert_eq!(err.code(), "VALIDATION_ERROR");
    }
}
