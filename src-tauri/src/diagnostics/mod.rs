use crate::platform_win::routing;
use crate::platform_win::vault::SecretFlags;
use crate::profiles::VpnProfile;
use crate::tunnel::supervisor::find_openconnect_binary;
use chrono::Utc;
use serde::Serialize;
use std::process::Command;
use std::time::{Duration, Instant};
use tokio::net::{lookup_host, TcpStream};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticCheck {
    pub id: String,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
    pub latency_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticsReport {
    pub checked_at: String,
    pub checks: Vec<DiagnosticCheck>,
}

pub async fn run_full_diagnostics(
    profile: Option<&VpnProfile>,
    secret_flags: Option<SecretFlags>,
) -> DiagnosticsReport {
    let mut checks = Vec::new();

    // 1. Kesiapan biner OpenConnect
    if let Some(bin) = find_openconnect_binary() {
        let ver = Command::new(&bin)
            .arg("--version")
            .output()
            .ok()
            .and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .next()
                    .map(|s| s.trim().to_string())
            })
            .unwrap_or_else(|| "Versi tidak terbaca".into());
        checks.push(DiagnosticCheck {
            id: "openconnect".into(),
            name: "Engine OpenConnect".into(),
            status: CheckStatus::Pass,
            detail: format!("{ver} ({bin})"),
            latency_ms: None,
        });
    } else {
        checks.push(DiagnosticCheck {
            id: "openconnect".into(),
            name: "Engine OpenConnect".into(),
            status: CheckStatus::Fail,
            detail: "openconnect.exe tidak ditemukan di Program Files maupun PATH.".into(),
            latency_ms: None,
        });
    }

    // 2. Gateway Fisik Win32 IpHlpApi
    match routing::detect_physical_gateway() {
        Ok(gw) => checks.push(DiagnosticCheck {
            id: "physical_gateway".into(),
            name: "Gateway Fisik (Win32 IpHlpApi)".into(),
            status: CheckStatus::Pass,
            detail: format!("NextHop {} melalui interface index {}", gw.next_hop, gw.interface_index),
            latency_ms: None,
        }),
        Err(err) => checks.push(DiagnosticCheck {
            id: "physical_gateway".into(),
            name: "Gateway Fisik (Win32 IpHlpApi)".into(),
            status: CheckStatus::Warn,
            detail: err.to_string(),
            latency_ms: None,
        }),
    }

    // 3. Keterjangkauan TCP Gateway VPN Target
    if let Some(p) = profile {
        let target = format!("{}:{}", p.host, p.port);
        let start = Instant::now();
        match tokio::time::timeout(Duration::from_secs(4), TcpStream::connect(&target)).await {
            Ok(Ok(_stream)) => {
                let ms = start.elapsed().as_millis() as u64;
                checks.push(DiagnosticCheck {
                    id: "gateway_reachability".into(),
                    name: format!("Keterjangkauan Gateway ({})", p.host),
                    status: CheckStatus::Pass,
                    detail: format!("Port {} merespons koneksi TCP.", p.port),
                    latency_ms: Some(ms),
                });
            }
            Ok(Err(err)) => checks.push(DiagnosticCheck {
                id: "gateway_reachability".into(),
                name: format!("Keterjangkauan Gateway ({})", p.host),
                status: CheckStatus::Fail,
                detail: format!("Gagal terhubung ke {target}: {err}"),
                latency_ms: Some(start.elapsed().as_millis() as u64),
            }),
            Err(_) => checks.push(DiagnosticCheck {
                id: "gateway_reachability".into(),
                name: format!("Keterjangkauan Gateway ({})", p.host),
                status: CheckStatus::Fail,
                detail: format!("Timeout 4 detik saat menghubungi {target}."),
                latency_ms: Some(4000),
            }),
        }
    }

    // 4. Resolusi DNS Internal (contoh fasih-sm.bps.go.id)
    let internal_host = "fasih-sm.bps.go.id";
    let dns_start = Instant::now();
    match tokio::time::timeout(Duration::from_secs(4), lookup_host((internal_host, 443))).await {
        Ok(Ok(mut addrs)) => {
            let ms = dns_start.elapsed().as_millis() as u64;
            if let Some(first) = addrs.next() {
                checks.push(DiagnosticCheck {
                    id: "internal_dns".into(),
                    name: format!("Resolusi DNS Internal ({internal_host})"),
                    status: CheckStatus::Pass,
                    detail: format!("Terresolusi ke {}", first.ip()),
                    latency_ms: Some(ms),
                });
            } else {
                checks.push(DiagnosticCheck {
                    id: "internal_dns".into(),
                    name: format!("Resolusi DNS Internal ({internal_host})"),
                    status: CheckStatus::Warn,
                    detail: "Tidak ada record IP dikembalikan (normal jika VPN belum terhubung).".into(),
                    latency_ms: Some(ms),
                });
            }
        }
        Ok(Err(err)) => checks.push(DiagnosticCheck {
            id: "internal_dns".into(),
            name: format!("Resolusi DNS Internal ({internal_host})"),
            status: CheckStatus::Warn,
            detail: format!("Belum terresolusi ({err}). Wajar jika VPN sedang terputus."),
            latency_ms: Some(dns_start.elapsed().as_millis() as u64),
        }),
        Err(_) => checks.push(DiagnosticCheck {
            id: "internal_dns".into(),
            name: format!("Resolusi DNS Internal ({internal_host})"),
            status: CheckStatus::Warn,
            detail: "Timeout resolusi DNS 4 detik.".into(),
            latency_ms: Some(4000),
        }),
    }

    // 5. Status Kredensial DPAPI Vault pada Profil Target
    if let (Some(p), Some(flags)) = (profile, secret_flags) {
        let status = if flags.has_password && !p.username.trim().is_empty() {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        };
        let detail = format!(
            "Username: {} · Password DPAPI: {} · TOTP 2FA: {}",
            if p.username.trim().is_empty() { "Belum diisi" } else { "Tersedia" },
            if flags.has_password { "Tersimpan" } else { "Kosong" },
            if flags.has_totp { "Aktif" } else { "Tidak aktif" }
        );
        checks.push(DiagnosticCheck {
            id: "dpapi_vault".into(),
            name: format!("Kredensial DPAPI ({})", p.name),
            status,
            detail,
            latency_ms: None,
        });
    }

    DiagnosticsReport {
        checked_at: Utc::now().to_rfc3339(),
        checks,
    }
}
