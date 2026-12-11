use crate::app_state::{AppState, ConnectionSnapshot, ConnectionState};
use crate::auth::callback::{open_external_browser, wait_for_local_callback};
use crate::auth::totp::{
    generate_totp_now, parse_otp_input, OtpImportCandidate, PendingOtpImport, TotpAlgorithm,
    TotpConfig, TotpPreview,
};
use crate::auth::webview_sso::{run_in_app_webview_sso, InterceptedSsoToken};
use crate::bypass::manager::{
    reconcile_bypass_routes, rollback_all_network_rules, BypassRule, BypassStateSnapshot,
};
use crate::diagnostics::{run_full_diagnostics, DiagnosticsReport};
use crate::error::{AppError, AppResult};
use crate::platform_win::autostart;
use crate::platform_win::dns_nrpt;
use crate::platform_win::routing;
use crate::platform_win::sentinel;
use crate::platform_win::vault::{ProfileSecrets, SecretFlags};
use crate::profiles::{AuthMode, ProfileInput, ProtocolKind, VpnProfile};
use crate::protocols::{fortinet, globalprotect};
use crate::settings::AppSettings;
use crate::tunnel::sanitizer::{LogEntry, LogLevel};
use crate::tunnel::supervisor::{
    find_openconnect_binary, parse_openconnect_line, spawn_openconnect, HipStatus, TunnelLineEvent,
};
use crate::updater::{check_for_updates, download_msi_installer, UpdateCheckResult};
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenConnectInfo {
    pub detected: bool,
    pub path: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RuntimeInfo {
    pub app_version: String,
    pub platform: String,
    pub is_elevated: bool,
    pub connection: ConnectionSnapshot,
    pub profile_count: usize,
    pub openconnect: OpenConnectInfo,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileSummary {
    #[serde(flatten)]
    pub profile: VpnProfile,
    pub secrets: SecretFlags,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveCredentialsInput {
    pub profile_id: String,
    pub password: Option<String>,
    pub clear_password: Option<bool>,
    pub clear_session_cookie: Option<bool>,
}

fn detect_openconnect() -> OpenConnectInfo {
    if let Some(binary) = find_openconnect_binary() {
        let version = Command::new(&binary)
            .arg("--version")
            .output()
            .ok()
            .and_then(|out| {
                let stdout = String::from_utf8_lossy(&out.stdout);
                stdout
                    .lines()
                    .next()
                    .map(|l| l.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        return OpenConnectInfo {
            detected: true,
            path: Some(binary),
            version,
        };
    }

    OpenConnectInfo {
        detected: false,
        path: None,
        version: None,
    }
}

#[cfg(windows)]
fn is_process_elevated() -> bool {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_WRITE};
    use winreg::RegKey;
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig",
            KEY_WRITE,
        )
        .is_ok()
}

#[cfg(not(windows))]
fn is_process_elevated() -> bool {
    false
}

#[tauri::command]
pub fn get_runtime_info(state: State<'_, AppState>) -> AppResult<RuntimeInfo> {
    let conn = state
        .connection
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci state koneksi.".into()))?;
    let profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;

    Ok(RuntimeInfo {
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        is_elevated: is_process_elevated(),
        connection: conn.snapshot(),
        profile_count: profiles.list().len(),
        openconnect: detect_openconnect(),
    })
}

fn push_and_emit_log(
    app: &AppHandle,
    logs: &Arc<std::sync::Mutex<crate::tunnel::sanitizer::LogBuffer>>,
    level: LogLevel,
    source: &str,
    message: &str,
) {
    if let Ok(mut buf) = logs.lock() {
        buf.push(level, source, message);
        if let Some(latest) = buf.entries().last().cloned() {
            let _ = app.emit("log:entry", latest);
        }
    }
}

pub fn emit_connection_snapshot(app: &AppHandle, snapshot: &ConnectionSnapshot) {
    let _ = app.emit("connection:state", snapshot.clone());
    crate::shell::update_tray_visual(app, snapshot.state);

    // Notifikasi hanya untuk perubahan yang tidak dipicu user: tunnel baru aktif (sekali per sesi)
    // dan tunnel putus tak terduga. Kegagalan login & Putuskan manual cukup tampil di panel.
    let st = app.state::<AppState>();
    let popover_visible = crate::shell::is_popover_visible(app);
    match snapshot.state {
        ConnectionState::Connected => {
            let first = !st.session_established.swap(true, Ordering::SeqCst);
            if first && !popover_visible {
                use tauri_plugin_notification::NotificationExt;
                let ip = snapshot.tunnel_ip.as_deref().unwrap_or("aktif");
                let _ = app
                    .notification()
                    .builder()
                    .title("HibuaGate terhubung")
                    .body(format!("Tunnel aktif ({ip})."))
                    .show();
            }
        }
        ConnectionState::Disconnected => {
            let was_established = st.session_established.swap(false, Ordering::SeqCst);
            let by_user = st.user_disconnect.load(Ordering::SeqCst);
            if was_established && !by_user {
                let auto = st
                    .settings
                    .lock()
                    .map(|s| s.get().auto_reconnect)
                    .unwrap_or(false);
                if !popover_visible {
                    use tauri_plugin_notification::NotificationExt;
                    let _ = app
                        .notification()
                        .builder()
                        .title("HibuaGate terputus")
                        .body(if auto { "Menyambung ulang otomatis…" } else { "Koneksi VPN terputus." })
                        .show();
                }
                if auto {
                    let _ = app.emit("autoreconnect:request", ());
                }
            }
        }
        _ => {}
    }
}

#[tauri::command]
pub async fn connect_vpn(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: String,
    auth_mode_override: Option<AuthMode>,
) -> AppResult<ConnectionSnapshot> {
    let binary_path = find_openconnect_binary().ok_or_else(|| {
        AppError::Tunnel(
            "openconnect.exe (v9.x) tidak ditemukan di sistem. Pasang OpenConnect terlebih dahulu."
                .into(),
        )
    })?;

    let profile = {
        let profiles = state
            .profiles
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
        profiles
            .get(&profile_id)
            .cloned()
            .ok_or_else(|| AppError::NotFound(format!("Profil '{profile_id}' tidak ditemukan.")))?
    };

    let secrets = {
        let vault = state
            .vault
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;
        vault
            .load_secrets(&profile_id)?
            .unwrap_or_else(ProfileSecrets::default)
    };

    let effective_mode = auth_mode_override.unwrap_or(profile.auth_mode);

    state.user_disconnect.store(false, Ordering::SeqCst);
    if let Ok(mut last) = state.last_profile_id.lock() {
        *last = Some(profile.id.clone());
    }

    {
        let mut conn = state
            .connection
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci state koneksi.".into()))?;
        let snap = conn.transition(ConnectionState::Authenticating, Some(profile.id.clone()), None)?;
        emit_connection_snapshot(&app, &snap);
    }

    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "orchestrator",
        &format!(
            "Memulai koneksi ke '{}' ({}:{}) dengan mode {:?}.",
            profile.name, profile.host, profile.port, effective_mode
        ),
    );

    let data_dir = state.data_dir.clone();
    let totp_cfg = secrets.to_totp_config()?;

    let auth_result = match effective_mode {
        AuthMode::HeadlessAuto => {
            if profile.protocol == ProtocolKind::GlobalProtect {
                if let Some(saved_cookie) = secrets
                    .gp_session_cookie
                    .as_deref()
                    .filter(|c| !c.is_empty())
                {
                    push_and_emit_log(
                        &app,
                        &state.logs,
                        LogLevel::Info,
                        "auth",
                        "Mencoba resume sesi GlobalProtect tersimpan dari DPAPI Vault.",
                    );
                    globalprotect::build_gp_ticket(
                        &profile,
                        saved_cookie.to_string(),
                        false,
                        None,
                        &data_dir,
                    )
                } else {
                    let username = profile.username.trim();
                    let password = secrets.password.as_deref().unwrap_or("");
                    if username.is_empty() || password.is_empty() {
                        Err(AppError::InteractiveRequired(
                            "Username atau password SSO belum disimpan di DPAPI Vault. Lengkapi kredensial di halaman Profil atau lanjutkan lewat WebView SSO.".into(),
                        ))
                    } else {
                        globalprotect::authenticate_headless(
                            &profile,
                            username,
                            password,
                            totp_cfg.as_ref(),
                            &data_dir,
                        )
                        .await
                    }
                }
            } else {
                let username = profile.username.trim();
                let password = secrets.password.as_deref().unwrap_or("");
                if username.is_empty() || password.is_empty() {
                    Err(AppError::InteractiveRequired(
                        "Username atau password SSO belum disimpan di DPAPI Vault. Lengkapi kredensial di halaman Profil atau lanjutkan lewat WebView SSO.".into(),
                    ))
                } else {
                    fortinet::authenticate_headless(
                        &profile,
                        username,
                        password,
                        totp_cfg.as_ref(),
                    )
                    .await
                }
            }
        }
        AuthMode::InAppWebView => {
            // Untuk GlobalProtect: coba resume sesi tersimpan di DPAPI Vault terlebih dahulu
            // jika bukan override manual, agar tidak perlu membuka WebView selama sesi masih berlaku (~3 hari).
            let saved_gp_cookie = if profile.protocol == ProtocolKind::GlobalProtect
                && auth_mode_override.is_none()
            {
                secrets
                    .gp_session_cookie
                    .as_deref()
                    .filter(|c| !c.is_empty())
                    .map(str::to_string)
            } else {
                None
            };

            if let Some(saved_cookie) = saved_gp_cookie {
                push_and_emit_log(
                    &app,
                    &state.logs,
                    LogLevel::Info,
                    "auth",
                    "Menggunakan sesi GlobalProtect tersimpan dari DPAPI Vault (tanpa WebView).",
                );
                globalprotect::build_gp_ticket_from_saved_session(
                    &profile,
                    saved_cookie,
                    &data_dir,
                )
            } else {
                let sso_url = match profile.protocol {
                    ProtocolKind::Fortinet => Ok(fortinet::saml_start_url(&profile)),
                    ProtocolKind::GlobalProtect => globalprotect::fetch_sso_entry_url(&profile).await,
                };
                match sso_url {
                    Ok(url) => {
                        push_and_emit_log(
                            &app,
                            &state.logs,
                            LogLevel::Info,
                            "auth",
                            "Membuka autentikasi WebView2 SSO (mencoba perpanjangan sesi otomatis).",
                        );
                        // Sembunyikan popover always-on-top agar tidak mengganggu dialog Windows Hello / Passkey.
                        crate::shell::hide_popover(&app);
                        let webview_res = run_in_app_webview_sso(
                            &app,
                            &url,
                            profile.protocol,
                            &profile.host,
                            profile.port,
                        )
                        .await;

                        // Kembalikan panel tray agar user langsung melihat proses Handshake -> Tunnel Aktif
                        crate::shell::show_popover(&app, None);

                        match webview_res {
                            Ok(InterceptedSsoToken::FortinetAuthId(auth_id)) => {
                                fortinet::exchange_auth_id(&profile, &auth_id).await
                            }
                            Ok(InterceptedSsoToken::FortinetSvpnCookie(cookie)) => {
                                Ok(fortinet::build_fortinet_ticket(&profile, cookie))
                            }
                            Ok(InterceptedSsoToken::GlobalProtectPrelogin { cookie, username }) => {
                                globalprotect::build_gp_ticket_with_hip(
                                    &profile,
                                    cookie,
                                    true,
                                    username.as_deref(),
                                    &data_dir,
                                )
                                .await
                            }
                            Err(err) => Err(err),
                        }
                    }
                    Err(err) => Err(err),
                }
            }
        }
        AuthMode::ExternalBrowser => {
            let sso_url = match profile.protocol {
                ProtocolKind::Fortinet => Ok(fortinet::saml_start_url(&profile)),
                ProtocolKind::GlobalProtect => globalprotect::fetch_sso_entry_url(&profile).await,
            };
            match sso_url {
                Ok(url) => {
                    open_external_browser(&url)?;
                    push_and_emit_log(
                        &app,
                        &state.logs,
                        LogLevel::Info,
                        "auth",
                        "Browser eksternal dibuka. Menunggu callback autentikasi lokal (maks 180 detik).",
                    );
                    let (_port, token) = wait_for_local_callback(8020, 180).await?;
                    crate::shell::show_popover(&app, None);
                    match profile.protocol {
                        ProtocolKind::Fortinet => fortinet::exchange_auth_id(&profile, &token).await,
                        ProtocolKind::GlobalProtect => {
                            globalprotect::build_gp_ticket(&profile, token, true, None, &data_dir)
                        }
                    }
                }
                Err(err) => Err(err),
            }
        }
    };

    let ticket = match auth_result {
        Ok(t) => t,
        Err(err) => {
            let is_interactive = matches!(err, AppError::InteractiveRequired(_));
            push_and_emit_log(&app, &state.logs, LogLevel::Error, "auth", &err.to_string());
            if let Ok(mut conn) = state.connection.lock() {
                conn.set_interactive_fallback(is_interactive);
                if let Ok(snap) = conn.transition(
                    ConnectionState::Disconnected,
                    None,
                    Some(err.to_string()),
                ) {
                    emit_connection_snapshot(&app, &snap);
                }
            }
            return Err(err);
        }
    };

    // Simpan sesi GlobalProtect yang baru diperoleh ke DPAPI Vault agar koneksi berikutnya
    // tidak memerlukan WebView ulang sampai sesi kedaluwarsa di sisi gateway (~3 hari).
    if ticket.protocol == ProtocolKind::GlobalProtect
        && ticket.gp_authcookie.is_some()
        && ticket.stdin_cookie.contains("authcookie=")
    {
        if let Ok(mut vault) = state.vault.lock() {
            let mut next_secrets = vault
                .load_secrets(&profile.id)
                .ok()
                .flatten()
                .unwrap_or_default();
            if next_secrets.gp_session_cookie.as_deref() != Some(ticket.stdin_cookie.as_str()) {
                next_secrets.gp_session_cookie = Some(ticket.stdin_cookie.clone());
                let _ = vault.save_secrets(&profile.id, &next_secrets);
            }
        }
    }

    {
        let mut conn = state
            .connection
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci state koneksi.".into()))?;
        if profile.protocol == ProtocolKind::GlobalProtect {
            conn.set_hip_status(HipStatus::Pending);
        }
        let snap = conn.transition(ConnectionState::TunnelStarting, None, None)?;
        emit_connection_snapshot(&app, &snap);
    }

    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "tunnel",
        &format!(
            "Token diperoleh. Menjalankan OpenConnect ke {} (cookie via stdin).",
            ticket.gateway_endpoint
        ),
    );

    let profile_for_hip = profile.clone();
    let gp_authcookie = ticket.gp_authcookie.clone();
    let gp_user = ticket.gp_user.clone();
    let gp_portal = ticket.gp_portal.clone();

    let (running, mut rx) = match spawn_openconnect(&binary_path, &ticket).await {
        Ok(pair) => pair,
        Err(err) => {
            push_and_emit_log(&app, &state.logs, LogLevel::Error, "tunnel", &err.to_string());
            if let Ok(mut conn) = state.connection.lock() {
                if let Ok(snap) = conn.transition(
                    ConnectionState::Disconnected,
                    None,
                    Some(err.to_string()),
                ) {
                    emit_connection_snapshot(&app, &snap);
                }
            }
            return Err(err);
        }
    };

    {
        let mut guard = state.active_tunnel.lock().await;
        if let Some(mut old) = guard.take() {
            let _ = old.stop().await;
        }
        *guard = Some(running);
    }

    let app_bg = app.clone();
    let conn_bg = Arc::clone(&state.connection);
    let logs_bg = Arc::clone(&state.logs);
    let tunnel_bg = Arc::clone(&state.active_tunnel);
    let bypass_bg = Arc::clone(&state.bypass);
    let cache_bg = Arc::clone(&state.cidr_cache);
    let data_dir_bg = state.data_dir.clone();
    let profile_dns_servers = profile.dns_servers.clone();
    let profile_dns_suffixes = profile.dns_suffixes.clone();

    tokio::spawn(async move {
        let mut network_configured = false;

        while let Some(raw_line) = rx.recv().await {
            if let Some(evt) = parse_openconnect_line(&raw_line) {
                match evt {
                    TunnelLineEvent::IpAssigned(ip) => {
                        let assigned_ip = ip.clone();
                        if let Ok(mut conn) = conn_bg.lock() {
                            conn.set_tunnel_ip(ip);
                            if conn.state() == ConnectionState::TunnelStarting {
                                if let Ok(snap) =
                                    conn.transition(ConnectionState::ConfiguringNetwork, None, None)
                                {
                                    emit_connection_snapshot(&app_bg, &snap);
                                }
                            }
                        }

                        if !network_configured {
                            network_configured = true;

                            // 0. Kirim Dynamic HIP Report untuk GlobalProtect agar firewall mengizinkan trafik internal
                            if profile_for_hip.protocol == ProtocolKind::GlobalProtect {
                                if let Some(ref authcookie) = gp_authcookie {
                                    let user_str = gp_user.as_deref().unwrap_or("");
                                    let portal_str = gp_portal
                                        .as_deref()
                                        .unwrap_or(&profile_for_hip.host);
                                    match globalprotect::submit_dynamic_hip_report(
                                        &profile_for_hip,
                                        authcookie,
                                        user_str,
                                        portal_str,
                                        &assigned_ip,
                                        &data_dir_bg,
                                    )
                                    .await
                                    {
                                        Ok(true) => {
                                            if let Ok(mut conn) = conn_bg.lock() {
                                                conn.set_hip_status(HipStatus::Accepted);
                                                emit_connection_snapshot(&app_bg, &conn.snapshot());
                                            }
                                            push_and_emit_log(
                                                &app_bg,
                                                &logs_bg,
                                                LogLevel::Info,
                                                "hip",
                                                "Dynamic HIP Report dikirim dan diterima gateway GlobalProtect.",
                                            );
                                        }
                                        Ok(false) => {
                                            if let Ok(mut conn) = conn_bg.lock() {
                                                conn.set_hip_status(HipStatus::Rejected);
                                                emit_connection_snapshot(&app_bg, &conn.snapshot());
                                            }
                                            push_and_emit_log(
                                                &app_bg,
                                                &logs_bg,
                                                LogLevel::Warn,
                                                "hip",
                                                "Gateway menolak HIP Report.",
                                            );
                                        }
                                        Err(err) => {
                                            push_and_emit_log(
                                                &app_bg,
                                                &logs_bg,
                                                LogLevel::Warn,
                                                "hip",
                                                &err.to_string(),
                                            );
                                        }
                                    }
                                }
                            }

                            // 1. Terapkan Windows NRPT Split-DNS
                            match dns_nrpt::apply_nrpt_rules(
                                &profile_dns_suffixes,
                                &profile_dns_servers,
                            ) {
                                Ok(keys) if !keys.is_empty() => {
                                    let mut sent =
                                        sentinel::load_sentinel(&data_dir_bg).unwrap_or_default();
                                    sent.nrpt_keys = keys.clone();
                                    let _ = sentinel::save_sentinel(&data_dir_bg, &sent);
                                    push_and_emit_log(
                                        &app_bg,
                                        &logs_bg,
                                        LogLevel::Info,
                                        "dns-nrpt",
                                        &format!(
                                            "Split-DNS NRPT aktif untuk {} namespace ({}).",
                                            keys.len(),
                                            keys.join(", ")
                                        ),
                                    );
                                    // Setelah vpnc-script selesai, lepaskan DNS global pada adapter HibuaGate
                                    // agar domain internet publik tetap memakai DNS lokal Wi-Fi/Ethernet (tidak lambat).
                                    tokio::spawn(async move {
                                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                                        dns_nrpt::deprioritize_tunnel_adapter_dns("HibuaGate");
                                    });
                                    // Setelah vpnc-script-win.js selesai membuat adapter HibuaGate,
                                    // hapus DNS global di adapter agar domain publik tetap memakai DNS lokal cepat.
                                    tokio::spawn(async {
                                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                                        dns_nrpt::deprioritize_tunnel_adapter_dns("HibuaGate");
                                    });
                                }
                                Ok(_) => {}
                                Err(err) => {
                                    push_and_emit_log(
                                        &app_bg,
                                        &logs_bg,
                                        LogLevel::Warn,
                                        "dns-nrpt",
                                        &err.to_string(),
                                    );
                                }
                            }

                            // 2. Terapkan Split-Tunnel Bypass Routes via Win32 IpHlpApi
                            let (enabled, rules) = bypass_bg
                                .lock()
                                .map(|m| (m.is_enabled(), m.rules()))
                                .unwrap_or((false, Vec::new()));
                            if enabled && rules.iter().any(|r| r.enabled) {
                                let mut cache_guard = cache_bg.lock().await;
                                match reconcile_bypass_routes(
                                    &data_dir_bg,
                                    enabled,
                                    &rules,
                                    &mut cache_guard,
                                )
                                .await
                                {
                                    Ok((_, routes)) => {
                                        push_and_emit_log(
                                            &app_bg,
                                            &logs_bg,
                                            LogLevel::Info,
                                            "bypass",
                                            &format!(
                                                "{} rute split-tunnel bypass terpasang via Win32 IpHlpApi.",
                                                routes.len()
                                            ),
                                        );
                                    }
                                    Err(err) => {
                                        push_and_emit_log(
                                            &app_bg,
                                            &logs_bg,
                                            LogLevel::Warn,
                                            "bypass",
                                            &err.to_string(),
                                        );
                                    }
                                }
                            }

                            if let Ok(mut conn) = conn_bg.lock() {
                                if conn.state() == ConnectionState::ConfiguringNetwork {
                                    if let Ok(snap) =
                                        conn.transition(ConnectionState::Connected, None, None)
                                    {
                                        emit_connection_snapshot(&app_bg, &snap);
                                    }
                                }
                            }
                        }
                    }
                    TunnelLineEvent::HipAccepted => {
                        if let Ok(mut conn) = conn_bg.lock() {
                            conn.set_hip_status(HipStatus::Accepted);
                            emit_connection_snapshot(&app_bg, &conn.snapshot());
                        }
                    }
                    TunnelLineEvent::HipRejected => {
                        if let Ok(mut conn) = conn_bg.lock() {
                            conn.set_hip_status(HipStatus::Rejected);
                            emit_connection_snapshot(&app_bg, &conn.snapshot());
                        }
                    }
                    TunnelLineEvent::CookieRejected => {
                        // Hapus sesi GlobalProtect tersimpan yang sudah kedaluwarsa agar koneksi berikutnya
                        // langsung membuka autentikasi SSO baru.
                        let st = app_bg.state::<AppState>();
                        if let Ok(mut vault) = st.vault.lock() {
                            if let Ok(Some(mut sec)) = vault.load_secrets(&profile_id) {
                                if sec.gp_session_cookie.take().is_some() {
                                    let _ = vault.save_secrets(&profile_id, &sec);
                                }
                            }
                        }
                        if let Ok(mut conn) = conn_bg.lock() {
                            conn.set_interactive_fallback(true);
                            if let Ok(snap) = conn.transition(
                                ConnectionState::Disconnected,
                                None,
                                Some("Sesi kedaluwarsa atau ditolak gateway. Silakan Hubungkan ulang untuk login SSO.".into()),
                            ) {
                                emit_connection_snapshot(&app_bg, &snap);
                            }
                        }
                    }
                    TunnelLineEvent::Disconnected => {
                        let (r_cnt, d_cnt) = rollback_all_network_rules(&data_dir_bg);
                        if r_cnt > 0 || d_cnt > 0 {
                            push_and_emit_log(
                                &app_bg,
                                &logs_bg,
                                LogLevel::Info,
                                "network",
                                &format!(
                                    "Rollback jaringan selesai ({r_cnt} rute bypass, {d_cnt} aturan NRPT)."
                                ),
                            );
                        }
                        if let Ok(mut conn) = conn_bg.lock() {
                            if conn.state() != ConnectionState::Disconnected {
                                if let Ok(snap) = conn.transition(
                                    ConnectionState::Disconnected,
                                    None,
                                    Some("Sesi tunnel dihentikan oleh gateway.".into()),
                                ) {
                                    emit_connection_snapshot(&app_bg, &snap);
                                }
                            }
                        }
                    }
                }
            }

            // Seluruh baris output OpenConnect WAJIB masuk LogBuffer tersanitasi.
            push_and_emit_log(&app_bg, &logs_bg, LogLevel::Info, "openconnect", &raw_line);
        }

        // Proses OpenConnect keluar -> rollback rute & NRPT + pastikan state kembali Disconnected
        let _ = rollback_all_network_rules(&data_dir_bg);
        let mut t_guard = tunnel_bg.lock().await;
        *t_guard = None;
        if let Ok(mut conn) = conn_bg.lock() {
            if conn.state() != ConnectionState::Disconnected {
                if let Ok(snap) = conn.transition(ConnectionState::Disconnected, None, None) {
                    emit_connection_snapshot(&app_bg, &snap);
                }
            }
        }
    });

    let snap = state
        .connection
        .lock()
        .map_err(|_| AppError::Internal("Gagal membaca state koneksi.".into()))?
        .snapshot();
    Ok(snap)
}

#[tauri::command]
pub async fn disconnect_vpn(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<ConnectionSnapshot> {
    state.user_disconnect.store(true, Ordering::SeqCst);
    {
        let mut conn = state
            .connection
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci state koneksi.".into()))?;
        if conn.state() != ConnectionState::Disconnected
            && conn.state().can_transition_to(ConnectionState::Disconnecting)
        {
            let snap = conn.transition(ConnectionState::Disconnecting, None, None)?;
            emit_connection_snapshot(&app, &snap);
        }
    }

    {
        let mut guard = state.active_tunnel.lock().await;
        if let Some(mut running) = guard.take() {
            let _ = running.stop().await;
        }
    }

    let (routes_removed, nrpt_removed) = rollback_all_network_rules(&state.data_dir);

    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "orchestrator",
        &format!(
            "Koneksi VPN dihentikan bersih ({routes_removed} rute bypass & {nrpt_removed} aturan DNS NRPT dipulihkan)."
        ),
    );

    let mut conn = state
        .connection
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci state koneksi.".into()))?;
    let snap = if conn.state() == ConnectionState::Disconnected {
        conn.snapshot()
    } else {
        conn.transition(ConnectionState::Disconnected, None, None)?
    };
    emit_connection_snapshot(&app, &snap);
    Ok(snap)
}

#[tauri::command]
pub fn clear_sanitized_logs(state: State<'_, AppState>) -> AppResult<()> {
    let mut logs = state
        .logs
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci buffer log.".into()))?;
    logs.clear();
    Ok(())
}

#[tauri::command]
pub fn get_bypass_state(state: State<'_, AppState>) -> AppResult<BypassStateSnapshot> {
    let mgr = state
        .bypass
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci aturan bypass.".into()))?;
    let sent = sentinel::load_sentinel(&state.data_dir).unwrap_or_default();

    Ok(BypassStateSnapshot {
        enabled: mgr.is_enabled(),
        rules: mgr.rules(),
        physical_gateway: routing::detect_physical_gateway().ok(),
        active_routes: sent.routes,
        active_nrpt_keys: sent.nrpt_keys,
    })
}

#[tauri::command]
pub fn set_bypass_enabled(
    state: State<'_, AppState>,
    enabled: bool,
) -> AppResult<BypassStateSnapshot> {
    {
        let mut mgr = state
            .bypass
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci aturan bypass.".into()))?;
        mgr.set_enabled(enabled)?;
    }
    get_bypass_state(state)
}

#[tauri::command]
pub fn add_bypass_rule(
    state: State<'_, AppState>,
    raw_value: String,
    note: Option<String>,
) -> AppResult<BypassRule> {
    let mut mgr = state
        .bypass
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci aturan bypass.".into()))?;
    mgr.add_rule(&raw_value, note)
}

#[tauri::command]
pub fn toggle_bypass_rule(
    state: State<'_, AppState>,
    id: String,
    enabled: bool,
) -> AppResult<BypassRule> {
    let mut mgr = state
        .bypass
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci aturan bypass.".into()))?;
    mgr.toggle_rule(&id, enabled)
}

#[tauri::command]
pub fn delete_bypass_rule(state: State<'_, AppState>, id: String) -> AppResult<()> {
    let mut mgr = state
        .bypass
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci aturan bypass.".into()))?;
    mgr.delete_rule(&id)
}

#[tauri::command]
pub async fn refresh_bypass_routes(
    app: AppHandle,
    state: State<'_, AppState>,
) -> AppResult<BypassStateSnapshot> {
    let (enabled, rules) = {
        let mgr = state
            .bypass
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci aturan bypass.".into()))?;
        (mgr.is_enabled(), mgr.rules())
    };

    let mut cache = state.cidr_cache.lock().await;
    let (gateway, active_routes) =
        reconcile_bypass_routes(&state.data_dir, enabled, &rules, &mut cache).await?;
    let sent = sentinel::load_sentinel(&state.data_dir).unwrap_or_default();

    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "bypass",
        &format!(
            "Rekonsiliasi rute bypass selesai: {} rute IPv4 aktif.",
            active_routes.len()
        ),
    );

    Ok(BypassStateSnapshot {
        enabled,
        rules,
        physical_gateway: gateway,
        active_routes,
        active_nrpt_keys: sent.nrpt_keys,
    })
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsSnapshot {
    pub settings: AppSettings,
    pub autostart_enabled: bool,
    pub app_version: String,
}

#[tauri::command]
pub fn get_settings(state: State<'_, AppState>) -> AppResult<SettingsSnapshot> {
    let settings = state
        .settings
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci pengaturan.".into()))?
        .get();

    Ok(SettingsSnapshot {
        settings,
        autostart_enabled: autostart::is_autostart_enabled(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

#[tauri::command]
pub fn update_settings(
    state: State<'_, AppState>,
    settings: AppSettings,
) -> AppResult<SettingsSnapshot> {
    let saved = state
        .settings
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci pengaturan.".into()))?
        .update(settings)?;

    Ok(SettingsSnapshot {
        settings: saved,
        autostart_enabled: autostart::is_autostart_enabled(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
    })
}

#[tauri::command]
pub fn set_autostart(
    app: AppHandle,
    state: State<'_, AppState>,
    enabled: bool,
) -> AppResult<SettingsSnapshot> {
    let exe_path = std::env::current_exe()
        .map_err(|e| AppError::Internal(format!("Gagal membaca path executable: {e}")))?;

    let status = autostart::set_autostart_enabled(enabled, &exe_path)?;
    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "autostart",
        if status {
            "Windows Task Scheduler Auto-Start (RunLevel=Highest) berhasil diaktifkan."
        } else {
            "Windows Task Scheduler Auto-Start berhasil dinonaktifkan."
        },
    );

    get_settings(state)
}

#[tauri::command]
pub async fn run_diagnostics(
    app: AppHandle,
    state: State<'_, AppState>,
    profile_id: Option<String>,
) -> AppResult<DiagnosticsReport> {
    let (profile, flags) = {
        let profiles = state
            .profiles
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
        let target = match profile_id.as_deref() {
            Some(id) => profiles.get(id).cloned(),
            None => profiles.default_profile().cloned(),
        };
        let vault = state
            .vault
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;
        let f = target.as_ref().map(|p| vault.secret_flags(&p.id));
        (target, f)
    };

    let report = run_full_diagnostics(profile.as_ref(), flags).await;
    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "diagnostics",
        &format!(
            "Diagnostik sistem selesai ({} pemeriksaan dijalankan).",
            report.checks.len()
        ),
    );
    Ok(report)
}

#[tauri::command]
pub async fn check_updates(state: State<'_, AppState>) -> AppResult<UpdateCheckResult> {
    let endpoint = state
        .settings
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci pengaturan.".into()))?
        .get()
        .updater_endpoint;

    check_for_updates(endpoint.as_deref()).await
}

#[tauri::command]
pub async fn install_update(
    app: AppHandle,
    state: State<'_, AppState>,
    download_url: String,
) -> AppResult<()> {
    push_and_emit_log(
        &app,
        &state.logs,
        LogLevel::Info,
        "updater",
        "Mengunduh installer MSI pembaruan dari GitHub Releases...",
    );
    let msi_path = download_msi_installer(&download_url).await?;

    // Putuskan tunnel dengan bersih sebelum installer mengganti file aplikasi.
    state.user_disconnect.store(true, Ordering::SeqCst);
    {
        let mut guard = state.active_tunnel.lock().await;
        if let Some(mut running) = guard.take() {
            let _ = running.stop().await;
        }
    }
    let _ = rollback_all_network_rules(&state.data_dir);

    Command::new("msiexec")
        .arg("/i")
        .arg(&msi_path)
        .spawn()
        .map_err(|e| AppError::Internal(format!("Gagal meluncurkan installer MSI: {e}")))?;

    state.allow_exit.store(true, Ordering::SeqCst);
    app.exit(0);
    Ok(())
}

#[tauri::command]
pub fn list_profiles(state: State<'_, AppState>) -> AppResult<Vec<ProfileSummary>> {
    let profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
    let vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;

    let summaries = profiles
        .list()
        .into_iter()
        .map(|profile| {
            let secrets = vault.secret_flags(&profile.id);
            ProfileSummary { profile, secrets }
        })
        .collect();

    Ok(summaries)
}

#[tauri::command]
pub fn create_profile(
    state: State<'_, AppState>,
    input: ProfileInput,
) -> AppResult<ProfileSummary> {
    let mut profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
    let profile = profiles.create(input)?;

    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "profiles",
            &format!("Profil '{}' berhasil dibuat.", profile.name),
        );
    }

    Ok(ProfileSummary {
        profile,
        secrets: SecretFlags::default(),
    })
}

#[tauri::command]
pub fn update_profile(
    state: State<'_, AppState>,
    id: String,
    input: ProfileInput,
) -> AppResult<ProfileSummary> {
    let mut profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
    let vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;

    let profile = profiles.update(&id, input)?;
    let secrets = vault.secret_flags(&profile.id);

    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "profiles",
            &format!("Profil '{}' diperbarui.", profile.name),
        );
    }

    Ok(ProfileSummary { profile, secrets })
}

#[tauri::command]
pub fn duplicate_profile(
    state: State<'_, AppState>,
    id: String,
) -> AppResult<ProfileSummary> {
    let mut profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
    let copy = profiles.duplicate(&id)?;

    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "profiles",
            &format!("Profil '{}' diduplikasi.", copy.name),
        );
    }

    Ok(ProfileSummary {
        profile: copy,
        secrets: SecretFlags::default(),
    })
}

#[tauri::command]
pub fn set_default_profile(
    state: State<'_, AppState>,
    id: String,
) -> AppResult<ProfileSummary> {
    let mut profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
    let vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;

    let profile = profiles.set_default(&id)?;
    let secrets = vault.secret_flags(&profile.id);

    Ok(ProfileSummary { profile, secrets })
}

#[tauri::command]
pub fn delete_profile(state: State<'_, AppState>, id: String) -> AppResult<()> {
    let mut profiles = state
        .profiles
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
    let mut vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;

    profiles.delete(&id)?;
    vault.delete_secrets(&id)?;

    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "profiles",
            &format!("Profil '{id}' beserta kredensial DPAPI dihapus."),
        );
    }

    Ok(())
}

#[tauri::command]
pub fn save_profile_credentials(
    state: State<'_, AppState>,
    input: SaveCredentialsInput,
) -> AppResult<SecretFlags> {
    {
        let profiles = state
            .profiles
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
        if profiles.get(&input.profile_id).is_none() {
            return Err(AppError::NotFound(format!(
                "Profil '{}' tidak ditemukan.",
                input.profile_id
            )));
        }
    }

    let mut vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;

    let mut existing = vault
        .load_secrets(&input.profile_id)?
        .unwrap_or_else(ProfileSecrets::default);

    if input.clear_password.unwrap_or(false) {
        existing.password = None;
    } else if let Some(pw) = input.password {
        if !pw.is_empty() {
            existing.password = Some(pw);
        }
    }

    if input.clear_session_cookie.unwrap_or(false) {
        existing.gp_session_cookie = None;
    }

    vault.save_secrets(&input.profile_id, &existing)?;
    let flags = existing.flags();

    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "vault",
            &format!(
                "Kredensial terenkripsi DPAPI untuk profil '{}' diperbarui.",
                input.profile_id
            ),
        );
    }

    Ok(flags)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveManualTotpInput {
    pub profile_id: String,
    pub secret_base32: String,
    pub issuer: Option<String>,
    pub name: Option<String>,
    pub algorithm: Option<TotpAlgorithm>,
    pub digits: Option<u32>,
    pub period: Option<u64>,
}

#[tauri::command]
pub fn parse_otp_uri(
    state: State<'_, AppState>,
    uri: String,
) -> AppResult<Vec<OtpImportCandidate>> {
    let parsed_configs = parse_otp_input(&uri)?;
    let mut candidates = Vec::with_capacity(parsed_configs.len());

    for (index, cfg) in parsed_configs.iter().enumerate() {
        let preview = generate_totp_now(cfg)?;
        candidates.push(OtpImportCandidate {
            index,
            issuer: cfg.issuer.clone(),
            name: cfg.name.clone(),
            algorithm: cfg.algorithm,
            digits: cfg.digits,
            period: cfg.period,
            preview_code: preview.code,
            remaining_seconds: preview.remaining_seconds,
        });
    }

    let mut pending = state
        .pending_otp_import
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci staging import OTP.".into()))?;
    *pending = Some(PendingOtpImport {
        candidates: parsed_configs,
    });

    Ok(candidates)
}

#[tauri::command]
pub fn commit_otp_import(
    state: State<'_, AppState>,
    profile_id: String,
    candidate_index: usize,
) -> AppResult<SecretFlags> {
    {
        let profiles = state
            .profiles
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
        if profiles.get(&profile_id).is_none() {
            return Err(AppError::NotFound(format!(
                "Profil '{profile_id}' tidak ditemukan."
            )));
        }
    }

    // Ambil seluruh staging buffer agar akun lain otomatis di-zeroize begitu scope selesai.
    let pending = {
        let mut guard = state
            .pending_otp_import
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci staging import OTP.".into()))?;
        guard.take()
    }
    .ok_or_else(|| {
        AppError::Validation(
            "Tidak ada sesi import QR OTP aktif. Pindai ulang QR Code terlebih dahulu.".into(),
        )
    })?;

    let chosen = pending
        .candidates
        .get(candidate_index)
        .ok_or_else(|| {
            AppError::Validation("Indeks akun OTP yang dipilih tidak valid.".into())
        })?;

    let mut vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;
    let mut existing = vault
        .load_secrets(&profile_id)?
        .unwrap_or_else(ProfileSecrets::default);
    existing.apply_totp(chosen);
    vault.save_secrets(&profile_id, &existing)?;

    let flags = existing.flags();
    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "totp",
            &format!(
                "TOTP berhasil ditautkan ke profil '{profile_id}' melalui DPAPI Vault (akun lain dibuang dari memori)."
            ),
        );
    }

    Ok(flags)
}

#[tauri::command]
pub fn cancel_otp_import(state: State<'_, AppState>) -> AppResult<()> {
    let mut guard = state
        .pending_otp_import
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci staging import OTP.".into()))?;
    *guard = None;
    Ok(())
}

#[tauri::command]
pub fn save_manual_totp(
    state: State<'_, AppState>,
    input: SaveManualTotpInput,
) -> AppResult<SecretFlags> {
    {
        let profiles = state
            .profiles
            .lock()
            .map_err(|_| AppError::Internal("Gagal mengunci daftar profil.".into()))?;
        if profiles.get(&input.profile_id).is_none() {
            return Err(AppError::NotFound(format!(
                "Profil '{}' tidak ditemukan.",
                input.profile_id
            )));
        }
    }

    let cfg = TotpConfig::from_manual(
        &input.secret_base32,
        input.issuer,
        input.name,
        input.algorithm.unwrap_or_default(),
        input.digits.unwrap_or(6),
        input.period.unwrap_or(30),
    )?;

    let mut vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;
    let mut existing = vault
        .load_secrets(&input.profile_id)?
        .unwrap_or_else(ProfileSecrets::default);
    existing.apply_totp(&cfg);
    vault.save_secrets(&input.profile_id, &existing)?;

    let flags = existing.flags();
    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "totp",
            &format!(
                "TOTP manual disimpan terenkripsi DPAPI untuk profil '{}'.",
                input.profile_id
            ),
        );
    }

    Ok(flags)
}

#[tauri::command]
pub fn clear_profile_totp(
    state: State<'_, AppState>,
    profile_id: String,
) -> AppResult<SecretFlags> {
    let mut vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;
    let mut existing = vault
        .load_secrets(&profile_id)?
        .unwrap_or_else(ProfileSecrets::default);
    existing.clear_totp();
    vault.save_secrets(&profile_id, &existing)?;

    if let Ok(mut logs) = state.logs.lock() {
        logs.push(
            LogLevel::Info,
            "totp",
            &format!("Konfigurasi TOTP dihapus dari profil '{profile_id}'."),
        );
    }

    Ok(existing.flags())
}

#[tauri::command]
pub fn get_profile_totp_preview(
    state: State<'_, AppState>,
    profile_id: String,
) -> AppResult<Option<TotpPreview>> {
    let vault = state
        .vault
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci DPAPI Vault.".into()))?;
    let Some(secrets) = vault.load_secrets(&profile_id)? else {
        return Ok(None);
    };
    let Some(cfg) = secrets.to_totp_config()? else {
        return Ok(None);
    };
    Ok(Some(generate_totp_now(&cfg)?))
}

#[tauri::command]
pub fn get_sanitized_logs(state: State<'_, AppState>) -> AppResult<Vec<LogEntry>> {
    let logs = state
        .logs
        .lock()
        .map_err(|_| AppError::Internal("Gagal mengunci buffer log.".into()))?;
    Ok(logs.entries())
}
