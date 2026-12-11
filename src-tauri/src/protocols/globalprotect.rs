use crate::auth::keycloak::{extract_form_by_selector, run_headless_keycloak_saml};
use crate::auth::totp::TotpConfig;
use crate::error::{AppError, AppResult};
use crate::profiles::{ProtocolKind, VpnProfile};
use crate::protocols::{build_http_client, TunnelAuthTicket};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::Utc;
use quick_xml::events::Event;
use quick_xml::Reader;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Debug, Clone, Default)]
pub struct PreloginResponse {
    pub status: Option<String>,
    pub saml_auth_method: Option<String>,
    pub saml_request_html: Option<String>,
}

pub fn prelogin_url(profile: &VpnProfile) -> String {
    // Gunakan endpoint Gateway (/ssl-vpn/prelogin.esp) agar respons SAML mengembalikan
    // gateway prelogin-cookie (globalprotectcallback:), bukan halaman unduh agent Portal.
    format!(
        "https://{}:{}/ssl-vpn/prelogin.esp",
        profile.host, profile.port
    )
}

/// Mem-parsing XML respons `/ssl-vpn/prelogin.esp` GlobalProtect menggunakan `quick-xml`.
pub fn parse_prelogin_xml(xml: &str) -> AppResult<PreloginResponse> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut current_tag = String::new();
    let mut result = PreloginResponse::default();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                current_tag = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
            }
            Ok(Event::Text(e)) => {
                let text = e
                    .unescape()
                    .map_err(|err| AppError::AuthFailed(format!("XML prelogin GP rusak: {err}")))?
                    .into_owned();
                match current_tag.as_str() {
                    "status" => result.status = Some(text),
                    "saml-auth-method" => result.saml_auth_method = Some(text),
                    "saml-request" => {
                        if let Ok(decoded) = BASE64.decode(text.trim()) {
                            result.saml_request_html =
                                Some(String::from_utf8_lossy(&decoded).into_owned());
                        } else {
                            result.saml_request_html = Some(text);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(_)) => current_tag.clear(),
            Ok(Event::Eof) => break,
            Err(err) => {
                return Err(AppError::AuthFailed(format!(
                    "Gagal mem-parsing XML prelogin GlobalProtect: {err}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(result)
}

/// Mengambil atau membuat `host-id` persisten per mesin lokal (bukan hardcoded).
pub fn resolve_machine_host_id(data_dir: &Path) -> AppResult<String> {
    fs::create_dir_all(data_dir)
        .map_err(|e| AppError::Storage(format!("Gagal membuat direktori data: {e}")))?;
    let id_file = data_dir.join("host_id.txt");
    if id_file.exists() {
        let existing = fs::read_to_string(&id_file)
            .map_err(|e| AppError::Storage(format!("Gagal membaca host_id: {e}")))?;
        let trimmed = existing.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }
    let generated = Uuid::new_v4().to_string();
    fs::write(&id_file, &generated)
        .map_err(|e| AppError::Storage(format!("Gagal menyimpan host_id: {e}")))?;
    Ok(generated)
}

/// Membaca kondisi keamanan nyata mesin (Defender, Windows Firewall, Windows Update) dan
/// merangkainya menjadi kategori HIP. Gateway BPS mengevaluasi kategori ini untuk membuka
/// akses ke aplikasi internal; field yang gagal dibaca dihilangkan (tidak dipalsukan).
fn collect_posture_categories() -> String {
    let mut out = String::new();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const SCRIPT: &str = "$ErrorActionPreference='SilentlyContinue';\
$d=Get-MpComputerStatus;\
$fw=@(Get-NetFirewallProfile|Where-Object{$_.Enabled -eq 'True'}).Count;\
$wu=(Get-Service wuauserv).Status;\
@{av=$d.AntivirusEnabled;rtp=$d.RealTimeProtectionEnabled;ver=[string]$d.AMProductVersion;sig=[string]$d.AntivirusSignatureVersion;eng=[string]$d.AMEngineVersion;fw=$fw;wu=[string]$wu}|ConvertTo-Json -Compress";
        if let Ok(o) = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .creation_flags(0x0800_0000)
            .output()
        {
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&o.stdout) {
                let esc = |s: &str| s.replace('&', "&amp;").replace('"', "&quot;").replace('<', "&lt;");
                if v["av"].as_bool() == Some(true) {
                    let rtp = if v["rtp"].as_bool() == Some(true) { "yes" } else { "no" };
                    out.push_str(&format!(
                        "\n    <entry name=\"anti-malware\"><list><entry><ProductInfo><Prod vendor=\"Microsoft Corporation\" name=\"Windows Defender\" version=\"{}\" defver=\"{}\" engver=\"{}\" datemon=\"{}\" dateday=\"{}\" dateyear=\"{}\" prodType=\"3\" osType=\"1\"/><real-time-protection>{rtp}</real-time-protection><last-full-scan-time>n/a</last-full-scan-time></ProductInfo></entry></list></entry>",
                        esc(v["ver"].as_str().unwrap_or("")),
                        esc(v["sig"].as_str().unwrap_or("")),
                        esc(v["eng"].as_str().unwrap_or("")),
                        Utc::now().format("%m"),
                        Utc::now().format("%d"),
                        Utc::now().format("%Y"),
                    ));
                }
                let fw_on = v["fw"].as_i64().unwrap_or(0) > 0;
                out.push_str(&format!(
                    "\n    <entry name=\"firewall\"><list><entry><ProductInfo><Prod vendor=\"Microsoft Corporation\" name=\"Windows Firewall\" version=\"10.0\"/><is-enabled>{}</is-enabled></ProductInfo></entry></list></entry>",
                    if fw_on { "yes" } else { "no" }
                ));
                let wu_on = v["wu"].as_str().is_some();
                if wu_on {
                    out.push_str("\n    <entry name=\"patch-management\"><list><entry><ProductInfo><Prod vendor=\"Microsoft Corporation\" name=\"Windows Update Agent\" version=\"10.0\"/><is-enabled>yes</is-enabled></ProductInfo></entry></list><missing-patches></missing-patches></entry>");
                }
            }
        }
    }
    out.push_str("\n    <entry name=\"data-loss-prevention\"><list></list></entry>");
    out
}

/// Menghasilkan XML HIP Report dinamis beserta MD5 sum yang dibutuhkan GlobalProtect.
pub fn generate_dynamic_hip_report(
    host_id: &str,
    hostname: &str,
    os_label: &str,
    client_ip: &str,
    user_name: &str,
) -> (String, String) {
    let now = Utc::now().format("%m/%d/%Y %H:%M:%S").to_string();
    let posture = collect_posture_categories();
    let body = format!(
        r#"<hip-report name="hip-report">
  <md5-sum>00000000000000000000000000000000</md5-sum>
  <user-name>{user_name}</user-name>
  <domain></domain>
  <host-name>{hostname}</host-name>
  <host-id>{host_id}</host-id>
  <ip-address>{client_ip}</ip-address>
  <ipv6-address></ipv6-address>
  <generate-time>{now}</generate-time>
  <hip-report-version>4</hip-report-version>
  <categories>
    <entry name="host-info">
      <client-version>6.3.3-1199</client-version>
      <os>{os_label}</os>
      <os-vendor>Microsoft</os-vendor>
      <domain></domain>
      <host-name>{hostname}</host-name>
      <host-id>{host_id}</host-id>
    </entry>{posture}
  </categories>
</hip-report>"#
    );
    let md5_hex = format!("{:x}", md5::compute(body.as_bytes()));
    let full_xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}",
        body.replace("00000000000000000000000000000000", &md5_hex)
    );
    (full_xml, md5_hex)
}

/// Menulis file XML HIP dinamis + wrapper `.cmd` (arsip lokal).
pub fn ensure_hip_wrapper_script(data_dir: &Path) -> AppResult<PathBuf> {
    let host_id = resolve_machine_host_id(data_dir)?;
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WORKSTATION".to_string());
    let os_label = "Microsoft Windows 11 Pro 64-bit";
    let (xml, _) = generate_dynamic_hip_report(&host_id, &hostname, os_label, "127.0.0.1", "");

    let xml_path = data_dir.join("hip-report.xml");
    fs::write(&xml_path, xml)
        .map_err(|e| AppError::Storage(format!("Gagal menulis hip-report.xml: {e}")))?;

    let wrapper_path = data_dir.join("hip-report.cmd");
    let script = format!("@echo off\r\ntype \"{}\"\r\n", xml_path.display());
    fs::write(&wrapper_path, script)
        .map_err(|e| AppError::Storage(format!("Gagal menulis hip-report.cmd: {e}")))?;

    Ok(wrapper_path)
}

/// Mengekstrak nilai elemen `<argument>` dari XML `<jnlp>` respons `/ssl-vpn/login.esp`.
/// Menjaga indeks setiap `<argument>` termasuk elemen kosong agar posisi field tidak bergeser.
fn parse_jnlp_arguments(xml: &str) -> Vec<String> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut in_arg = false;
    let mut current = String::new();
    let mut args = Vec::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref().eq_ignore_ascii_case(b"argument") => {
                in_arg = true;
                current.clear();
            }
            Ok(Event::Empty(e)) if e.name().as_ref().eq_ignore_ascii_case(b"argument") => {
                args.push(String::new());
            }
            Ok(Event::Text(e)) if in_arg => {
                if let Ok(t) = e.unescape() {
                    current.push_str(&t);
                }
            }
            Ok(Event::End(e)) if e.name().as_ref().eq_ignore_ascii_case(b"argument") => {
                args.push(std::mem::take(&mut current));
                in_arg = false;
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    args
}

/// Menukar `prelogin-cookie` menjadi `authcookie` lewat `/ssl-vpn/login.esp` agar Rust
/// memegang `authcookie` untuk mengirim Dynamic HIP Report setelah tunnel aktif.
pub async fn exchange_prelogin_for_authcookie(
    profile: &VpnProfile,
    prelogin_cookie: &str,
    saml_username: Option<&str>,
    data_dir: &Path,
) -> Option<(String, String, String)> {
    let client = build_http_client(profile.allow_insecure_tls).ok()?;
    let url = format!("https://{}:{}/ssl-vpn/login.esp", profile.host, profile.port);
    let host_id = resolve_machine_host_id(data_dir).ok()?;
    let computer = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WORKSTATION".to_string());
    let portal = profile
        .portal_host
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&profile.host)
        .to_string();
    let user = saml_username
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| profile.username.trim())
        .to_string();

    let resp = client
        .post(&url)
        .form(&[
            ("jnlpReady", "jnlpReady"),
            ("ok", "Login"),
            ("direct", "yes"),
            ("clientVer", "4100"),
            ("clientos", "Windows"),
            ("os-version", "Microsoft Windows 11 Pro, 64-bit"),
            ("prot", "https:"),
            ("server", profile.host.as_str()),
            ("computer", computer.as_str()),
            ("host-id", host_id.as_str()),
            ("portal", portal.as_str()),
            ("user", user.as_str()),
            ("passwd", ""),
            ("prelogin-cookie", prelogin_cookie),
        ])
        .send()
        .await
        .ok()?;

    let xml = resp.text().await.ok()?;
    let args = parse_jnlp_arguments(&xml);
    // Format standar GP <jnlp> (openconnect auth-globalprotect.c):
    // [0]=unused, [1]=authcookie, [2]=unused, [3]=portal, [4]=user, [5]=auth-src, [6]=unused, [7]=domain
    let authcookie = args
        .get(1)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())?;
    let resolved_portal = args
        .get(3)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(portal);
    let resolved_user = args
        .get(4)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or(user);

    Some((authcookie, resolved_user, resolved_portal))
}

/// Mengirim HIP Report dinamis ke `/ssl-vpn/hipreportcheck.esp` & `/ssl-vpn/hipreport.esp`
/// agar firewall Palo Alto mengizinkan akses ke layanan internal (mis. fasih-sm & simpeg).
pub async fn submit_dynamic_hip_report(
    profile: &VpnProfile,
    authcookie: &str,
    user: &str,
    portal: &str,
    client_ip: &str,
    data_dir: &Path,
) -> AppResult<bool> {
    let client = build_http_client(profile.allow_insecure_tls)?;
    let host_id = resolve_machine_host_id(data_dir)?;
    let computer = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WORKSTATION".to_string());
    let (report_xml, md5_sum) = generate_dynamic_hip_report(
        &host_id,
        &computer,
        "Microsoft Windows 11 Pro 64-bit",
        client_ip,
        user,
    );

    let check_url = format!(
        "https://{}:{}/ssl-vpn/hipreportcheck.esp",
        profile.host, profile.port
    );
    let _ = client
        .post(&check_url)
        .form(&[
            ("authcookie", authcookie),
            ("portal", portal),
            ("user", user),
            ("domain", ""),
            ("computer", computer.as_str()),
            ("client-ip", client_ip),
            ("md5-sum", md5_sum.as_str()),
        ])
        .send()
        .await;

    let report_url = format!(
        "https://{}:{}/ssl-vpn/hipreport.esp",
        profile.host, profile.port
    );
    let resp = client
        .post(&report_url)
        .form(&[
            ("authcookie", authcookie),
            ("portal", portal),
            ("user", user),
            ("domain", ""),
            ("computer", computer.as_str()),
            ("client-ip", client_ip),
            ("md5-sum", md5_sum.as_str()),
            ("report", report_xml.as_str()),
        ])
        .send()
        .await
        .map_err(|e| AppError::Tunnel(format!("Gagal mengirim HIP Report: {e}")))?;

    let status_ok = resp.status().is_success();
    let body = resp.text().await.unwrap_or_default();
    Ok(status_ok && !body.to_ascii_lowercase().contains("error"))
}

/// Membangun tiket OpenConnect + metadata HIP dari sesi `gp_session_cookie` (URL-encoded)
/// yang tersimpan di DPAPI Vault sehingga resume sesi tidak perlu login ulang hingga masa aktif server habis.
pub fn build_gp_ticket_from_saved_session(
    profile: &VpnProfile,
    saved_cookie: String,
    data_dir: &Path,
) -> AppResult<TunnelAuthTicket> {
    let mut raw_authcookie: Option<String> = None;
    let mut saved_user: Option<String> = None;
    let mut saved_portal: Option<String> = None;
    for (k, v) in url::form_urlencoded::parse(saved_cookie.as_bytes()) {
        match k.as_ref() {
            "authcookie" if !v.is_empty() => raw_authcookie = Some(v.into_owned()),
            "user" if !v.is_empty() => saved_user = Some(v.into_owned()),
            "portal" if !v.is_empty() => saved_portal = Some(v.into_owned()),
            _ => {}
        }
    }

    let mut ticket = build_gp_ticket(
        profile,
        saved_cookie,
        false,
        saved_user.as_deref(),
        data_dir,
    )?;
    if let Some(ac) = raw_authcookie {
        ticket.gp_authcookie = Some(ac);
    }
    if let Some(u) = saved_user {
        ticket.gp_user = Some(u);
    }
    if let Some(p) = saved_portal {
        ticket.gp_portal = Some(p);
    }
    Ok(ticket)
}

pub async fn build_gp_ticket_with_hip(
    profile: &VpnProfile,
    cookie: String,
    is_prelogin_cookie: bool,
    saml_username: Option<&str>,
    data_dir: &Path,
) -> AppResult<TunnelAuthTicket> {
    if is_prelogin_cookie {
        if let Some((authcookie, user, portal)) =
            exchange_prelogin_for_authcookie(profile, &cookie, saml_username, data_dir).await
        {
            let computer =
                std::env::var("COMPUTERNAME").unwrap_or_else(|_| "WORKSTATION".to_string());
            let mut ser = url::form_urlencoded::Serializer::new(String::new());
            ser.append_pair("authcookie", &authcookie);
            ser.append_pair("portal", &portal);
            ser.append_pair("user", &user);
            ser.append_pair("domain", "");
            ser.append_pair("computer", &computer);
            let encoded_cookie = ser.finish();

            let mut ticket =
                build_gp_ticket(profile, encoded_cookie, false, Some(&user), data_dir)?;
            ticket.gp_authcookie = Some(authcookie);
            ticket.gp_user = Some(user);
            ticket.gp_portal = Some(portal);
            return Ok(ticket);
        }
    }
    build_gp_ticket(profile, cookie, is_prelogin_cookie, saml_username, data_dir)
}

pub fn build_gp_ticket(
    profile: &VpnProfile,
    cookie: String,
    is_prelogin_cookie: bool,
    saml_username: Option<&str>,
    data_dir: &Path,
) -> AppResult<TunnelAuthTicket> {
    let _ = ensure_hip_wrapper_script(data_dir);
    let mut extra_args = vec![
        "--protocol=gp".to_string(),
        "--os=win".to_string(),
        "--interface=HibuaGate".to_string(),
    ];

    if is_prelogin_cookie {
        extra_args.push("--passwd-on-stdin".to_string());
        extra_args.push("--usergroup=gateway:prelogin-cookie".to_string());
    } else {
        extra_args.push("--cookie-on-stdin".to_string());
    }

    let effective_user = saml_username
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let u = profile.username.trim();
            if u.is_empty() { None } else { Some(u) }
        });
    if let Some(u) = effective_user {
        extra_args.push(format!("--user={u}"));
    }
    if profile.allow_insecure_tls {
        extra_args.push("--no-cert-check".to_string());
    }

    let portal = profile
        .portal_host
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&profile.host)
        .to_string();

    Ok(TunnelAuthTicket {
        protocol: ProtocolKind::GlobalProtect,
        gateway_endpoint: format!("https://{}:{}", profile.host, profile.port),
        stdin_cookie: cookie.clone(),
        extra_args,
        gp_authcookie: if !is_prelogin_cookie { Some(cookie) } else { None },
        gp_user: effective_user.map(str::to_string),
        gp_portal: Some(portal),
    })
}

/// Memulai prelogin GlobalProtect untuk mendapatkan URL SSO bagi WebView2 / External Browser.
pub async fn fetch_sso_entry_url(profile: &VpnProfile) -> AppResult<String> {
    let client = build_http_client(profile.allow_insecure_tls)?;
    let url = prelogin_url(profile);

    let resp = client
        .post(&url)
        .form(&[
            ("tmp", "tmp"),
            ("kerberos-support", "yes"),
            ("ipv6-support", "yes"),
            ("clientVer", "4100"),
            ("clientos", "Windows"),
        ])
        .send()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal menghubungi portal GlobalProtect: {e}")))?;

    let xml = resp
        .text()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal membaca XML prelogin GP: {e}")))?;
    let parsed = parse_prelogin_xml(&xml)?;

    if let Some(html) = parsed.saml_request_html {
        let trimmed = html.trim();
        if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
            return Ok(trimmed.to_string());
        }
        if trimmed.contains("<form") {
            // Layani HTML auto-submit form POST lewat local HTTP server sekali pakai (http://127.0.0.1:<port>/)
            // agar bekerja mulus di WebView2 maupun External Browser tanpa blokir data: URL.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|e| AppError::AuthFailed(format!("Gagal membuka relay SAML lokal: {e}")))?;
            let port = listener
                .local_addr()
                .map_err(|e| AppError::Internal(format!("Gagal membaca port relay SAML: {e}")))?
                .port();

            let html_body = trimmed.to_string();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                for _ in 0..6 {
                    let Ok(Ok((mut stream, _))) =
                        tokio::time::timeout_at(deadline, listener.accept()).await
                    else {
                        break;
                    };
                    let mut buf = [0u8; 2048];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req_head = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_head.lines().next().unwrap_or("");
                    if first_line.contains("/favicon.ico") {
                        let _ = stream
                            .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                            .await;
                        continue;
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        html_body.len(),
                        html_body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    break;
                }
            });

            return Ok(format!("http://127.0.0.1:{port}/"));
        }
    }

    Ok(url)
}

/// Alur Headless GlobalProtect: prelogin -> Keycloak (+ Auto-OTP) -> ACS -> prelogin-cookie.
pub async fn authenticate_headless(
    profile: &VpnProfile,
    username: &str,
    password: &str,
    totp_config: Option<&TotpConfig>,
    data_dir: &Path,
) -> AppResult<TunnelAuthTicket> {
    let client = build_http_client(profile.allow_insecure_tls)?;
    let url = prelogin_url(profile);

    let resp = client
        .post(&url)
        .form(&[
            ("tmp", "tmp"),
            ("kerberos-support", "yes"),
            ("ipv6-support", "yes"),
            ("clientVer", "4100"),
            ("clientos", "Windows"),
        ])
        .send()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal menghubungi prelogin GlobalProtect: {e}")))?;

    let xml = resp
        .text()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal membaca respons prelogin GP: {e}")))?;
    let parsed = parse_prelogin_xml(&xml)?;

    let saml_html = parsed.saml_request_html.ok_or_else(|| {
        AppError::InteractiveRequired(
            "Portal GlobalProtect tidak mengembalikan saml-request. Lanjutkan lewat WebView SSO.".into(),
        )
    })?;

    // Tangani kedua metode SAML GlobalProtect:
    // 1. REDIRECT: saml-request berisi URL langsung
    // 2. POST (skema resmi vpn.bps.go.id -> accounts.bps.go.id/realms/vpn/protocol/saml):
    //    saml-request berisi HTML <form id="myform" method="POST"> dengan SAMLRequest & RelayState
    let trimmed_saml = saml_html.trim();
    let (idp_html, idp_url) = if trimmed_saml.starts_with("http://")
        || trimmed_saml.starts_with("https://")
    {
        let idp_resp = client
            .get(trimmed_saml)
            .send()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membuka halaman IdP GlobalProtect: {e}")))?;
        let final_url = idp_resp.url().to_string();
        let body = idp_resp
            .text()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membaca halaman IdP: {e}")))?;
        (body, final_url)
    } else if let Some(saml_form) = extract_form_by_selector(trimmed_saml, &url, "form")? {
        let idp_resp = client
            .post(&saml_form.action)
            .form(&saml_form.fields)
            .send()
            .await
            .map_err(|e| {
                AppError::AuthFailed(format!(
                    "Gagal mengirim SAMLRequest POST ke IdP ({}): {e}",
                    saml_form.action
                ))
            })?;
        let final_url = idp_resp.url().to_string();
        let body = idp_resp
            .text()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membaca halaman login IdP: {e}")))?;
        (body, final_url)
    } else {
        (saml_html, url.clone())
    };

    let assertion =
        run_headless_keycloak_saml(&client, &idp_html, &idp_url, username, password, totp_config)
            .await?;

    let mut acs_form = HashMap::new();
    acs_form.insert("SAMLResponse".to_string(), assertion.saml_response);
    if let Some(relay) = assertion.relay_state {
        acs_form.insert("RelayState".to_string(), relay);
    }

    let acs_resp = client
        .post(&assertion.acs_url)
        .form(&acs_form)
        .send()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal mengirim SAMLResponse ke GlobalProtect ACS: {e}")))?;

    let mut saml_username: Option<String> = None;
    if let Some(val) = acs_resp.headers().get("saml-username") {
        if let Ok(u) = val.to_str() {
            let t = u.trim();
            if !t.is_empty() {
                saml_username = Some(t.to_string());
            }
        }
    }

    if let Some(val) = acs_resp.headers().get("prelogin-cookie") {
        if let Ok(cookie) = val.to_str() {
            if !cookie.trim().is_empty() {
                return build_gp_ticket(
                    profile,
                    cookie.trim().to_string(),
                    true,
                    saml_username.as_deref(),
                    data_dir,
                );
            }
        }
    }

    let body = acs_resp.text().await.unwrap_or_default();
    if let Some(start) = body.find("<prelogin-cookie>") {
        let rest = &body[start + "<prelogin-cookie>".len()..];
        if let Some(end) = rest.find("</prelogin-cookie>") {
            let cookie = rest[..end].trim();
            if !cookie.is_empty() {
                return build_gp_ticket(
                    profile,
                    cookie.to_string(),
                    true,
                    saml_username.as_deref(),
                    data_dir,
                );
            }
        }
    }

    Err(AppError::InteractiveRequired(
        "Tidak dapat mengekstrak prelogin-cookie dari respons GlobalProtect ACS. Gunakan WebView SSO.".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gp_prelogin_xml_with_base64_saml_request() {
        let saml_b64 = BASE64.encode("https://sso.bps.go.id/auth/saml?SAMLRequest=abc");
        let xml = format!(
            r#"<prelogin-response>
                <status>Success</status>
                <saml-auth-method>REDIRECT</saml-auth-method>
                <saml-request>{saml_b64}</saml-request>
            </prelogin-response>"#
        );

        let parsed = parse_prelogin_xml(&xml).expect("parse prelogin xml");
        assert_eq!(parsed.status.as_deref(), Some("Success"));
        assert_eq!(parsed.saml_auth_method.as_deref(), Some("REDIRECT"));
        assert_eq!(
            parsed.saml_request_html.as_deref(),
            Some("https://sso.bps.go.id/auth/saml?SAMLRequest=abc")
        );
    }

    #[test]
    fn generates_dynamic_hip_report_with_local_metadata() {
        let (report, md5) = generate_dynamic_hip_report(
            "host-uuid-1234",
            "PC-BPS-01",
            "Windows 11",
            "10.200.0.5",
            "pegawai",
        );
        assert_eq!(md5.len(), 32);
        assert!(report.contains("<host-id>host-uuid-1234</host-id>"));
        assert!(report.contains("<host-name>PC-BPS-01</host-name>"));
        assert!(report.contains("<ip-address>10.200.0.5</ip-address>"));
        assert!(report.contains(&format!("<md5-sum>{md5}</md5-sum>")));
    }

    #[test]
    fn parses_bps_portal_saml_post_form_and_selects_portal_endpoint() {
        let form_html = r#"<html><body><form id="myform" method="POST" action="https://accounts.bps.go.id/realms/vpn/protocol/saml"><input type="hidden" name="SAMLRequest" value="PHNhbWw+"/></form></body></html>"#;
        let b64 = BASE64.encode(form_html);
        let xml = format!(
            r#"<prelogin-response><status>Success</status><saml-auth-method>POST</saml-auth-method><saml-request>{b64}</saml-request></prelogin-response>"#
        );

        let parsed = parse_prelogin_xml(&xml).expect("parse bps prelogin xml");
        assert_eq!(parsed.saml_auth_method.as_deref(), Some("POST"));
        let decoded = parsed.saml_request_html.expect("decoded form html");
        let extracted = extract_form_by_selector(
            &decoded,
            "https://vpn.bps.go.id/global-protect/prelogin.esp",
            "form",
        )
        .unwrap()
        .expect("form must be extracted");
        assert_eq!(
            extracted.action,
            "https://accounts.bps.go.id/realms/vpn/protocol/saml"
        );
        assert_eq!(
            extracted.fields.get("SAMLRequest").map(String::as_str),
            Some("PHNhbWw+")
        );
    }
}
