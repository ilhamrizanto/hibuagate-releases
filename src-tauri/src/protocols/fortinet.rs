use crate::auth::keycloak::run_headless_keycloak_saml;
use crate::auth::totp::TotpConfig;
use crate::error::{AppError, AppResult};
use crate::profiles::{ProtocolKind, VpnProfile};
use crate::protocols::{build_http_client, TunnelAuthTicket};
use reqwest::header::SET_COOKIE;
use std::collections::HashMap;
use url::Url;

pub fn saml_start_url(profile: &VpnProfile) -> String {
    format!(
        "https://{}:{}/remote/saml/start?redirect=1",
        profile.host, profile.port
    )
}

pub fn extract_svpncookie_from_headers(headers: &reqwest::header::HeaderMap) -> Option<String> {
    for value in headers.get_all(SET_COOKIE) {
        if let Ok(raw) = value.to_str() {
            for part in raw.split(';') {
                let trimmed = part.trim();
                if let Some(val) = trimmed.strip_prefix("SVPNCOOKIE=") {
                    if !val.is_empty() && val != "null" {
                        return Some(val.to_string());
                    }
                }
            }
        }
    }
    None
}

pub fn build_fortinet_ticket(profile: &VpnProfile, svpn_cookie: String) -> TunnelAuthTicket {
    let mut extra_args = vec![
        "--protocol=fortinet".to_string(),
        "--interface=HibuaGate".to_string(),
        "--cookie-on-stdin".to_string(),
    ];
    if profile.allow_insecure_tls {
        extra_args.push("--no-cert-check".to_string());
    }

    // OpenConnect v9.x --protocol=fortinet mengharapkan format "SVPNCOOKIE=<nilai>" di stdin.
    let formatted_cookie = if svpn_cookie.starts_with("SVPNCOOKIE=") {
        svpn_cookie
    } else {
        format!("SVPNCOOKIE={svpn_cookie}")
    };

    TunnelAuthTicket {
        protocol: ProtocolKind::Fortinet,
        gateway_endpoint: format!("https://{}:{}", profile.host, profile.port),
        stdin_cookie: formatted_cookie,
        extra_args,
        gp_authcookie: None,
        gp_user: None,
        gp_portal: None,
    }
}

/// Menukar `?id=...` hasil callback SAML Fortinet menjadi `SVPNCOOKIE`.
///
/// Endpoint penukaran yang benar adalah `/remote/saml/auth_id` (diverifikasi terhadap gateway:
/// id tidak valid dijawab 400 + penghapusan cookie, sedangkan `/remote/saml/login_id` hanya
/// halaman sisi browser dan menjawab 403 untuk klien non-browser).
pub async fn exchange_auth_id(profile: &VpnProfile, auth_id: &str) -> AppResult<TunnelAuthTicket> {
    let client = build_http_client(profile.allow_insecure_tls)?;
    let url = format!(
        "https://{}:{}/remote/saml/auth_id?id={}",
        profile.host,
        profile.port,
        auth_id.trim()
    );

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal menukar Fortinet auth_id: {e}")))?;

    let status = resp.status();
    if let Some(cookie) = extract_svpncookie_from_headers(resp.headers()) {
        return Ok(build_fortinet_ticket(profile, cookie));
    }

    Err(AppError::AuthFailed(format!(
        "Gateway Fortinet menjawab HTTP {} tanpa SVPNCOOKIE saat penukaran auth_id. \
         ID mungkin sudah kedaluwarsa atau terpakai; ulangi proses login.",
        status.as_u16()
    )))
}

fn extract_fortinet_auth_id_from_html(html: &str) -> Option<String> {
    for marker in [
        "127.0.0.1:8020/?id=",
        "127.0.0.1/?id=",
        "localhost:8020/?id=",
        "auth_id?id=",
        "login_id?id=",
    ] {
        if let Some(idx) = html.find(marker) {
            let rest = &html[idx + marker.len()..];
            let id: String = rest
                .chars()
                .take_while(|c| !matches!(c, '"' | '\'' | '&' | '<' | ' ' | '\r' | '\n' | ';'))
                .collect();
            if !id.is_empty() {
                return Some(id);
            }
        }
    }
    None
}

fn extract_js_redirect_url(html: &str) -> Option<String> {
    for marker in [
        "window.location='",
        "window.location=\"",
        "window.location.href='",
        "window.location.href=\"",
        "window.location.replace('",
        "window.location.replace(\"",
    ] {
        if let Some(idx) = html.find(marker) {
            let quote = marker.chars().last()?;
            let rest = &html[idx + marker.len()..];
            if let Some(end) = rest.find(quote) {
                let candidate = rest[..end].trim();
                if candidate.starts_with("https://") || candidate.starts_with("http://") {
                    return Some(candidate.to_string());
                }
            }
        }
    }
    None
}

/// Alur Headless SAML Keycloak -> ACS Fortinet -> SVPNCOOKIE.
pub async fn authenticate_headless(
    profile: &VpnProfile,
    username: &str,
    password: &str,
    totp_config: Option<&TotpConfig>,
) -> AppResult<TunnelAuthTicket> {
    let client = build_http_client(profile.allow_insecure_tls)?;
    let start = saml_start_url(profile);

    let init_resp = client
        .get(&start)
        .send()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal menghubungi gateway Fortinet: {e}")))?;

    let mut init_url = init_resp.url().to_string();
    let mut init_html = init_resp
        .text()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal membaca halaman awal SAML Fortinet: {e}")))?;

    if let Some(idp_url) = extract_js_redirect_url(&init_html) {
        let idp_resp = client
            .get(&idp_url)
            .send()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membuka halaman IdP Keycloak: {e}")))?;
        init_url = idp_resp.url().to_string();
        init_html = idp_resp
            .text()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membaca halaman login Keycloak: {e}")))?;
    }

    let assertion =
        run_headless_keycloak_saml(&client, &init_html, &init_url, username, password, totp_config)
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
        .map_err(|e| AppError::AuthFailed(format!("Gagal mengirim SAMLResponse ke Fortinet ACS: {e}")))?;

    if let Some(cookie) = extract_svpncookie_from_headers(acs_resp.headers()) {
        return Ok(build_fortinet_ticket(profile, cookie));
    }

    let final_url = acs_resp.url().clone();
    if let Some((_, id)) = final_url.query_pairs().find(|(k, _)| k == "id") {
        return exchange_auth_id(profile, &id).await;
    }

    // Beberapa gateway Fortinet mengembalikan halaman HTML berisi redirect ke 127.0.0.1:8020/?id=...
    // atau /remote/saml/login_id?id=... / /remote/saml/auth_id?id=...
    let body = acs_resp.text().await.unwrap_or_default();
    if let Some(id) = extract_fortinet_auth_id_from_html(&body) {
        return exchange_auth_id(profile, &id).await;
    }

    if let Ok(parsed) = Url::parse(final_url.as_str()) {
        if parsed.path().contains("/remote/login") {
            return Err(AppError::InteractiveRequired(
                "Fortinet mengalihkan kembali ke halaman login. Lanjutkan lewat WebView SSO.".into(),
            ));
        }
    }

    Err(AppError::InteractiveRequired(
        "Tidak dapat mengekstrak SVPNCOOKIE dari respons Fortinet ACS. Gunakan WebView SSO.".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::header::{HeaderMap, HeaderValue};

    #[test]
    fn extracts_svpncookie_from_set_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.append(
            SET_COOKIE,
            HeaderValue::from_static("SVPNCOOKIE=forti-session-token-123; path=/; secure; httponly"),
        );

        let cookie = extract_svpncookie_from_headers(&headers);
        assert_eq!(cookie.as_deref(), Some("forti-session-token-123"));
    }
}
