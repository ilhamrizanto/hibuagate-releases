use crate::auth::totp::{generate_totp_now, TotpConfig};
use crate::error::{AppError, AppResult};
use reqwest::Client;
use scraper::{Html, Selector};
use std::collections::HashMap;
use std::time::Duration;
use url::Url;

#[derive(Debug, Clone)]
pub struct ParsedForm {
    pub action: String,
    pub fields: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct SamlAssertion {
    pub acs_url: String,
    pub saml_response: String,
    pub relay_state: Option<String>,
}

fn resolve_action_url(base_url: &str, raw_action: &str) -> AppResult<String> {
    let trimmed = raw_action.trim();
    if trimmed.is_empty() {
        return Ok(base_url.to_string());
    }
    let base = Url::parse(base_url)
        .map_err(|e| AppError::AuthFailed(format!("URL dasar SSO tidak valid: {e}")))?;
    base.join(trimmed)
        .map(|u| u.to_string())
        .map_err(|e| AppError::AuthFailed(format!("URL action form SSO tidak valid: {e}")))
}

pub fn extract_form_by_selector(
    html: &str,
    base_url: &str,
    selector_str: &str,
) -> AppResult<Option<ParsedForm>> {
    let doc = Html::parse_document(html);
    let form_sel = Selector::parse(selector_str)
        .map_err(|_| AppError::Internal("Selector form HTML tidak valid.".into()))?;
    let input_sel = Selector::parse("input")
        .map_err(|_| AppError::Internal("Selector input HTML tidak valid.".into()))?;

    let Some(form) = doc.select(&form_sel).next() else {
        return Ok(None);
    };

    let raw_action = form.value().attr("action").unwrap_or("");
    let action = resolve_action_url(base_url, raw_action)?;
    let mut fields = HashMap::new();

    for input in form.select(&input_sel) {
        if let Some(name) = input.value().attr("name") {
            let input_type = input
                .value()
                .attr("type")
                .unwrap_or("text")
                .to_ascii_lowercase();
            if input_type == "hidden" || input_type == "text" {
                let value = input.value().attr("value").unwrap_or("").to_string();
                fields.insert(name.to_string(), value);
            }
        }
    }

    Ok(Some(ParsedForm { action, fields }))
}

pub fn extract_saml_assertion(html: &str, base_url: &str) -> AppResult<Option<SamlAssertion>> {
    let doc = Html::parse_document(html);
    let form_sel = Selector::parse("form")
        .map_err(|_| AppError::Internal("Selector form tidak valid.".into()))?;
    let input_sel = Selector::parse("input")
        .map_err(|_| AppError::Internal("Selector input tidak valid.".into()))?;

    for form in doc.select(&form_sel) {
        let mut saml_response: Option<String> = None;
        let mut relay_state: Option<String> = None;

        for input in form.select(&input_sel) {
            let name = input.value().attr("name").unwrap_or("");
            let value = input.value().attr("value").unwrap_or("");
            if name == "SAMLResponse" && !value.is_empty() {
                saml_response = Some(value.to_string());
            } else if name == "RelayState" {
                relay_state = Some(value.to_string());
            }
        }

        if let Some(saml) = saml_response {
            let raw_action = form.value().attr("action").unwrap_or("");
            let acs_url = resolve_action_url(base_url, raw_action)?;
            return Ok(Some(SamlAssertion {
                acs_url,
                saml_response: saml,
                relay_state,
            }));
        }
    }

    Ok(None)
}

pub fn detect_otp_form(html: &str, base_url: &str) -> AppResult<Option<(ParsedForm, String)>> {
    if let Some(form) = extract_form_by_selector(html, base_url, "form#kc-otp-login-form")? {
        let field_name = if form.fields.contains_key("totp") {
            "totp".to_string()
        } else {
            "otp".to_string()
        };
        return Ok(Some((form, field_name)));
    }

    let doc = Html::parse_document(html);
    let form_sel = Selector::parse("form").unwrap();
    let input_sel = Selector::parse("input").unwrap();

    for form in doc.select(&form_sel) {
        for input in form.select(&input_sel) {
            let name = input.value().attr("name").unwrap_or("");
            if name.eq_ignore_ascii_case("otp") || name.eq_ignore_ascii_case("totp") {
                let raw_action = form.value().attr("action").unwrap_or("");
                let action = resolve_action_url(base_url, raw_action)?;
                let mut fields = HashMap::new();
                for inp in form.select(&input_sel) {
                    if let Some(n) = inp.value().attr("name") {
                        if inp.value().attr("type").unwrap_or("").eq_ignore_ascii_case("hidden") {
                            fields.insert(
                                n.to_string(),
                                inp.value().attr("value").unwrap_or("").to_string(),
                            );
                        }
                    }
                }
                return Ok(Some((ParsedForm { action, fields }, name.to_string())));
            }
        }
    }

    Ok(None)
}

pub fn detect_keycloak_error(html: &str) -> Option<String> {
    let doc = Html::parse_document(html);
    for selector_str in [
        "#input-error",
        ".kc-feedback-text",
        ".alert-error .pf-c-alert__title",
        ".alert-error",
    ] {
        if let Ok(sel) = Selector::parse(selector_str) {
            if let Some(node) = doc.select(&sel).next() {
                let text: String = node
                    .text()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !text.is_empty() {
                    return Some(text);
                }
            }
        }
    }
    None
}

/// Menjalankan alur login Keycloak headless (Username/Password + Auto-OTP RFC 6238).
pub async fn run_headless_keycloak_saml(
    client: &Client,
    initial_html: &str,
    initial_url: &str,
    username: &str,
    password: &str,
    totp_config: Option<&TotpConfig>,
) -> AppResult<SamlAssertion> {
    if let Some(assertion) = extract_saml_assertion(initial_html, initial_url)? {
        return Ok(assertion);
    }

    let login_form = extract_form_by_selector(initial_html, initial_url, "form#kc-form-login")?
        .or(extract_form_by_selector(initial_html, initial_url, "form")?)
        .ok_or_else(|| {
            AppError::InteractiveRequired(
                "Form login Keycloak tidak ditemukan pada halaman SSO. Gunakan WebView SSO.".into(),
            )
        })?;

    let mut form_payload = login_form.fields;
    form_payload.insert("username".to_string(), username.to_string());
    form_payload.insert("password".to_string(), password.to_string());
    form_payload
        .entry("credentialId".to_string())
        .or_insert_with(String::new);

    let resp = client
        .post(&login_form.action)
        .form(&form_payload)
        .send()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal mengirim kredensial ke Keycloak: {e}")))?;

    let after_login_url = resp.url().to_string();
    let after_login_html = resp
        .text()
        .await
        .map_err(|e| AppError::AuthFailed(format!("Gagal membaca respons login Keycloak: {e}")))?;

    if let Some(assertion) = extract_saml_assertion(&after_login_html, &after_login_url)? {
        return Ok(assertion);
    }

    if let Some((otp_form, otp_field_name)) = detect_otp_form(&after_login_html, &after_login_url)? {
        let cfg = totp_config.ok_or_else(|| {
            AppError::InteractiveRequired(
                "Akun SSO memerlukan kode OTP, tetapi profil ini belum memiliki konfigurasi TOTP. Atur OTP di halaman Profil atau gunakan WebView SSO.".into(),
            )
        })?;

        // Hindari clock skew: jika sisa waktu jendela TOTP < 3 detik, tunggu hingga jendela baru.
        let mut preview = generate_totp_now(cfg)?;
        if preview.remaining_seconds < 3 {
            tokio::time::sleep(Duration::from_secs(preview.remaining_seconds + 1)).await;
            preview = generate_totp_now(cfg)?;
        }

        let mut otp_payload = otp_form.fields;
        otp_payload.insert(otp_field_name, preview.code);

        let otp_resp = client
            .post(&otp_form.action)
            .form(&otp_payload)
            .send()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal mengirim kode OTP ke Keycloak: {e}")))?;

        let after_otp_url = otp_resp.url().to_string();
        let after_otp_html = otp_resp
            .text()
            .await
            .map_err(|e| AppError::AuthFailed(format!("Gagal membaca respons OTP Keycloak: {e}")))?;

        if let Some(assertion) = extract_saml_assertion(&after_otp_html, &after_otp_url)? {
            return Ok(assertion);
        }

        if let Some(kc_err) = detect_keycloak_error(&after_otp_html) {
            return Err(AppError::InteractiveRequired(format!(
                "Verifikasi OTP ditolak oleh Keycloak ({kc_err}). Periksa sinkronisasi jam atau lanjutkan lewat WebView SSO."
            )));
        }

        return Err(AppError::InteractiveRequired(
            "Respons setelah submit OTP tidak berisi SAMLResponse. Gunakan WebView SSO.".into(),
        ));
    }

    if let Some(kc_err) = detect_keycloak_error(&after_login_html) {
        return Err(AppError::AuthFailed(format!(
            "Login ditolak oleh Keycloak: {kc_err}"
        )));
    }

    Err(AppError::InteractiveRequired(
        "IdP meminta verifikasi tambahan (CAPTCHA atau perubahan form). Lanjutkan lewat WebView SSO.".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_keycloak_login_form_and_hidden_inputs() {
        let html = r#"
            <html><body>
                <form id="kc-form-login" action="/auth/realms/bps/login-actions/authenticate?session_code=xyz" method="post">
                    <input type="hidden" name="credentialId" value="" />
                    <input type="text" name="username" />
                    <input type="password" name="password" />
                </form>
            </body></html>
        "#;

        let form = extract_form_by_selector(html, "https://sso.bps.go.id/auth/login", "form#kc-form-login")
            .unwrap()
            .expect("login form must exist");

        assert_eq!(
            form.action,
            "https://sso.bps.go.id/auth/realms/bps/login-actions/authenticate?session_code=xyz"
        );
        assert!(form.fields.contains_key("credentialId"));
    }

    #[test]
    fn detects_keycloak_otp_form_and_extracts_saml_response() {
        let otp_html = r#"
            <html><body>
                <form id="kc-otp-login-form" action="https://sso.bps.go.id/auth/otp" method="post">
                    <input type="hidden" name="selectedCredentialId" value="cred-1" />
                    <input type="text" name="otp" />
                </form>
            </body></html>
        "#;

        let (otp_form, field_name) = detect_otp_form(otp_html, "https://sso.bps.go.id")
            .unwrap()
            .expect("otp form must be detected");
        assert_eq!(field_name, "otp");
        assert_eq!(otp_form.action, "https://sso.bps.go.id/auth/otp");
        assert_eq!(
            otp_form.fields.get("selectedCredentialId").map(String::as_str),
            Some("cred-1")
        );

        let saml_html = r#"
            <html><body>
                <form action="/remote/saml/login" method="post">
                    <input type="hidden" name="SAMLResponse" value="PHNhbWxwOlJlc3BvbnNlLz4=" />
                    <input type="hidden" name="RelayState" value="relay-123" />
                </form>
            </body></html>
        "#;

        let assertion = extract_saml_assertion(saml_html, "https://akses.bps.go.id/remote/saml/start")
            .unwrap()
            .expect("SAML assertion must be extracted");
        assert_eq!(assertion.acs_url, "https://akses.bps.go.id/remote/saml/login");
        assert_eq!(assertion.saml_response, "PHNhbWxwOlJlc3BvbnNlLz4=");
        assert_eq!(assertion.relay_state.as_deref(), Some("relay-123"));
    }

    #[test]
    fn detects_keycloak_error_banner() {
        let html = r#"<div class="alert-error"><span class="kc-feedback-text">Invalid username or password.</span></div>"#;
        assert_eq!(
            detect_keycloak_error(html).as_deref(),
            Some("Invalid username or password.")
        );
    }
}
