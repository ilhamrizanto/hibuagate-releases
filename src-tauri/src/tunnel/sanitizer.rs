use chrono::Utc;
use regex::Regex;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::LazyLock;

const REDACTED: &str = "[REDACTED]";

static KEY_VALUE_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(authcookie|svpncookie|prelogin-cookie|prelogin_cookie|samlresponse|password|passwd|totp_secret|totpsecret|secret|client_secret|access_token|refresh_token|id_token)\s*=\s*([^\s&;,<>]+)",
    )
    .expect("valid key-value secret regex")
});

static JSON_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)"(authcookie|svpncookie|prelogin-cookie|prelogin_cookie|samlresponse|password|passwd|totp_secret|totpSecret|secret|access_token|refresh_token)"\s*:\s*"([^"]*)""#,
    )
    .expect("valid json secret regex")
});

static XML_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)<(authcookie|prelogin-cookie|saml-request|password|secret)>([^<]+)</(authcookie|prelogin-cookie|saml-request|password|secret)>",
    )
    .expect("valid xml secret regex")
});

static HTTP_HEADER_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^(authorization|cookie|set-cookie|x-api-key)\s*:\s*(.+)$")
        .expect("valid http header secret regex")
});

static OTPAUTH_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)otpauth(?:-migration)?://[^\s'<>]+").expect("valid otpauth uri regex")
});

/// Menyaring seluruh token, cookie, SAMLResponse, password, dan URI OTP sebelum ditulis ke log.
pub fn sanitize_line(input: &str) -> String {
    let step1 = OTPAUTH_URI_RE.replace_all(input, "otpauth://[REDACTED]");
    let step2 = HTTP_HEADER_SECRET_RE.replace_all(&step1, |caps: &regex::Captures<'_>| {
        format!("{}: {}", &caps[1], REDACTED)
    });
    let step3 = XML_SECRET_RE.replace_all(&step2, |caps: &regex::Captures<'_>| {
        format!("<{0}>{1}</{0}>", &caps[1], REDACTED)
    });
    let step4 = JSON_SECRET_RE.replace_all(&step3, |caps: &regex::Captures<'_>| {
        format!(r#""{}": "{}""#, &caps[1], REDACTED)
    });
    let step5 = KEY_VALUE_SECRET_RE.replace_all(&step4, |caps: &regex::Captures<'_>| {
        format!("{}={}", &caps[1], REDACTED)
    });

    step5.into_owned()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Info,
    Warn,
    Error,
    Debug,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LogEntry {
    pub timestamp: String,
    pub level: LogLevel,
    pub source: String,
    pub message: String,
}

#[derive(Debug)]
pub struct LogBuffer {
    max_entries: usize,
    entries: VecDeque<LogEntry>,
}

impl LogBuffer {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(10),
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, level: LogLevel, source: impl Into<String>, raw_message: &str) {
        if self.entries.len() >= self.max_entries {
            self.entries.pop_front();
        }
        self.entries.push_back(LogEntry {
            timestamp: Utc::now().to_rfc3339(),
            level,
            source: source.into(),
            message: sanitize_line(raw_message),
        });
    }

    pub fn entries(&self) -> Vec<LogEntry> {
        self.entries.iter().cloned().collect()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_cookies_tokens_and_passwords_in_kv_format() {
        let raw = "POST /ssl-vpn/login.esp authcookie=abc123XYZ&user=pegawai&password=SuperSecret!23&SVPNCOOKIE=forti999";
        let clean = sanitize_line(raw);

        assert!(!clean.contains("abc123XYZ"));
        assert!(!clean.contains("SuperSecret!23"));
        assert!(!clean.contains("forti999"));
        assert!(clean.contains("authcookie=[REDACTED]"));
        assert!(clean.contains("password=[REDACTED]"));
        assert!(clean.contains("SVPNCOOKIE=[REDACTED]"));
        assert!(clean.contains("user=pegawai"));
    }

    #[test]
    fn redacts_http_headers_and_xml_tags() {
        let raw = "Authorization: Bearer eyJhbGciOi\nCookie: SVPNCOOKIE=secretval\n<prelogin-cookie>gp-cookie-999</prelogin-cookie>";
        let clean = sanitize_line(raw);

        assert!(!clean.contains("eyJhbGciOi"));
        assert!(!clean.contains("secretval"));
        assert!(!clean.contains("gp-cookie-999"));
        assert!(clean.contains("Authorization: [REDACTED]"));
        assert!(clean.contains("Cookie: [REDACTED]"));
        assert!(clean.contains("<prelogin-cookie>[REDACTED]</prelogin-cookie>"));
    }

    #[test]
    fn redacts_json_and_otpauth_uris() {
        let raw = r#"{"password":"MyPass123","totpSecret":"JBSWY3DPEHPK3PXP"} uri=otpauth-migration://offline?data=Cg8K..."#;
        let clean = sanitize_line(raw);

        assert!(!clean.contains("MyPass123"));
        assert!(!clean.contains("JBSWY3DPEHPK3PXP"));
        assert!(!clean.contains("Cg8K"));
        assert!(clean.contains(r#""password": "[REDACTED]""#));
        assert!(clean.contains(r#""totpSecret": "[REDACTED]""#));
        assert!(clean.contains("otpauth://[REDACTED]"));
    }

    #[test]
    fn log_buffer_sanitizes_on_insert_and_enforces_capacity() {
        let mut buf = LogBuffer::new(10);
        for i in 0..15 {
            buf.push(
                LogLevel::Info,
                "openconnect",
                &format!("line {i} SAMLResponse=PHNhbWxwOlJlc3BvbnNl"),
            );
        }

        let entries = buf.entries();
        assert_eq!(entries.len(), 10);
        assert!(entries[0].message.contains("line 5"));
        assert!(entries
            .iter()
            .all(|e| !e.message.contains("PHNhbWxwOlJlc3BvbnNl")
                && e.message.contains("SAMLResponse=[REDACTED]")));
    }
}
