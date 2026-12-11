use crate::error::{AppError, AppResult};
use base64::engine::general_purpose::{STANDARD as BASE64_STD, STANDARD_NO_PAD as BASE64_NO_PAD};
use base64::Engine;
use data_encoding::BASE32_NOPAD;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use totp_rs::{Algorithm, TOTP};
use url::Url;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    pub fn from_label(raw: &str) -> AppResult<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "" | "SHA1" | "SHA-1" => Ok(Self::Sha1),
            "SHA256" | "SHA-256" => Ok(Self::Sha256),
            "SHA512" | "SHA-512" => Ok(Self::Sha512),
            other => Err(AppError::Validation(format!(
                "Algoritma TOTP '{other}' tidak didukung (gunakan SHA1, SHA256, atau SHA512)."
            ))),
        }
    }

    fn to_totp_rs(self) -> Algorithm {
        match self {
            Self::Sha1 => Algorithm::SHA1,
            Self::Sha256 => Algorithm::SHA256,
            Self::Sha512 => Algorithm::SHA512,
        }
    }
}

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct TotpConfig {
    pub secret_base32: String,
    pub issuer: String,
    pub name: String,
    #[zeroize(skip)]
    pub algorithm: TotpAlgorithm,
    #[zeroize(skip)]
    pub digits: u32,
    #[zeroize(skip)]
    pub period: u64,
}

impl TotpConfig {
    pub fn from_manual(
        raw_secret: &str,
        issuer: Option<String>,
        name: Option<String>,
        algorithm: TotpAlgorithm,
        digits: u32,
        period: u64,
    ) -> AppResult<Self> {
        let secret_base32 = normalize_base32_secret(raw_secret)?;
        validate_totp_params(digits, period)?;

        Ok(Self {
            secret_base32,
            issuer: issuer.unwrap_or_default().trim().to_string(),
            name: name.unwrap_or_default().trim().to_string(),
            algorithm,
            digits,
            period,
        })
    }

    pub fn display_label(&self) -> String {
        match (self.issuer.is_empty(), self.name.is_empty()) {
            (false, false) => format!("{} ({})", self.issuer, self.name),
            (false, true) => self.issuer.clone(),
            (true, false) => self.name.clone(),
            (true, true) => "TOTP Manual".to_string(),
        }
    }
}

/// Metadata aman yang dikirim ke UI saat memilih akun hasil scan QR.
/// Tidak pernah menyertakan `secret_base32`.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OtpImportCandidate {
    pub index: usize,
    pub issuer: String,
    pub name: String,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period: u64,
    pub preview_code: String,
    pub remaining_seconds: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TotpPreview {
    pub code: String,
    pub remaining_seconds: u64,
    pub period: u64,
    pub digits: u32,
    pub algorithm: TotpAlgorithm,
    pub label: Option<String>,
}

/// Buffer staging di memori Rust untuk daftar akun hasil decode `otpauth-migration://`.
/// Otomatis di-zeroize saat akun dipilih atau dibatalkan.
#[derive(Debug, ZeroizeOnDrop)]
pub struct PendingOtpImport {
    pub candidates: Vec<TotpConfig>,
}

pub fn validate_totp_params(digits: u32, period: u64) -> AppResult<()> {
    if digits != 6 && digits != 8 {
        return Err(AppError::Validation(
            "Jumlah digit TOTP harus 6 atau 8.".into(),
        ));
    }
    if !(10..=120).contains(&period) {
        return Err(AppError::Validation(
            "Periode TOTP harus berada di antara 10 sampai 120 detik.".into(),
        ));
    }
    Ok(())
}

pub fn normalize_base32_secret(raw: &str) -> AppResult<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();

    if cleaned.is_empty() {
        return Err(AppError::Validation(
            "Secret key Base32 tidak boleh kosong.".into(),
        ));
    }

    let decoded = BASE32_NOPAD.decode(cleaned.as_bytes()).map_err(|_| {
        AppError::Validation(
            "Format Secret Key bukan Base32 yang valid (hanya karakter A-Z dan 2-7).".into(),
        )
    })?;

    if decoded.is_empty() {
        return Err(AppError::Validation(
            "Secret key Base32 terlalu pendek.".into(),
        ));
    }

    Ok(cleaned)
}

pub fn generate_totp_now(config: &TotpConfig) -> AppResult<TotpPreview> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| AppError::Internal(format!("Jam sistem tidak valid: {e}")))?
        .as_secs();
    generate_totp_at(config, now)
}

pub fn generate_totp_at(config: &TotpConfig, unix_secs: u64) -> AppResult<TotpPreview> {
    validate_totp_params(config.digits, config.period)?;
    let secret_bytes = BASE32_NOPAD
        .decode(config.secret_base32.as_bytes())
        .map_err(|_| AppError::Validation("Secret Base32 TOTP rusak.".into()))?;

    // Gunakan new_unchecked agar kompatibel dengan secret 80-bit (10 byte) standar Google Authenticator.
    let totp = TOTP::new_unchecked(
        config.algorithm.to_totp_rs(),
        config.digits as usize,
        1,
        config.period,
        secret_bytes,
    );

    let code = totp.generate(unix_secs);
    let elapsed = unix_secs % config.period;
    let remaining_seconds = config.period - elapsed;
    let label = Some(config.display_label());

    Ok(TotpPreview {
        code,
        remaining_seconds,
        period: config.period,
        digits: config.digits,
        algorithm: config.algorithm,
        label,
    })
}

pub fn parse_otp_input(raw_input: &str) -> AppResult<Vec<TotpConfig>> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation(
            "Input URI atau Secret Key OTP tidak boleh kosong.".into(),
        ));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("otpauth-migration://") {
        parse_google_migration_uri(trimmed)
    } else if lower.starts_with("otpauth://") {
        Ok(vec![parse_otpauth_uri(trimmed)?])
    } else {
        Err(AppError::Validation(
            "Format URI tidak dikenali. Gunakan QR 'otpauth-migration://', 'otpauth://totp/', atau tab Input Manual Base32.".into(),
        ))
    }
}

pub fn parse_otpauth_uri(uri: &str) -> AppResult<TotpConfig> {
    let parsed = Url::parse(uri)
        .map_err(|_| AppError::Validation("URI otpauth:// tidak valid.".into()))?;

    if !parsed.scheme().eq_ignore_ascii_case("otpauth") {
        return Err(AppError::Validation("Skema URI harus 'otpauth://'.".into()));
    }

    let otp_type = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    if otp_type != "totp" {
        return Err(AppError::Validation(format!(
            "Tipe OTP '{otp_type}' tidak didukung; hanya TOTP yang didukung."
        )));
    }

    let raw_label = urlencoding_decode(parsed.path().trim_start_matches('/'));
    let (label_issuer, label_name) = match raw_label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), raw_label.trim().to_string()),
    };

    let mut secret: Option<String> = None;
    let mut query_issuer: Option<String> = None;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut period: u64 = 30;

    for (key, value) in parsed.query_pairs() {
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(value.into_owned()),
            "issuer" => query_issuer = Some(value.into_owned()),
            "algorithm" => algorithm = TotpAlgorithm::from_label(&value)?,
            "digits" => {
                digits = value
                    .parse::<u32>()
                    .map_err(|_| AppError::Validation("Parameter 'digits' tidak valid.".into()))?;
            }
            "period" => {
                period = value
                    .parse::<u64>()
                    .map_err(|_| AppError::Validation("Parameter 'period' tidak valid.".into()))?;
            }
            _ => {}
        }
    }

    let secret_base32 = normalize_base32_secret(
        secret
            .as_deref()
            .ok_or_else(|| AppError::Validation("Parameter 'secret' tidak ditemukan di URI otpauth.".into()))?,
    )?;
    validate_totp_params(digits, period)?;

    let issuer = query_issuer
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(label_issuer)
        .trim()
        .to_string();

    Ok(TotpConfig {
        secret_base32,
        issuer,
        name: label_name,
        algorithm,
        digits,
        period,
    })
}

pub fn parse_google_migration_uri(uri: &str) -> AppResult<Vec<TotpConfig>> {
    let parsed = Url::parse(uri).map_err(|_| {
        AppError::Validation("URI Google Authenticator 'otpauth-migration://' tidak valid.".into())
    })?;

    if !parsed.scheme().eq_ignore_ascii_case("otpauth-migration") {
        return Err(AppError::Validation(
            "Skema URI harus 'otpauth-migration://'.".into(),
        ));
    }

    let data_param = parsed
        .query_pairs()
        .find(|(k, _)| k == "data")
        .map(|(_, v)| v.into_owned())
        .ok_or_else(|| {
            AppError::Validation(
                "Parameter 'data' tidak ditemukan pada QR Export Google Authenticator.".into(),
            )
        })?;

    // Beberapa QR reader mengganti '+' dengan spasi pada query string.
    let normalized_b64: String = data_param
        .trim()
        .chars()
        .map(|c| if c == ' ' { '+' } else { c })
        .filter(|c| !c.is_whitespace())
        .collect();

    let raw_bytes = BASE64_STD
        .decode(&normalized_b64)
        .or_else(|_| BASE64_NO_PAD.decode(normalized_b64.trim_end_matches('=')))
        .map_err(|_| {
            AppError::Validation(
                "Payload Base64 pada QR Google Authenticator tidak valid atau terpotong.".into(),
            )
        })?;

    let accounts = decode_migration_payload(&raw_bytes)?;
    if accounts.is_empty() {
        return Err(AppError::Validation(
            "Tidak ada akun TOTP yang ditemukan di dalam QR Export Google Authenticator.".into(),
        ));
    }

    Ok(accounts)
}

fn urlencoding_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// --- Lightweight Protobuf Wire Decoder untuk Google Authenticator MigrationPayload ---

fn read_varint(buf: &[u8], pos: &mut usize) -> AppResult<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let byte = buf[*pos];
        *pos += 1;
        result |= u64::from(byte & 0x7F)
            .checked_shl(shift)
            .ok_or_else(|| AppError::Validation("Varint Protobuf overflow.".into()))?;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(AppError::Validation("Varint Protobuf terlalu panjang.".into()));
        }
    }
    Err(AppError::Validation(
        "Payload Protobuf terpotong saat membaca varint.".into(),
    ))
}

fn read_length_delimited<'a>(buf: &'a [u8], pos: &mut usize) -> AppResult<&'a [u8]> {
    let len = read_varint(buf, pos)? as usize;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| AppError::Validation("Panjang field Protobuf tidak valid.".into()))?;
    if end > buf.len() {
        return Err(AppError::Validation(
            "Payload Protobuf terpotong pada field length-delimited.".into(),
        ));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn skip_field(buf: &[u8], pos: &mut usize, wire_type: u64) -> AppResult<()> {
    match wire_type {
        0 => {
            let _ = read_varint(buf, pos)?;
            Ok(())
        }
        1 => {
            if *pos + 8 > buf.len() {
                return Err(AppError::Validation("Payload Protobuf 64-bit terpotong.".into()));
            }
            *pos += 8;
            Ok(())
        }
        2 => {
            let _ = read_length_delimited(buf, pos)?;
            Ok(())
        }
        5 => {
            if *pos + 4 > buf.len() {
                return Err(AppError::Validation("Payload Protobuf 32-bit terpotong.".into()));
            }
            *pos += 4;
            Ok(())
        }
        other => Err(AppError::Validation(format!(
            "Wire type Protobuf tidak dikenal ({other})."
        ))),
    }
}

fn decode_migration_payload(buf: &[u8]) -> AppResult<Vec<TotpConfig>> {
    let mut pos = 0usize;
    let mut results = Vec::new();

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        if field_number == 1 && wire_type == 2 {
            let msg_bytes = read_length_delimited(buf, &mut pos)?;
            if let Some(cfg) = decode_otp_parameters(msg_bytes)? {
                results.push(cfg);
            }
        } else {
            skip_field(buf, &mut pos, wire_type)?;
        }
    }

    Ok(results)
}

fn decode_otp_parameters(buf: &[u8]) -> AppResult<Option<TotpConfig>> {
    let mut pos = 0usize;
    let mut secret_bytes: Vec<u8> = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u32 = 6;
    let mut otp_type: u64 = 2; // default TOTP

    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_number = tag >> 3;
        let wire_type = tag & 0x07;

        match (field_number, wire_type) {
            (1, 2) => {
                secret_bytes = read_length_delimited(buf, &mut pos)?.to_vec();
            }
            (2, 2) => {
                let raw = read_length_delimited(buf, &mut pos)?;
                name = String::from_utf8_lossy(raw).trim().to_string();
            }
            (3, 2) => {
                let raw = read_length_delimited(buf, &mut pos)?;
                issuer = String::from_utf8_lossy(raw).trim().to_string();
            }
            (4, 0) => {
                algorithm = match read_varint(buf, &mut pos)? {
                    0 | 1 => TotpAlgorithm::Sha1,
                    2 => TotpAlgorithm::Sha256,
                    3 => TotpAlgorithm::Sha512,
                    _ => TotpAlgorithm::Sha1,
                };
            }
            (5, 0) => {
                digits = match read_varint(buf, &mut pos)? {
                    2 => 8,
                    _ => 6,
                };
            }
            (6, 0) => {
                otp_type = read_varint(buf, &mut pos)?;
            }
            _ => {
                skip_field(buf, &mut pos, wire_type)?;
            }
        }
    }

    // Field 6: 1 = HOTP (lewati), 0/2 = TOTP
    if otp_type == 1 || secret_bytes.is_empty() {
        secret_bytes.zeroize();
        return Ok(None);
    }

    let secret_base32 = BASE32_NOPAD.encode(&secret_bytes);
    secret_bytes.zeroize();

    Ok(Some(TotpConfig {
        secret_base32,
        issuer,
        name,
        algorithm,
        digits,
        period: 30,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    fn encode_ld(field_num: u64, bytes: &[u8], out: &mut Vec<u8>) {
        encode_varint((field_num << 3) | 2, out);
        encode_varint(bytes.len() as u64, out);
        out.extend_from_slice(bytes);
    }

    fn encode_enum(field_num: u64, val: u64, out: &mut Vec<u8>) {
        encode_varint(field_num << 3, out);
        encode_varint(val, out);
    }

    #[test]
    fn rfc6238_sha1_test_vector_matches_spec() {
        // RFC 6238 Appendix B: secret ASCII "12345678901234567890" -> Base32 "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        // At t = 59s, SHA1 8-digit TOTP = 94287082 (6-digit = 287082)
        let cfg = TotpConfig::from_manual(
            "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
            Some("RFC".into()),
            Some("test".into()),
            TotpAlgorithm::Sha1,
            8,
            30,
        )
        .expect("valid rfc secret");

        let preview = generate_totp_at(&cfg, 59).expect("generate totp");
        assert_eq!(preview.code, "94287082");
        assert_eq!(preview.remaining_seconds, 1);
    }

    #[test]
    fn parses_standard_otpauth_totp_uri() {
        let uri = "otpauth://totp/SSO%20BPS:pegawai@bps.go.id?secret=JBSWY3DPEHPK3PXP&issuer=SSO%20BPS&algorithm=SHA256&digits=6&period=30";
        let cfg = parse_otpauth_uri(uri).expect("parse otpauth");

        assert_eq!(cfg.issuer, "SSO BPS");
        assert_eq!(cfg.name, "pegawai@bps.go.id");
        assert_eq!(cfg.secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(cfg.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(cfg.digits, 6);
        assert_eq!(cfg.period, 30);
    }

    #[test]
    fn decodes_google_authenticator_multi_account_migration_protobuf() {
        // Bangun MigrationPayload berisi 2 akun TOTP + 1 akun HOTP (yang harus dilewati)
        let mut otp1 = Vec::new();
        encode_ld(1, b"Hello!\xde\xad\xbe\xef", &mut otp1); // JBSWY3DPEHPK3PXP
        encode_ld(2, b"pegawai@bps.go.id", &mut otp1);
        encode_ld(3, b"SSO BPS", &mut otp1);
        encode_enum(4, 1, &mut otp1); // SHA1
        encode_enum(5, 1, &mut otp1); // 6 digits
        encode_enum(6, 2, &mut otp1); // TOTP

        let mut otp2 = Vec::new();
        encode_ld(1, b"12345678901234567890", &mut otp2);
        encode_ld(2, b"admin@example.com", &mut otp2);
        encode_ld(3, b"GitHub", &mut otp2);
        encode_enum(4, 2, &mut otp2); // SHA256
        encode_enum(5, 2, &mut otp2); // 8 digits
        encode_enum(6, 2, &mut otp2); // TOTP

        let mut hotp = Vec::new();
        encode_ld(1, b"hotpsecret", &mut hotp);
        encode_ld(2, b"legacy", &mut hotp);
        encode_enum(6, 1, &mut hotp); // HOTP -> skipped

        let mut payload = Vec::new();
        encode_ld(1, &otp1, &mut payload);
        encode_ld(1, &otp2, &mut payload);
        encode_ld(1, &hotp, &mut payload);
        encode_enum(2, 1, &mut payload); // version = 1

        let b64 = BASE64_STD.encode(&payload);
        let uri = format!(
            "otpauth-migration://offline?data={}",
            b64.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
        );

        let accounts = parse_otp_input(&uri).expect("decode migration uri");
        assert_eq!(accounts.len(), 2);

        assert_eq!(accounts[0].issuer, "SSO BPS");
        assert_eq!(accounts[0].name, "pegawai@bps.go.id");
        assert_eq!(accounts[0].secret_base32, "JBSWY3DPEHPK3PXP");
        assert_eq!(accounts[0].algorithm, TotpAlgorithm::Sha1);
        assert_eq!(accounts[0].digits, 6);

        assert_eq!(accounts[1].issuer, "GitHub");
        assert_eq!(accounts[1].algorithm, TotpAlgorithm::Sha256);
        assert_eq!(accounts[1].digits, 8);
    }

    #[test]
    fn normalizes_and_rejects_invalid_base32_secret() {
        let normalized = normalize_base32_secret("jbsw y3dp-ehpk 3pxp====").expect("valid");
        assert_eq!(normalized, "JBSWY3DPEHPK3PXP");

        let err = normalize_base32_secret("INVALID!@#0189").expect_err("invalid base32");
        assert_eq!(err.code(), "VALIDATION_ERROR");
    }
}
