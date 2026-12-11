use crate::error::{AppError, AppResult};
use ipnet::Ipv4Net;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BypassRuleKind {
    Domain,
    WildcardProvider,
    Cidr,
}

#[derive(Debug, Default)]
pub struct ProviderCidrCache {
    entries: HashMap<String, (Instant, Vec<Ipv4Net>)>,
}

impl ProviderCidrCache {
    const TTL: Duration = Duration::from_secs(6 * 3600);

    pub fn get(&self, key: &str) -> Option<Vec<Ipv4Net>> {
        self.entries.get(key).and_then(|(ts, list)| {
            if ts.elapsed() < Self::TTL {
                Some(list.clone())
            } else {
                None
            }
        })
    }

    pub fn insert(&mut self, key: String, cidrs: Vec<Ipv4Net>) {
        self.entries.insert(key, (Instant::now(), cidrs));
    }
}

/// Menormalisasi input pengguna (URL, domain, wildcard, IP tunggal, atau CIDR) menjadi aturan bersih.
pub fn classify_and_normalize_rule(raw: &str) -> AppResult<(BypassRuleKind, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AppError::Validation(
            "Target bypass tidak boleh kosong.".into(),
        ));
    }

    // 1. Cek IPv4 CIDR (misal 192.168.1.0/24)
    if let Ok(net) = trimmed.parse::<Ipv4Net>() {
        return Ok((BypassRuleKind::Cidr, net.trunc().to_string()));
    }

    // 2. Cek IPv4 tunggal (misal 1.1.1.1 -> 1.1.1.1/32)
    if let Ok(ip) = trimmed.parse::<Ipv4Addr>() {
        let net = Ipv4Net::new(ip, 32).expect("valid /32");
        return Ok((BypassRuleKind::Cidr, net.to_string()));
    }

    // 3. Cek wildcard provider (*.google.com, *.youtube.com, *.cloudflare.com, *.github.com)
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("*.") {
        let base = lower.trim_start_matches("*.").trim_end_matches('/');
        if base.is_empty() || !base.contains('.') || base.contains(char::is_whitespace) {
            return Err(AppError::Validation(
                "Format wildcard tidak valid (contoh: *.google.com atau *.cloudflare.com).".into(),
            ));
        }
        return Ok((BypassRuleKind::WildcardProvider, format!("*.{base}")));
    }

    // 4. Normalisasi URL (jika user menempel https://rs-ny.rustdesk.com/path -> rs-ny.rustdesk.com)
    let domain = if lower.starts_with("http://") || lower.starts_with("https://") {
        let parsed = url::Url::parse(trimmed).map_err(|_| {
            AppError::Validation("URL domain bypass tidak valid.".into())
        })?;
        parsed
            .host_str()
            .ok_or_else(|| AppError::Validation("Domain tidak ditemukan pada URL.".into()))?
            .to_ascii_lowercase()
    } else {
        lower
            .split('/')
            .next()
            .unwrap_or("")
            .split(':')
            .next()
            .unwrap_or("")
            .trim()
            .to_string()
    };

    if domain.is_empty() || !domain.contains('.') || domain.contains(char::is_whitespace) {
        return Err(AppError::Validation(
            "Masukkan domain valid (misal d21.team), wildcard (*.google.com), atau IP/CIDR (192.168.1.0/24).".into(),
        ));
    }

    Ok((BypassRuleKind::Domain, domain))
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Answer")]
    answer: Option<Vec<DohAnswer>>,
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    record_type: u16,
    data: String,
}

async fn resolve_domain_doh(client: &Client, domain: &str) -> Vec<Ipv4Net> {
    let url = format!("https://1.1.1.1/dns-query?name={domain}&type=A");
    if let Ok(resp) = client
        .get(&url)
        .header("Accept", "application/dns-json")
        .send()
        .await
    {
        if let Ok(parsed) = resp.json::<DohResponse>().await {
            let cidrs: Vec<Ipv4Net> = parsed
                .answer
                .unwrap_or_default()
                .into_iter()
                .filter(|a| a.record_type == 1)
                .filter_map(|a| a.data.trim().parse::<Ipv4Addr>().ok())
                .filter_map(|ip| Ipv4Net::new(ip, 32).ok())
                .collect();
            if !cidrs.is_empty() {
                return cidrs;
            }
        }
    }

    // Fallback ke system async DNS lookup
    let mut fallback = Vec::new();
    if let Ok(addrs) = tokio::net::lookup_host((domain, 443)).await {
        for sock in addrs {
            if let IpAddr::V4(ip) = sock.ip() {
                if let Ok(net) = Ipv4Net::new(ip, 32) {
                    fallback.push(net);
                }
            }
        }
    }
    fallback
}

#[derive(Debug, Deserialize)]
struct GoogleIpRanges {
    prefixes: Vec<GooglePrefix>,
}

#[derive(Debug, Deserialize)]
struct GooglePrefix {
    #[serde(rename = "ipv4Prefix")]
    ipv4_prefix: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubMeta {
    web: Option<Vec<String>>,
    api: Option<Vec<String>>,
    git: Option<Vec<String>>,
}

async fn fetch_provider_cidrs(client: &Client, wildcard: &str) -> Vec<Ipv4Net> {
    let lower = wildcard.to_ascii_lowercase();
    if lower.contains("google.com") || lower.contains("youtube.com") || lower.contains("gstatic.com") {
        if let Ok(resp) = client
            .get("https://www.gstatic.com/ipranges/goog.json")
            .send()
            .await
        {
            if let Ok(parsed) = resp.json::<GoogleIpRanges>().await {
                return parsed
                    .prefixes
                    .into_iter()
                    .filter_map(|p| p.ipv4_prefix)
                    .filter_map(|s| s.parse::<Ipv4Net>().ok())
                    .take(64)
                    .collect();
            }
        }
    } else if lower.contains("cloudflare.com") {
        if let Ok(resp) = client
            .get("https://www.cloudflare.com/ips-v4")
            .send()
            .await
        {
            if let Ok(body) = resp.text().await {
                return body
                    .lines()
                    .filter_map(|line| line.trim().parse::<Ipv4Net>().ok())
                    .collect();
            }
        }
    } else if lower.contains("github.com") {
        if let Ok(resp) = client
            .get("https://api.github.com/meta")
            .header("User-Agent", "HibuaGate/0.1")
            .send()
            .await
        {
            if let Ok(meta) = resp.json::<GitHubMeta>().await {
                let mut nets = Vec::new();
                for list in [meta.web, meta.api, meta.git].into_iter().flatten() {
                    for raw in list {
                        if let Ok(net) = raw.parse::<Ipv4Net>() {
                            nets.push(net);
                        }
                    }
                }
                return nets;
            }
        }
    }

    // Fallback: resolve root domain via DoH
    let bare = lower.trim_start_matches("*.");
    resolve_domain_doh(client, bare).await
}

pub async fn resolve_rule_cidrs(
    client: &Client,
    kind: BypassRuleKind,
    value: &str,
    cache: &mut ProviderCidrCache,
) -> Vec<Ipv4Net> {
    match kind {
        BypassRuleKind::Cidr => value.parse::<Ipv4Net>().into_iter().collect(),
        BypassRuleKind::Domain => resolve_domain_doh(client, value).await,
        BypassRuleKind::WildcardProvider => {
            if let Some(cached) = cache.get(value) {
                return cached;
            }
            let fetched = fetch_provider_cidrs(client, value).await;
            if !fetched.is_empty() {
                cache.insert(value.to_string(), fetched.clone());
            }
            fetched
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_url_domain_wildcard_and_cidr_inputs() {
        assert_eq!(
            classify_and_normalize_rule("https://rs-ny.rustdesk.com/status").unwrap(),
            (BypassRuleKind::Domain, "rs-ny.rustdesk.com".into())
        );
        assert_eq!(
            classify_and_normalize_rule("*.Google.com").unwrap(),
            (BypassRuleKind::WildcardProvider, "*.google.com".into())
        );
        assert_eq!(
            classify_and_normalize_rule("192.168.1.55/24").unwrap(),
            (BypassRuleKind::Cidr, "192.168.1.0/24".into())
        );
        assert_eq!(
            classify_and_normalize_rule("1.1.1.1").unwrap(),
            (BypassRuleKind::Cidr, "1.1.1.1/32".into())
        );
    }

    #[test]
    fn rejects_invalid_bypass_inputs() {
        assert!(classify_and_normalize_rule("   ").is_err());
        assert!(classify_and_normalize_rule("notadomain").is_err());
        assert!(classify_and_normalize_rule("*.invalid").is_err());
    }
}
