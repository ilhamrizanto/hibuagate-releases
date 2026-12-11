use crate::bypass::resolver::{
    classify_and_normalize_rule, resolve_rule_cidrs, BypassRuleKind, ProviderCidrCache,
};
use crate::error::{AppError, AppResult};
use crate::platform_win::dns_nrpt;
use crate::platform_win::routing::{self, PhysicalGateway};
use crate::platform_win::sentinel::{self, AppliedRouteRecord, NetworkSentinelState};
use crate::platform_win::vault::write_atomic;
use ipnet::Ipv4Net;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BypassRule {
    pub id: String,
    pub kind: BypassRuleKind,
    pub value: String,
    pub enabled: bool,
    pub note: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct BypassConfigFile {
    version: u32,
    enabled: bool,
    rules: Vec<BypassRule>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BypassStateSnapshot {
    pub enabled: bool,
    pub rules: Vec<BypassRule>,
    pub physical_gateway: Option<PhysicalGateway>,
    pub active_routes: Vec<AppliedRouteRecord>,
    pub active_nrpt_keys: Vec<String>,
}

#[derive(Debug)]
pub struct BypassManager {
    path: PathBuf,
    enabled: bool,
    rules: Vec<BypassRule>,
}

impl BypassManager {
    pub fn load_or_init(path: PathBuf) -> AppResult<Self> {
        if path.exists() {
            let raw = fs::read_to_string(&path)
                .map_err(|e| AppError::Storage(format!("Gagal membaca bypass_rules.json: {e}")))?;
            let parsed: BypassConfigFile = serde_json::from_str(&raw)
                .map_err(|e| AppError::Storage(format!("Format bypass_rules.json rusak: {e}")))?;
            return Ok(Self {
                path,
                enabled: parsed.enabled,
                rules: parsed.rules,
            });
        }

        let manager = Self {
            path,
            enabled: true,
            rules: Vec::new(),
        };
        manager.persist()?;
        Ok(manager)
    }

    fn persist(&self) -> AppResult<()> {
        let payload = BypassConfigFile {
            version: 1,
            enabled: self.enabled,
            rules: self.rules.clone(),
        };
        let json = serde_json::to_string_pretty(&payload)
            .map_err(|e| AppError::Storage(format!("Gagal serialisasi bypass rules: {e}")))?;
        write_atomic(&self.path, json.as_bytes())
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn rules(&self) -> Vec<BypassRule> {
        self.rules.clone()
    }

    pub fn set_enabled(&mut self, enabled: bool) -> AppResult<()> {
        self.enabled = enabled;
        self.persist()
    }

    pub fn add_rule(&mut self, raw_value: &str, note: Option<String>) -> AppResult<BypassRule> {
        let (kind, value) = classify_and_normalize_rule(raw_value)?;
        if self.rules.iter().any(|r| r.value.eq_ignore_ascii_case(&value)) {
            return Err(AppError::Validation(format!(
                "Aturan bypass '{value}' sudah terdaftar."
            )));
        }

        let rule = BypassRule {
            id: Uuid::new_v4().to_string(),
            kind,
            value,
            enabled: true,
            note: note.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        };
        self.rules.push(rule.clone());
        self.persist()?;
        Ok(rule)
    }

    pub fn toggle_rule(&mut self, id: &str, enabled: bool) -> AppResult<BypassRule> {
        let idx = self
            .rules
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| AppError::NotFound(format!("Aturan bypass '{id}' tidak ditemukan.")))?;
        self.rules[idx].enabled = enabled;
        let updated = self.rules[idx].clone();
        self.persist()?;
        Ok(updated)
    }

    pub fn delete_rule(&mut self, id: &str) -> AppResult<()> {
        let before = self.rules.len();
        self.rules.retain(|r| r.id != id);
        if self.rules.len() == before {
            return Err(AppError::NotFound(format!(
                "Aturan bypass '{id}' tidak ditemukan."
            )));
        }
        self.persist()
    }
}

/// Menghitung diff antara target CIDR dan rute yang sedang terpasang.
pub fn compute_route_diff(
    desired: &BTreeSet<Ipv4Net>,
    applied: &[AppliedRouteRecord],
) -> (Vec<Ipv4Net>, Vec<AppliedRouteRecord>) {
    let applied_cidrs: BTreeSet<String> = applied
        .iter()
        .map(|r| r.destination_cidr.clone())
        .collect();

    let to_add: Vec<Ipv4Net> = desired
        .iter()
        .filter(|net| !applied_cidrs.contains(&net.to_string()))
        .copied()
        .collect();

    let desired_strs: BTreeSet<String> = desired.iter().map(|n| n.to_string()).collect();
    let to_remove: Vec<AppliedRouteRecord> = applied
        .iter()
        .filter(|r| !desired_strs.contains(&r.destination_cidr))
        .cloned()
        .collect();

    (to_add, to_remove)
}

/// Menjalankan resolusi semua aturan bypass aktif dan merekonsiliasi tabel routing Win32.
pub async fn reconcile_bypass_routes(
    data_dir: &Path,
    enabled: bool,
    rules: &[BypassRule],
    cache: &mut ProviderCidrCache,
) -> AppResult<(Option<PhysicalGateway>, Vec<AppliedRouteRecord>)> {
    let mut sentinel_state = sentinel::load_sentinel(data_dir).unwrap_or_default();

    if !enabled || rules.iter().all(|r| !r.enabled) {
        for rec in &sentinel_state.routes {
            if let (Ok(net), Ok(hop)) = (
                rec.destination_cidr.parse::<Ipv4Net>(),
                rec.next_hop.parse::<Ipv4Addr>(),
            ) {
                let _ = routing::delete_ipv4_route(net, hop, rec.interface_index);
            }
        }
        sentinel_state.routes.clear();
        let _ = sentinel::save_sentinel(data_dir, &sentinel_state);
        return Ok((routing::detect_physical_gateway().ok(), Vec::new()));
    }

    let gateway = routing::detect_physical_gateway()?;
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| AppError::Internal(format!("Gagal membuat HTTP client bypass: {e}")))?;

    let mut desired = BTreeSet::new();
    for rule in rules.iter().filter(|r| r.enabled) {
        for net in resolve_rule_cidrs(&client, rule.kind, &rule.value, cache).await {
            desired.insert(net);
        }
    }

    let (to_add, to_remove) = compute_route_diff(&desired, &sentinel_state.routes);

    for rec in &to_remove {
        if let (Ok(net), Ok(hop)) = (
            rec.destination_cidr.parse::<Ipv4Net>(),
            rec.next_hop.parse::<Ipv4Addr>(),
        ) {
            let _ = routing::delete_ipv4_route(net, hop, rec.interface_index);
        }
    }

    let mut remaining: Vec<AppliedRouteRecord> = sentinel_state
        .routes
        .into_iter()
        .filter(|r| !to_remove.contains(r))
        .collect();

    for net in to_add {
        routing::add_ipv4_route(net, &gateway)?;
        remaining.push(AppliedRouteRecord {
            destination_cidr: net.to_string(),
            next_hop: gateway.next_hop.clone(),
            interface_index: gateway.interface_index,
        });
    }

    sentinel_state.routes = remaining.clone();
    sentinel::save_sentinel(data_dir, &sentinel_state)?;

    Ok((Some(gateway), remaining))
}

/// Membersihkan seluruh rute bypass & aturan NRPT yang dicatat di sentinel (saat disconnect atau crash recovery).
pub fn rollback_all_network_rules(data_dir: &Path) -> (usize, usize) {
    let state = sentinel::load_sentinel(data_dir).unwrap_or_default();
    let mut routes_removed = 0usize;

    for rec in &state.routes {
        if let (Ok(net), Ok(hop)) = (
            rec.destination_cidr.parse::<Ipv4Net>(),
            rec.next_hop.parse::<Ipv4Addr>(),
        ) {
            if routing::delete_ipv4_route(net, hop, rec.interface_index).is_ok() {
                routes_removed += 1;
            }
        }
    }

    let nrpt_removed = dns_nrpt::cleanup_all_hibuagate_nrpt().unwrap_or(0);
    let _ = sentinel::clear_sentinel(data_dir);

    (routes_removed, nrpt_removed)
}

/// Crash Recovery Sentinel: dipanggil saat startup aplikasi untuk membersihkan sisa rute/DNS jika sesi sebelumnya crash.
pub fn recover_from_crash_if_needed(data_dir: &Path) -> Option<String> {
    let state: NetworkSentinelState = sentinel::load_sentinel(data_dir).ok()?;
    if state.is_empty() {
        return None;
    }

    let (routes_removed, nrpt_removed) = rollback_all_network_rules(data_dir);
    Some(format!(
        "Crash recovery membersihkan {routes_removed} sisa rute bypass dan {nrpt_removed} aturan DNS NRPT dari sesi sebelumnya."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bypass_manager_crud_and_duplicate_guard() {
        let path = std::env::temp_dir()
            .join(format!("hibuagate-bypass-{}", Uuid::new_v4()))
            .join("bypass_rules.json");

        let mut mgr = BypassManager::load_or_init(path.clone()).expect("init bypass");
        assert!(mgr.is_enabled());
        assert!(mgr.rules().is_empty());

        let r1 = mgr
            .add_rule("https://d21.team/app", Some("Remote".into()))
            .expect("add domain");
        assert_eq!(r1.value, "d21.team");
        assert_eq!(r1.kind, BypassRuleKind::Domain);

        // Duplicate rejected
        assert!(mgr.add_rule("d21.team", None).is_err());

        let toggled = mgr.toggle_rule(&r1.id, false).expect("toggle");
        assert!(!toggled.enabled);

        mgr.delete_rule(&r1.id).expect("delete");
        assert!(mgr.rules().is_empty());

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn compute_route_diff_identifies_additions_and_removals() {
        let mut desired = BTreeSet::new();
        desired.insert("1.1.1.1/32".parse::<Ipv4Net>().unwrap());
        desired.insert("8.8.8.8/32".parse::<Ipv4Net>().unwrap());

        let applied = vec![
            AppliedRouteRecord {
                destination_cidr: "1.1.1.1/32".into(),
                next_hop: "192.168.1.1".into(),
                interface_index: 5,
            },
            AppliedRouteRecord {
                destination_cidr: "9.9.9.9/32".into(),
                next_hop: "192.168.1.1".into(),
                interface_index: 5,
            },
        ];

        let (to_add, to_remove) = compute_route_diff(&desired, &applied);
        assert_eq!(to_add, vec!["8.8.8.8/32".parse::<Ipv4Net>().unwrap()]);
        assert_eq!(to_remove.len(), 1);
        assert_eq!(to_remove[0].destination_cidr, "9.9.9.9/32");
    }
}
