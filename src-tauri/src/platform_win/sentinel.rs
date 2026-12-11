use crate::error::{AppError, AppResult};
use crate::platform_win::vault::write_atomic;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedRouteRecord {
    pub destination_cidr: String,
    pub next_hop: String,
    pub interface_index: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkSentinelState {
    pub routes: Vec<AppliedRouteRecord>,
    pub nrpt_keys: Vec<String>,
}

impl NetworkSentinelState {
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty() && self.nrpt_keys.is_empty()
    }
}

pub fn sentinel_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("active_state.json")
}

pub fn load_sentinel(data_dir: &Path) -> AppResult<NetworkSentinelState> {
    let path = sentinel_file_path(data_dir);
    if !path.exists() {
        return Ok(NetworkSentinelState::default());
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| AppError::Storage(format!("Gagal membaca sentinel state: {e}")))?;
    serde_json::from_str(&raw)
        .map_err(|e| AppError::Storage(format!("Format active_state.json rusak: {e}")))
}

pub fn save_sentinel(data_dir: &Path, state: &NetworkSentinelState) -> AppResult<()> {
    let path = sentinel_file_path(data_dir);
    if state.is_empty() {
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        return Ok(());
    }
    let json = serde_json::to_string_pretty(state)
        .map_err(|e| AppError::Storage(format!("Gagal serialisasi sentinel state: {e}")))?;
    write_atomic(&path, json.as_bytes())
}

pub fn clear_sentinel(data_dir: &Path) -> AppResult<()> {
    let path = sentinel_file_path(data_dir);
    if path.exists() {
        fs::remove_file(&path)
            .map_err(|e| AppError::Storage(format!("Gagal menghapus sentinel state: {e}")))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn sentinel_save_load_and_clear_roundtrip() {
        let dir = std::env::temp_dir().join(format!("hibuagate-sentinel-{}", Uuid::new_v4()));
        let state = NetworkSentinelState {
            routes: vec![AppliedRouteRecord {
                destination_cidr: "1.1.1.1/32".into(),
                next_hop: "192.168.1.1".into(),
                interface_index: 12,
            }],
            nrpt_keys: vec!["HibuaGate-bps-go-id".into()],
        };

        save_sentinel(&dir, &state).expect("save sentinel");
        let loaded = load_sentinel(&dir).expect("load sentinel");
        assert_eq!(loaded.routes.len(), 1);
        assert_eq!(loaded.routes[0].destination_cidr, "1.1.1.1/32");
        assert_eq!(loaded.nrpt_keys, vec!["HibuaGate-bps-go-id"]);

        clear_sentinel(&dir).expect("clear sentinel");
        assert!(load_sentinel(&dir).unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
