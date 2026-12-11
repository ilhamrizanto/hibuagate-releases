use crate::auth::totp::PendingOtpImport;
use crate::bypass::manager::{recover_from_crash_if_needed, BypassManager};
use crate::bypass::resolver::ProviderCidrCache;
use crate::error::{AppError, AppResult};
use crate::platform_win::vault::DpapiVault;
use crate::profiles::ProfileManager;
use crate::settings::SettingsManager;
use crate::tunnel::sanitizer::LogBuffer;
use crate::tunnel::supervisor::{HipStatus, RunningTunnel};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Authenticating,
    TunnelStarting,
    ConfiguringNetwork,
    Connected,
    Reconnecting,
    Disconnecting,
}

impl ConnectionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disconnected => "disconnected",
            Self::Authenticating => "authenticating",
            Self::TunnelStarting => "tunnel_starting",
            Self::ConfiguringNetwork => "configuring_network",
            Self::Connected => "connected",
            Self::Reconnecting => "reconnecting",
            Self::Disconnecting => "disconnecting",
        }
    }

    pub fn can_transition_to(self, next: Self) -> bool {
        use ConnectionState::*;
        matches!(
            (self, next),
            (Disconnected, Authenticating)
                | (Authenticating, TunnelStarting)
                | (Authenticating, Disconnected)
                | (TunnelStarting, ConfiguringNetwork)
                | (TunnelStarting, Connected)
                | (TunnelStarting, Disconnecting)
                | (TunnelStarting, Disconnected)
                | (ConfiguringNetwork, Connected)
                | (ConfiguringNetwork, Disconnecting)
                | (ConfiguringNetwork, Disconnected)
                | (Connected, Reconnecting)
                | (Connected, Disconnecting)
                | (Connected, Disconnected)
                | (Reconnecting, Authenticating)
                | (Reconnecting, Disconnecting)
                | (Reconnecting, Disconnected)
                | (Disconnecting, Disconnected)
        )
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub state: ConnectionState,
    pub active_profile_id: Option<String>,
    pub tunnel_ip: Option<String>,
    pub hip_status: HipStatus,
    pub last_error: Option<String>,
    pub interactive_fallback_available: bool,
}

#[derive(Debug)]
pub struct ConnectionStateMachine {
    state: ConnectionState,
    active_profile_id: Option<String>,
    tunnel_ip: Option<String>,
    hip_status: HipStatus,
    last_error: Option<String>,
    interactive_fallback_available: bool,
}

impl ConnectionStateMachine {
    pub fn new() -> Self {
        Self {
            state: ConnectionState::Disconnected,
            active_profile_id: None,
            tunnel_ip: None,
            hip_status: HipStatus::NotApplicable,
            last_error: None,
            interactive_fallback_available: false,
        }
    }

    pub fn state(&self) -> ConnectionState {
        self.state
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        ConnectionSnapshot {
            state: self.state,
            active_profile_id: self.active_profile_id.clone(),
            tunnel_ip: self.tunnel_ip.clone(),
            hip_status: self.hip_status,
            last_error: self.last_error.clone(),
            interactive_fallback_available: self.interactive_fallback_available,
        }
    }

    pub fn set_tunnel_ip(&mut self, ip: String) {
        self.tunnel_ip = Some(ip);
    }

    pub fn set_hip_status(&mut self, status: HipStatus) {
        self.hip_status = status;
    }

    pub fn set_interactive_fallback(&mut self, available: bool) {
        self.interactive_fallback_available = available;
    }

    pub fn transition(
        &mut self,
        next: ConnectionState,
        profile_id: Option<String>,
        error_msg: Option<String>,
    ) -> AppResult<ConnectionSnapshot> {
        if !self.state.can_transition_to(next) {
            return Err(AppError::InvalidStateTransition {
                from: self.state.as_str().to_string(),
                to: next.as_str().to_string(),
            });
        }

        self.state = next;
        match next {
            ConnectionState::Disconnected => {
                self.active_profile_id = None;
                self.tunnel_ip = None;
                self.hip_status = HipStatus::NotApplicable;
                self.last_error = error_msg;
            }
            ConnectionState::Authenticating => {
                if let Some(pid) = profile_id {
                    self.active_profile_id = Some(pid);
                }
                self.tunnel_ip = None;
                self.hip_status = HipStatus::NotApplicable;
                self.last_error = None;
                self.interactive_fallback_available = false;
            }
            _ => {
                if let Some(pid) = profile_id {
                    self.active_profile_id = Some(pid);
                }
                if error_msg.is_some() {
                    self.last_error = error_msg;
                }
            }
        }

        Ok(self.snapshot())
    }
}

impl Default for ConnectionStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

pub fn resolve_data_dir() -> PathBuf {
    if let Some(local_app_data) = dirs::data_local_dir() {
        return local_app_data.join("HibuaGate");
    }
    PathBuf::from(".").join(".hibuagate-data")
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub connection: Arc<Mutex<ConnectionStateMachine>>,
    pub profiles: Mutex<ProfileManager>,
    pub vault: Mutex<DpapiVault>,
    pub bypass: Arc<Mutex<BypassManager>>,
    pub settings: Arc<Mutex<SettingsManager>>,
    pub cidr_cache: Arc<tokio::sync::Mutex<ProviderCidrCache>>,
    pub logs: Arc<Mutex<LogBuffer>>,
    pub pending_otp_import: Mutex<Option<PendingOtpImport>>,
    pub active_tunnel: Arc<tokio::sync::Mutex<Option<RunningTunnel>>>,
    pub allow_exit: Arc<AtomicBool>,
    /// Dinaikkan setiap panel dibuka/disembunyikan agar timer unload WebView lama dibatalkan.
    pub popover_gen: AtomicU64,
    /// True saat modal (mis. Setup OTP) terbuka: blur tidak boleh menutup panel.
    pub popover_pinned: AtomicBool,
    pub last_hide_ms: AtomicU64,
    pub last_show_ms: AtomicU64,
    /// True bila user menekan Putuskan; mencegah auto-reconnect.
    pub user_disconnect: AtomicBool,
    /// True bila tunnel pernah mencapai Connected pada sesi saat ini (untuk notifikasi & auto-reconnect).
    pub session_established: AtomicBool,
    /// Profil terakhir yang dipakai connect, target auto-reconnect.
    pub last_profile_id: Mutex<Option<String>>,
}

impl AppState {
    pub fn new() -> AppResult<Self> {
        let data_dir = resolve_data_dir();
        Self::with_data_dir(data_dir)
    }

    pub fn with_data_dir(data_dir: PathBuf) -> AppResult<Self> {
        let profiles = ProfileManager::load_or_init(data_dir.join("profiles.json"))?;
        let vault = DpapiVault::new(data_dir.join("vault.json"))?;
        let bypass = BypassManager::load_or_init(data_dir.join("bypass_rules.json"))?;
        let settings = SettingsManager::load_or_init(data_dir.join("settings.json"))?;
        let mut logs = LogBuffer::new(500);

        if let Some(recovery_msg) = recover_from_crash_if_needed(&data_dir) {
            logs.push(
                crate::tunnel::sanitizer::LogLevel::Warn,
                "sentinel",
                &recovery_msg,
            );
        }

        logs.push(
            crate::tunnel::sanitizer::LogLevel::Info,
            "core",
            "HibuaGate Core Engine siap (panel tray-only, Auto-Start Elevated, Diagnostics, Updater).",
        );

        Ok(Self {
            data_dir,
            connection: Arc::new(Mutex::new(ConnectionStateMachine::new())),
            profiles: Mutex::new(profiles),
            vault: Mutex::new(vault),
            bypass: Arc::new(Mutex::new(bypass)),
            settings: Arc::new(Mutex::new(settings)),
            cidr_cache: Arc::new(tokio::sync::Mutex::new(ProviderCidrCache::default())),
            logs: Arc::new(Mutex::new(logs)),
            pending_otp_import: Mutex::new(None),
            active_tunnel: Arc::new(tokio::sync::Mutex::new(None)),
            allow_exit: Arc::new(AtomicBool::new(false)),
            user_disconnect: AtomicBool::new(false),
            session_established: AtomicBool::new(false),
            last_profile_id: Mutex::new(None),
            popover_gen: AtomicU64::new(0),
            popover_pinned: AtomicBool::new(false),
            last_hide_ms: AtomicU64::new(0),
            last_show_ms: AtomicU64::new(0),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_happy_path_transitions_succeed() {
        let mut fsm = ConnectionStateMachine::new();
        assert_eq!(fsm.state(), ConnectionState::Disconnected);

        fsm.transition(
            ConnectionState::Authenticating,
            Some("bps-fortinet-default".into()),
            None,
        )
        .expect("Disconnected -> Authenticating");
        assert_eq!(
            fsm.snapshot().active_profile_id.as_deref(),
            Some("bps-fortinet-default")
        );

        fsm.transition(ConnectionState::TunnelStarting, None, None)
            .expect("Authenticating -> TunnelStarting");
        fsm.transition(ConnectionState::ConfiguringNetwork, None, None)
            .expect("TunnelStarting -> ConfiguringNetwork");
        fsm.transition(ConnectionState::Connected, None, None)
            .expect("ConfiguringNetwork -> Connected");
        fsm.transition(ConnectionState::Reconnecting, None, None)
            .expect("Connected -> Reconnecting");
        fsm.transition(ConnectionState::Authenticating, None, None)
            .expect("Reconnecting -> Authenticating");
        fsm.transition(
            ConnectionState::Disconnected,
            None,
            Some("Dibatalkan pengguna".into()),
        )
        .expect("Authenticating -> Disconnected");

        let snap = fsm.snapshot();
        assert_eq!(snap.state, ConnectionState::Disconnected);
        assert!(snap.active_profile_id.is_none());
        assert_eq!(snap.last_error.as_deref(), Some("Dibatalkan pengguna"));
    }

    #[test]
    fn invalid_transitions_are_rejected() {
        let mut fsm = ConnectionStateMachine::new();

        let err = fsm
            .transition(ConnectionState::Connected, None, None)
            .expect_err("Disconnected -> Connected must fail");
        assert_eq!(err.code(), "INVALID_STATE_TRANSITION");
        assert_eq!(fsm.state(), ConnectionState::Disconnected);

        fsm.transition(ConnectionState::Authenticating, Some("p1".into()), None)
            .unwrap();
        let err2 = fsm
            .transition(ConnectionState::Connected, None, None)
            .expect_err("Authenticating -> Connected must fail");
        assert_eq!(err2.code(), "INVALID_STATE_TRANSITION");
    }
}
