pub mod fortinet;
pub mod globalprotect;

use crate::error::{AppError, AppResult};
use crate::profiles::ProtocolKind;
use reqwest::Client;
use std::time::Duration;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, Clone, Zeroize, ZeroizeOnDrop)]
pub struct TunnelAuthTicket {
    #[zeroize(skip)]
    pub protocol: ProtocolKind,
    #[zeroize(skip)]
    pub gateway_endpoint: String,
    pub stdin_cookie: String,
    #[zeroize(skip)]
    pub extra_args: Vec<String>,
    pub gp_authcookie: Option<String>,
    #[zeroize(skip)]
    pub gp_user: Option<String>,
    #[zeroize(skip)]
    pub gp_portal: Option<String>,
}

pub fn build_http_client(allow_insecure_tls: bool) -> AppResult<Client> {
    Client::builder()
        .cookie_store(true)
        .timeout(Duration::from_secs(30))
        .danger_accept_invalid_certs(allow_insecure_tls)
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .build()
        .map_err(|e| AppError::Internal(format!("Gagal membuat HTTP client SSO: {e}")))
}
