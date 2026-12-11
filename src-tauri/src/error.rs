use serde::Serialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("Validasi gagal: {0}")]
    Validation(String),

    #[error("Data tidak ditemukan: {0}")]
    NotFound(String),

    #[error("Transisi state tidak valid dari '{from}' ke '{to}'")]
    InvalidStateTransition { from: String, to: String },

    #[error("Autentikasi gagal: {0}")]
    AuthFailed(String),

    #[error("Autentikasi interaktif diperlukan: {0}")]
    InteractiveRequired(String),

    #[error("Kesalahan tunnel OpenConnect: {0}")]
    Tunnel(String),

    #[error("Kesalahan DPAPI Vault: {0}")]
    Vault(String),

    #[error("Kesalahan penyimpanan lokal: {0}")]
    Storage(String),

    #[error("Kesalahan internal: {0}")]
    Internal(String),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct SerializedAppError {
    code: &'static str,
    message: String,
}

impl AppError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "VALIDATION_ERROR",
            Self::NotFound(_) => "NOT_FOUND",
            Self::InvalidStateTransition { .. } => "INVALID_STATE_TRANSITION",
            Self::AuthFailed(_) => "AUTH_FAILED",
            Self::InteractiveRequired(_) => "INTERACTIVE_REQUIRED",
            Self::Tunnel(_) => "TUNNEL_ERROR",
            Self::Vault(_) => "VAULT_ERROR",
            Self::Storage(_) => "STORAGE_ERROR",
            Self::Internal(_) => "INTERNAL_ERROR",
        }
    }
}

impl Serialize for AppError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SerializedAppError {
            code: self.code(),
            message: self.to_string(),
        }
        .serialize(serializer)
    }
}

pub type AppResult<T> = Result<T, AppError>;
