use thiserror::Error;

#[derive(Debug, Error)]
pub enum ZhubError {
    #[error("validation error ({field}): {message}")]
    Validation { field: String, message: String },

    #[error("configuration error: {0}")]
    Config(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("network error: {0}")]
    Network(String),

    #[error("security error: {0}")]
    Security(String),

    #[error("cryptography error: {0}")]
    Crypto(String),

    #[error("platform error: {0}")]
    Platform(String),

    /// Another Zapret (or an NFQUEUE holder) already owns the capture path.
    /// Kept distinct from generic platform errors so callers never have to
    /// recognise the conflict by matching English substrings.
    #[error("platform error: {0}")]
    ZapretConflict(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("busy: {0}")]
    Busy(String),

    #[error("cancelled")]
    Cancelled,
}

impl ZhubError {
    pub fn validation(field: impl Into<String>, message: impl Into<String>) -> Self {
        Self::Validation {
            field: field.into(),
            message: message.into(),
        }
    }

    pub fn is_zapret_conflict(&self) -> bool {
        matches!(self, Self::ZapretConflict(_))
    }
}

pub type ZhubResult<T> = Result<T, ZhubError>;
