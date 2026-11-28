use thiserror::Error;

#[derive(Debug, Error, Clone)]
pub enum GardianError {
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    /// Authentication succeeded cryptographically but policy rejected it. The payload is a coarse,
    /// non-leaking reason (`too-short-lived`, `replay`) suitable for audit.
    #[error("rejected: {0}")]
    Rejected(String),
    #[error("token expired")]
    TokenExpired,
    #[error("scope exceeded: capability {capability} not allowed for address {address}")]
    ScopeExceeded { capability: String, address: String },
    #[error("secret not found at path {0}")]
    SecretNotFound(String),
    #[error("backend unavailable: {0}")]
    BackendUnavailable(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("convention error: {0}")]
    Convention(String),
    #[error("io error: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, GardianError>;

impl From<std::io::Error> for GardianError {
    fn from(e: std::io::Error) -> Self {
        GardianError::Io(e.to_string())
    }
}
