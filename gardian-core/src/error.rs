use thiserror::Error;

#[derive(Debug, Error)]
pub enum GardianError {
    #[error("authentication failed: {0}")]
    AuthFailed(String),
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
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, GardianError>;
