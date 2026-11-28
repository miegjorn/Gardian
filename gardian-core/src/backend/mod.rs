pub mod env;
pub use env::EnvFileBackend;

pub mod json_file;
pub use json_file::JsonFileBackend;

pub mod subprocess;
pub use subprocess::SubprocessBackend;

pub mod openbao;
pub use openbao::OpenBaoBackend;

use crate::error::Result;
use crate::types::{SecretPath, SecretValue};
use async_trait::async_trait;

#[async_trait]
pub trait SecretBackend: Send + Sync {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue>;
    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>>;
}
