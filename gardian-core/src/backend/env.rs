use crate::backend::SecretBackend;
use crate::error::{GardianError, Result};
use crate::types::{SecretPath, SecretValue};
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::PathBuf;

pub struct EnvFileBackend {
    path: PathBuf,
}

impl EnvFileBackend {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn path_to_env_key(path: &SecretPath) -> String {
        path.0.to_uppercase().replace(['/', '-'], "_")
    }

    fn load_env_file(&self) -> Result<HashMap<String, String>> {
        let content = std::fs::read_to_string(&self.path)?;
        let mut map = HashMap::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((key, val)) = line.split_once('=') {
                map.insert(key.trim().to_string(), val.trim().to_string());
            }
        }
        Ok(map)
    }
}

#[async_trait]
impl SecretBackend for EnvFileBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let env_key = Self::path_to_env_key(path);
        let map = self.load_env_file()?;
        map.get(&env_key)
            .map(|v| SecretValue(v.clone()))
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let env_prefix = prefix.to_uppercase().replace(['/', '-'], "_");
        let map = self.load_env_file()?;
        Ok(map
            .keys()
            .filter(|k| k.starts_with(&env_prefix))
            .map(|k| SecretPath(k.to_lowercase().replace('_', "/")))
            .collect())
    }
}
