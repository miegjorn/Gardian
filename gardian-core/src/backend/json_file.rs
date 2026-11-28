use crate::backend::SecretBackend;
use crate::error::{GardianError, Result};
use crate::types::{SecretPath, SecretValue};
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::PathBuf;

pub struct JsonFileBackend {
    path: PathBuf,
}

impl JsonFileBackend {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn load(&self) -> Result<HashMap<String, String>> {
        let content = std::fs::read_to_string(&self.path)?;
        serde_json::from_str(&content)
            .map_err(|e| GardianError::Config(format!("JSON parse error: {}", e)))
    }
}

#[async_trait]
impl SecretBackend for JsonFileBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let map = self.load()?;
        map.get(&path.0)
            .map(|v| SecretValue(v.clone()))
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let map = self.load()?;
        Ok(map
            .keys()
            .filter(|k| k.starts_with(prefix))
            .map(|k| SecretPath(k.clone()))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn get_returns_value_for_existing_key() {
        let mut f = NamedTempFile::new().unwrap();
        write!(f, r#"{{"org/project/api_key": "secret123"}}"#).unwrap();
        let backend = JsonFileBackend::new(f.path().to_path_buf());
        let val = backend
            .get(&SecretPath("org/project/api_key".into()))
            .await
            .unwrap();
        assert_eq!(val.0, "secret123");
    }

    #[tokio::test]
    async fn get_returns_error_for_missing_key() {
        let mut f = NamedTempFile::new().unwrap();
        write!(f, r#"{{}}"#).unwrap();
        let backend = JsonFileBackend::new(f.path().to_path_buf());
        let err = backend.get(&SecretPath("missing".into())).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn list_filters_by_prefix() {
        let mut f = NamedTempFile::new().unwrap();
        write!(
            f,
            r#"{{"org/a/key": "1", "org/b/key": "2", "other/key": "3"}}"#
        )
        .unwrap();
        let backend = JsonFileBackend::new(f.path().to_path_buf());
        let paths = backend.list("org/").await.unwrap();
        assert_eq!(paths.len(), 2);
    }
}
