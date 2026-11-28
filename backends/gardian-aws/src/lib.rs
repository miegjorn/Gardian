use async_trait::async_trait;
use aws_sdk_secretsmanager::Client;
use gardian_core::backend::SecretBackend;
use gardian_core::error::{GardianError, Result};
use gardian_core::types::{SecretPath, SecretValue};

pub struct AwsBackend {
    client: Client,
    prefix: String,
}

impl AwsBackend {
    pub async fn new(region: &str, prefix: String) -> Self {
        let config = aws_config::defaults(aws_config::BehaviorVersion::latest())
            .region(aws_config::Region::new(region.to_string()))
            .load()
            .await;
        Self {
            client: Client::new(&config),
            prefix,
        }
    }

    fn full_path(&self, path: &SecretPath) -> String {
        format!("{}/{}", self.prefix, path.0)
    }
}

#[async_trait]
impl SecretBackend for AwsBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let secret_id = self.full_path(path);
        let resp = self
            .client
            .get_secret_value()
            .secret_id(&secret_id)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        resp.secret_string()
            .map(|s| SecretValue(s.to_string()))
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let full_prefix = format!("{}/{}", self.prefix, prefix);
        let resp = self
            .client
            .list_secrets()
            .filters(
                aws_sdk_secretsmanager::types::Filter::builder()
                    .key("name".into())
                    .values(full_prefix.clone())
                    .build(),
            )
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        Ok(resp
            .secret_list()
            .iter()
            .filter_map(|s| s.name())
            .map(|n| {
                SecretPath(
                    n.trim_start_matches(&format!("{}/", self.prefix))
                        .to_string(),
                )
            })
            .collect())
    }
}
