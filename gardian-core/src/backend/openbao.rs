use async_trait::async_trait;
use reqwest::{Client, Method, StatusCode};
use serde_json::Value;

use crate::backend::SecretBackend;
use crate::error::{GardianError, Result};
use crate::types::{SecretPath, SecretValue};

/// Secret backend backed by an OpenBao (or Vault) KV v2 engine over HTTP.
///
/// A `SecretPath` maps directly to a KV path under the configured `mount`, and
/// `get` returns the configured `field` from that secret. Store secrets as
/// `{ "<field>": "<value>" }`, e.g. `bao kv put secret/occitan/anthropic value=sk-ant-...`.
pub struct OpenBaoBackend {
    client: Client,
    addr: String,
    token: String,
    mount: String,
    field: String,
}

impl OpenBaoBackend {
    pub fn new(addr: String, token: String, mount: String, field: String) -> Self {
        Self {
            client: Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .connect_timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .expect("static reqwest client config is valid"),
            addr: addr.trim_end_matches('/').to_string(),
            token,
            mount,
            field,
        }
    }

    /// Build from environment, returning `None` if `BAO_ADDR` is unset.
    /// `BAO_TOKEN`, `BAO_MOUNT` (default `secret`), `BAO_FIELD` (default `value`).
    pub fn from_env() -> Option<Self> {
        let addr = std::env::var("BAO_ADDR").ok()?;
        let token = std::env::var("BAO_TOKEN").unwrap_or_default();
        let mount = std::env::var("BAO_MOUNT").unwrap_or_else(|_| "secret".into());
        let field = std::env::var("BAO_FIELD").unwrap_or_else(|_| "value".into());
        Some(Self::new(addr, token, mount, field))
    }

    fn data_url(&self, path: &str) -> String {
        format!("{}/v1/{}/data/{}", self.addr, self.mount, encode_path(path))
    }

    fn metadata_url(&self, prefix: &str) -> String {
        format!(
            "{}/v1/{}/metadata/{}",
            self.addr,
            self.mount,
            encode_path(prefix)
        )
    }
}

/// Percent-encode every path segment (everything except unreserved characters), so `?`, `#`, `%`,
/// spaces and the like can never change the meaning of the request URL.
fn encode_path(path: &str) -> String {
    path.trim_start_matches('/')
        .split('/')
        .map(|seg| {
            seg.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                        (b as char).to_string()
                    } else {
                        format!("%{:02X}", b)
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// A secret path may not contain dot segments (`.`/`..`, URL parsers resolve them even when
/// percent-encoded) or empty segments in the middle (one trailing `/` is fine, for LIST).
fn path_is_safe(path: &str) -> bool {
    let trimmed = path.trim_start_matches('/');
    let body = trimmed.strip_suffix('/').unwrap_or(trimmed);
    body.split('/')
        .all(|s| !s.is_empty() && s != "." && s != "..")
        || body.is_empty()
}

/// KV v2 nests the secret map under `data.data`.
fn extract_field(body: &Value, field: &str) -> Option<String> {
    body.get("data")?
        .get("data")?
        .get(field)?
        .as_str()
        .map(str::to_string)
}

/// A KV v2 LIST response carries the child keys under `data.keys`.
fn extract_keys(body: &Value) -> Vec<String> {
    body.get("data")
        .and_then(|d| d.get("keys"))
        .and_then(|k| k.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

#[async_trait]
impl SecretBackend for OpenBaoBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        if !path_is_safe(&path.0) {
            return Err(GardianError::Config("invalid secret path".into()));
        }
        let resp = self
            .client
            .get(self.data_url(&path.0))
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Err(GardianError::SecretNotFound(path.0.clone()));
        }
        if !resp.status().is_success() {
            return Err(GardianError::BackendUnavailable(format!(
                "openbao returned {} for {}",
                resp.status(),
                path.0
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| GardianError::Config(format!("openbao response parse: {}", e)))?;

        extract_field(&body, &self.field)
            .map(SecretValue)
            .ok_or_else(|| GardianError::SecretNotFound(format!("{}#{}", path.0, self.field)))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        if !path_is_safe(prefix) {
            return Err(GardianError::Config("invalid secret path".into()));
        }
        let resp = self
            .client
            .request(
                Method::from_bytes(b"LIST").unwrap(),
                self.metadata_url(prefix),
            )
            .header("X-Vault-Token", &self.token)
            .send()
            .await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(vec![]);
        }
        if !resp.status().is_success() {
            return Err(GardianError::BackendUnavailable(format!(
                "openbao returned {} for list {}",
                resp.status(),
                prefix
            )));
        }

        let body: Value = resp
            .json()
            .await
            .map_err(|e| GardianError::Config(format!("openbao list parse: {}", e)))?;

        Ok(extract_keys(&body)
            .into_iter()
            .map(|k| SecretPath(format!("{}{}", prefix, k)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn path_segments_are_percent_encoded() {
        assert_eq!(encode_path("occitan/anthropic"), "occitan/anthropic");
        assert_eq!(encode_path("/a/b?c#d%e f"), "a/b%3Fc%23d%25e%20f");
        assert_eq!(
            encode_path("%2e%2e/x"),
            "%252e%252e/x",
            "a literal % must not stay a dot escape"
        );
        assert_eq!(encode_path("a\0b"), "a%00b");
        assert_eq!(
            encode_path("\u{ff41}"),
            "%EF%BD%81",
            "unicode look-alikes are encoded"
        );
    }

    #[test]
    fn dot_and_empty_segments_are_refused() {
        for bad in [
            "..",
            "a/../b",
            "./a",
            "a/./b",
            "a//b",
            "%2e%2e/../x",
            "../x?",
        ] {
            assert!(!path_is_safe(bad), "{bad:?}");
        }
        for ok in [
            "occitan/anthropic",
            "/occitan/anthropic",
            "occitan/",
            "occitan/org/x.y_z-1",
            "",
        ] {
            assert!(path_is_safe(ok), "{ok:?}");
        }
    }

    #[test]
    fn extract_field_reads_kv_v2_nested_data() {
        let body = json!({"data": {"data": {"value": "sk-ant-xxx", "other": "y"}, "metadata": {}}});
        assert_eq!(
            extract_field(&body, "value"),
            Some("sk-ant-xxx".to_string())
        );
        assert_eq!(extract_field(&body, "missing"), None);
    }

    #[test]
    fn extract_keys_reads_list_response() {
        let body = json!({"data": {"keys": ["anthropic", "postgres/"]}});
        assert_eq!(
            extract_keys(&body),
            vec!["anthropic".to_string(), "postgres/".to_string()]
        );
        assert!(extract_keys(&json!({"data": {}})).is_empty());
    }

    #[test]
    fn urls_build_kv_v2_paths_and_trim_slashes() {
        let b = OpenBaoBackend::new(
            "http://openbao:8200/".into(),
            "t".into(),
            "secret".into(),
            "value".into(),
        );
        assert_eq!(
            b.data_url("occitan/anthropic"),
            "http://openbao:8200/v1/secret/data/occitan/anthropic"
        );
        assert_eq!(
            b.data_url("/occitan/anthropic"),
            "http://openbao:8200/v1/secret/data/occitan/anthropic"
        );
        assert_eq!(
            b.metadata_url("occitan/"),
            "http://openbao:8200/v1/secret/metadata/occitan/"
        );
    }
}
