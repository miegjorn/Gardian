use crate::backend::SecretBackend;
use crate::error::{GardianError, Result};
use crate::types::{SecretPath, SecretValue};
use async_trait::async_trait;
use std::process::Command;

/// A secrets backend that shells out to an external command.
/// `command_template` is a shell command with `{path}` as placeholder.
/// Example: `"pass show {path}"`, `"vault kv get -field=value {path}"`
pub struct SubprocessBackend {
    command_template: String,
}

impl SubprocessBackend {
    pub fn new(command_template: String) -> Self {
        Self { command_template }
    }

    fn build_command(&self, path: &str) -> (String, Vec<String>) {
        let cmd = self.command_template.replace("{path}", path);
        let mut parts = cmd.split_whitespace();
        let program = parts.next().unwrap_or("").to_string();
        let args: Vec<String> = parts.map(|s| s.to_string()).collect();
        (program, args)
    }
}

#[async_trait]
impl SecretBackend for SubprocessBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let (program, args) = self.build_command(&path.0);
        let output = Command::new(&program)
            .args(&args)
            .output()
            .map_err(|e| GardianError::BackendUnavailable(format!("subprocess failed: {}", e)))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(GardianError::SecretNotFound(format!(
                "{}: {}",
                path.0,
                stderr.trim()
            )));
        }

        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        Ok(SecretValue(value))
    }

    async fn list(&self, _prefix: &str) -> Result<Vec<SecretPath>> {
        // Subprocess backends don't support listing — return empty
        Ok(vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_command_substitutes_path() {
        let b = SubprocessBackend::new("pass show {path}".into());
        let (prog, args) = b.build_command("org/api/key");
        assert_eq!(prog, "pass");
        assert_eq!(args, vec!["show", "org/api/key"]);
    }

    #[test]
    fn build_command_handles_vault_template() {
        let b = SubprocessBackend::new("vault kv get -field=value {path}".into());
        let (prog, args) = b.build_command("secret/my-key");
        assert_eq!(prog, "vault");
        assert_eq!(args, vec!["kv", "get", "-field=value", "secret/my-key"]);
    }

    #[tokio::test]
    async fn list_returns_empty() {
        let b = SubprocessBackend::new("echo {path}".into());
        let paths = b.list("any/prefix").await.unwrap();
        assert!(paths.is_empty());
    }
}
