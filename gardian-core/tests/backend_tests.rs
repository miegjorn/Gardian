use gardian_core::backend::{EnvFileBackend, SecretBackend};
use gardian_core::types::SecretPath;
use std::io::Write;
use tempfile::NamedTempFile;

#[tokio::test]
async fn reads_secret_from_env_file() {
    let mut f = NamedTempFile::new().unwrap();
    writeln!(f, "ACME_AUTH_SERVICE_MYSQL_DB_PASSWORD=hunter2").unwrap();
    let backend = EnvFileBackend::new(f.path().to_path_buf());
    let path = SecretPath::new("acme", Some("auth-service"), "mysql", "db_password");
    let val = backend.get(&path).await.unwrap();
    assert_eq!(val.0, "hunter2");
}

#[tokio::test]
async fn missing_secret_returns_error() {
    let f = NamedTempFile::new().unwrap();
    let backend = EnvFileBackend::new(f.path().to_path_buf());
    let path = SecretPath::new("acme", Some("proj"), "role", "missing_key");
    let result = backend.get(&path).await;
    assert!(result.is_err());
}
