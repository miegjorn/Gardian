use gardian_core::auth::{ApiKeyAuth, AuthBackend, CallerIdentity};

#[tokio::test]
async fn valid_api_key_authenticates() {
    let auth = ApiKeyAuth::new(vec![("secret-key-123".into(), "org-scope".into())]);
    let identity = CallerIdentity::ApiKey("secret-key-123".into());
    let token = auth.authenticate(&identity).await.unwrap();
    assert!(!token.value.is_empty());
    assert!(token.expires_at > chrono::Utc::now());
}

#[tokio::test]
async fn invalid_api_key_fails() {
    let auth = ApiKeyAuth::new(vec![("secret-key-123".into(), "org-scope".into())]);
    let identity = CallerIdentity::ApiKey("wrong-key".into());
    let result = auth.authenticate(&identity).await;
    assert!(result.is_err());
}
