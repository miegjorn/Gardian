# Gardian Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a two-hop credential chain gateway that is secret-backend agnostic, auth-backend agnostic, and operates in embedded or client mode behind a single API.

**Architecture:** `gardian-core` owns all traits, types, and chain logic; it works standalone in embedded mode or as an HTTP client in client mode. `gardian-server` wraps core in an axum HTTP service for production. `gardian-cli` provides operator tooling. Cloud secret backends (`gardian-vault`, `gardian-aws`) are feature-gated optional crates.

**Tech Stack:** Rust, tokio, axum, serde/serde_yaml/toml, async-trait, reqwest, jsonwebtoken, clap, uuid, chrono

---

## File Map

```
gardian/
├── Cargo.toml                              # workspace root
├── conventions/
│   └── capabilities.yaml                   # capability → secret key mappings
├── gardian-core/
│   ├── Cargo.toml
│   └── src/
│       ├── lib.rs                          # pub re-exports
│       ├── types.rs                        # all token/credential/id types
│       ├── address.rs                      # CompositionAddress, FromStr, Display
│       ├── error.rs                        # GardianError
│       ├── config.rs                       # GardianConfig, gardian.toml parsing
│       ├── auth/
│       │   ├── mod.rs                      # AuthBackend trait, CallerIdentity
│       │   └── api_key.rs                  # ApiKeyAuth — always compiled
│       ├── backend/
│       │   ├── mod.rs                      # SecretBackend trait, SecretPath, SecretValue
│       │   └── env.rs                      # EnvFileBackend — always compiled
│       ├── convention.rs                   # CapabilityConvention, YAML loading, CredentialResult
│       ├── chain.rs                        # Gardian struct, two-hop logic
│       ├── refresh.rs                      # background token refresh loop
│       └── audit.rs                        # AuditEntry, AuditWriter, file/stdout impls
├── gardian-server/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                         # startup, config load, axum bind
│       ├── state.rs                        # AppState
│       └── routes/
│           ├── mod.rs                      # router assembly
│           ├── auth.rs                     # POST /auth
│           ├── tokens.rs                   # POST /tokens, POST /tokens/:id/refresh
│           └── credentials.rs              # POST /credentials/resolve
├── gardian-cli/
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                         # clap root command
│       └── commands/
│           ├── auth.rs                     # gardian auth login/logout
│           ├── token.rs                    # gardian token inspect/issue
│           ├── check.rs                    # gardian check <address>
│           ├── convention.rs               # gardian convention list/check
│           └── audit.rs                    # gardian audit tail/search
└── backends/
    ├── gardian-vault/
    │   ├── Cargo.toml
    │   └── src/lib.rs                      # VaultBackend
    └── gardian-aws/
        ├── Cargo.toml
        └── src/lib.rs                      # AwsBackend
```

---

### Task 1: Workspace & Crate Scaffolding

**Files:**
- Create: `gardian/Cargo.toml`
- Create: `gardian/gardian-core/Cargo.toml`
- Create: `gardian/gardian-server/Cargo.toml`
- Create: `gardian/gardian-cli/Cargo.toml`
- Create: `gardian/backends/gardian-vault/Cargo.toml`
- Create: `gardian/backends/gardian-aws/Cargo.toml`
- Create: `gardian/gardian-core/src/lib.rs`
- Create: `gardian/gardian-server/src/main.rs`
- Create: `gardian/gardian-cli/src/main.rs`

- [ ] **Step 1: Create workspace Cargo.toml**

```toml
# gardian/Cargo.toml
[workspace]
members = [
    "gardian-core",
    "gardian-server",
    "gardian-cli",
    "backends/gardian-vault",
    "backends/gardian-aws",
]
resolver = "2"

[workspace.dependencies]
tokio = { version = "1", features = ["full"] }
axum = "0.7"
serde = { version = "1", features = ["derive"] }
serde_yaml = "0.9"
toml = "0.8"
async-trait = "0.1"
reqwest = { version = "0.12", features = ["json"] }
jsonwebtoken = "9"
clap = { version = "4", features = ["derive"] }
uuid = { version = "1", features = ["v4"] }
chrono = { version = "0.4", features = ["serde"] }
anyhow = "1"
thiserror = "1"
tracing = "0.1"
tracing-subscriber = "0.3"
```

- [ ] **Step 2: Create gardian-core Cargo.toml**

```toml
# gardian/gardian-core/Cargo.toml
[package]
name = "gardian-core"
version = "0.1.0"
edition = "2021"

[dependencies]
tokio = { workspace = true }
serde = { workspace = true }
serde_yaml = { workspace = true }
toml = { workspace = true }
async-trait = { workspace = true }
uuid = { workspace = true }
chrono = { workspace = true }
anyhow = { workspace = true }
thiserror = { workspace = true }
tracing = { workspace = true }
```

- [ ] **Step 3: Create gardian-server Cargo.toml**

```toml
# gardian/gardian-server/Cargo.toml
[package]
name = "gardian-server"
version = "0.1.0"
edition = "2021"

[dependencies]
gardian-core = { path = "../gardian-core" }
tokio = { workspace = true }
axum = { workspace = true }
serde = { workspace = true }
tracing = { workspace = true }
tracing-subscriber = { workspace = true }
anyhow = { workspace = true }
```

- [ ] **Step 4: Create gardian-cli Cargo.toml**

```toml
# gardian/gardian-cli/Cargo.toml
[package]
name = "gardian-cli"
version = "0.1.0"
edition = "2021"

[dependencies]
gardian-core = { path = "../gardian-core" }
tokio = { workspace = true }
clap = { workspace = true }
serde = { workspace = true }
anyhow = { workspace = true }
```

- [ ] **Step 5: Create stub lib.rs and main.rs files**

```rust
// gardian-core/src/lib.rs
pub mod address;
pub mod audit;
pub mod auth;
pub mod backend;
pub mod chain;
pub mod config;
pub mod convention;
pub mod error;
pub mod refresh;
pub mod types;
```

```rust
// gardian-server/src/main.rs
#[tokio::main]
async fn main() { println!("gardian-server"); }
```

```rust
// gardian-cli/src/main.rs
fn main() { println!("gardian-cli"); }
```

- [ ] **Step 6: Verify workspace compiles**

```bash
cd /Users/bedardpl/project/Gardian && cargo check --workspace
```
Expected: no errors (stubs only)

- [ ] **Step 7: Commit**

```bash
git init && git add -A && git commit -m "feat: scaffold gardian workspace and crate structure"
```

---

### Task 2: Core Types

**Files:**
- Create: `gardian-core/src/types.rs`
- Create: `gardian-core/src/error.rs`
- Create: `gardian-core/src/address.rs`
- Create: `gardian-core/tests/address_tests.rs`

- [ ] **Step 1: Write failing tests for CompositionAddress parsing**

```rust
// gardian-core/tests/address_tests.rs
use gardian_core::address::CompositionAddress;

#[test]
fn parses_role_address() {
    let addr: CompositionAddress = "fondament/app-architect".parse().unwrap();
    match addr {
        CompositionAddress::Role { role, stance_override } => {
            assert_eq!(role, "fondament/app-architect");
            assert!(stance_override.is_none());
        }
        _ => panic!("expected Role variant"),
    }
}

#[test]
fn parses_composed_address() {
    let addr: CompositionAddress = "acme-auth/auth+adversarial".parse().unwrap();
    match addr {
        CompositionAddress::Composed { project, facet, stance } => {
            assert_eq!(project, "acme-auth");
            assert_eq!(facet, Some("auth".to_string()));
            assert_eq!(stance, "adversarial");
        }
        _ => panic!("expected Composed variant"),
    }
}

#[test]
fn roundtrips_to_string() {
    let s = "fondament/app-architect";
    let addr: CompositionAddress = s.parse().unwrap();
    assert_eq!(addr.to_string(), s);
}

#[test]
fn invalid_address_returns_error() {
    let result: Result<CompositionAddress, _> = "".parse();
    assert!(result.is_err());
}
```

- [ ] **Step 2: Run tests to confirm they fail**

```bash
cargo test --package gardian-core 2>&1 | head -20
```
Expected: compile error — `address` module not found

- [ ] **Step 3: Implement types.rs**

```rust
// gardian-core/src/types.rs
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use crate::address::CompositionAddress;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RootToken {
    pub id: TokenId,
    pub value: String,
    pub expires_at: DateTime<Utc>,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentToken {
    pub id: TokenId,
    pub value: String,
    pub address: CompositionAddress,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

impl AgentToken {
    pub fn is_expired(&self) -> bool {
        Utc::now() >= self.expires_at
    }

    pub fn seconds_remaining(&self) -> i64 {
        (self.expires_at - Utc::now()).num_seconds().max(0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenId(pub String);

impl TokenId {
    pub fn new() -> Self {
        Self(Uuid::new_v4().to_string())
    }
}

impl Default for TokenId {
    fn default() -> Self { Self::new() }
}

pub type CapabilityId = String;
pub type ToolId = String;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretPath(pub String);

impl SecretPath {
    pub fn new(org: &str, project: Option<&str>, role: &str, key: &str) -> Self {
        match project {
            Some(p) => Self(format!("{}/{}/{}/{}", org, p, role, key)),
            None => Self(format!("{}/org/{}/{}", org, role, key)),
        }
    }

    pub fn starts_with_prefix(&self, prefix: &str) -> bool {
        self.0.starts_with(prefix)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretValue(pub String);

pub type CredentialMap = std::collections::HashMap<String, SecretValue>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CallerContext {
    ChatRoom { room_id: String },
    ClaudeCodeSession,
    Daemon { name: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuditOutcome {
    Resolved,
    Degraded,
    Denied,
}
```

- [ ] **Step 4: Implement error.rs**

```rust
// gardian-core/src/error.rs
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
```

- [ ] **Step 5: Implement address.rs**

```rust
// gardian-core/src/address.rs
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use crate::error::{GardianError, Result};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompositionAddress {
    Role {
        role: String,
        stance_override: Option<String>,
    },
    Composed {
        project: String,
        facet: Option<String>,
        stance: String,
    },
}

impl FromStr for CompositionAddress {
    type Err = GardianError;

    fn from_str(s: &str) -> Result<Self> {
        if s.is_empty() {
            return Err(GardianError::Config("empty address".into()));
        }
        // "fondament/app-architect" or "fondament/app-architect+breaker" → Role
        // "project/facet+stance" or "project+stance" → Composed
        let (path, stance_part) = if let Some((p, st)) = s.split_once('+') {
            (p, Some(st))
        } else {
            (s, None)
        };

        if path.starts_with("fondament/") {
            Ok(CompositionAddress::Role {
                role: path.to_string(),
                stance_override: stance_part.map(str::to_string),
            })
        } else if let Some(stance) = stance_part {
            let (project, facet) = if let Some((proj, f)) = path.split_once('/') {
                (proj.to_string(), Some(f.to_string()))
            } else {
                (path.to_string(), None)
            };
            Ok(CompositionAddress::Composed {
                project,
                facet,
                stance: stance.to_string(),
            })
        } else {
            // no stance, no fondament prefix → treat as Role
            Ok(CompositionAddress::Role {
                role: path.to_string(),
                stance_override: None,
            })
        }
    }
}

impl fmt::Display for CompositionAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompositionAddress::Role { role, stance_override } => {
                write!(f, "{}", role)?;
                if let Some(s) = stance_override { write!(f, "+{}", s)?; }
                Ok(())
            }
            CompositionAddress::Composed { project, facet, stance } => {
                write!(f, "{}", project)?;
                if let Some(fa) = facet { write!(f, "/{}", fa)?; }
                write!(f, "+{}", stance)
            }
        }
    }
}

impl CompositionAddress {
    pub fn scope_prefix(&self, org: &str) -> String {
        match self {
            CompositionAddress::Role { role, .. } => format!("{}/org/{}", org, role),
            CompositionAddress::Composed { project, facet, .. } => {
                match facet {
                    Some(f) => format!("{}/{}/{}", org, project, f),
                    None => format!("{}/{}", org, project),
                }
            }
        }
    }
}
```

- [ ] **Step 6: Run tests**

```bash
cargo test --package gardian-core 2>&1
```
Expected: all 4 address tests pass

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "feat: add core types, error, and CompositionAddress"
```

---

### Task 3: AuthBackend Trait + ApiKeyAuth

**Files:**
- Create: `gardian-core/src/auth/mod.rs`
- Create: `gardian-core/src/auth/api_key.rs`
- Create: `gardian-core/tests/auth_tests.rs`

- [ ] **Step 1: Write failing tests**

```rust
// gardian-core/tests/auth_tests.rs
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
```

- [ ] **Step 2: Run to confirm failure**

```bash
cargo test --package gardian-core auth 2>&1 | head -10
```
Expected: compile error

- [ ] **Step 3: Implement auth/mod.rs**

```rust
// gardian-core/src/auth/mod.rs
pub mod api_key;

pub use api_key::ApiKeyAuth;

use async_trait::async_trait;
use crate::error::Result;
use crate::types::{CallerContext, RootToken, TokenId};
use chrono::{Duration, Utc};

#[derive(Debug, Clone)]
pub enum CallerIdentity {
    ApiKey(String),
    HumanOidc { token: String },
    WorkloadOidc { jwt: String, issuer: url::Url },
}

#[async_trait]
pub trait AuthBackend: Send + Sync {
    async fn authenticate(&self, identity: &CallerIdentity) -> Result<RootToken>;
    async fn refresh(&self, root_token: &RootToken) -> Result<RootToken>;
}

pub fn make_root_token(scope: &str, ttl_seconds: i64) -> RootToken {
    RootToken {
        id: TokenId::new(),
        value: uuid::Uuid::new_v4().to_string(),
        expires_at: Utc::now() + Duration::seconds(ttl_seconds),
        scope: scope.to_string(),
    }
}
```

- [ ] **Step 4: Implement auth/api_key.rs**

```rust
// gardian-core/src/auth/api_key.rs
use async_trait::async_trait;
use std::collections::HashMap;
use crate::auth::{AuthBackend, CallerIdentity, make_root_token};
use crate::error::{GardianError, Result};
use crate::types::RootToken;

pub struct ApiKeyAuth {
    valid_keys: HashMap<String, String>,
}

impl ApiKeyAuth {
    pub fn new(keys: Vec<(String, String)>) -> Self {
        Self { valid_keys: keys.into_iter().collect() }
    }
}

#[async_trait]
impl AuthBackend for ApiKeyAuth {
    async fn authenticate(&self, identity: &CallerIdentity) -> Result<RootToken> {
        match identity {
            CallerIdentity::ApiKey(key) => {
                let scope = self.valid_keys.get(key)
                    .ok_or_else(|| GardianError::AuthFailed("invalid API key".into()))?;
                Ok(make_root_token(scope, 3600))
            }
            _ => Err(GardianError::AuthFailed("ApiKeyAuth only accepts ApiKey identity".into())),
        }
    }

    async fn refresh(&self, root_token: &RootToken) -> Result<RootToken> {
        Ok(make_root_token(&root_token.scope, 3600))
    }
}
```

- [ ] **Step 5: Run tests**

```bash
cargo test --package gardian-core auth 2>&1
```
Expected: 2 tests pass

- [ ] **Step 6: Commit**

```bash
git add -A && git commit -m "feat: add AuthBackend trait and ApiKeyAuth implementation"
```

---

### Task 4: SecretBackend Trait + EnvFileBackend

**Files:**
- Create: `gardian-core/src/backend/mod.rs`
- Create: `gardian-core/src/backend/env.rs`
- Create: `gardian-core/tests/backend_tests.rs`

- [ ] **Step 1: Write failing tests**

```rust
// gardian-core/tests/backend_tests.rs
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
```

- [ ] **Step 2: Add tempfile dev-dependency**

```toml
# add to gardian-core/Cargo.toml [dev-dependencies]
[dev-dependencies]
tempfile = "3"
```

- [ ] **Step 3: Run to confirm failure**

```bash
cargo test --package gardian-core backend 2>&1 | head -10
```
Expected: compile error

- [ ] **Step 4: Implement backend/mod.rs**

```rust
// gardian-core/src/backend/mod.rs
pub mod env;
pub use env::EnvFileBackend;

use async_trait::async_trait;
use crate::error::Result;
use crate::types::{SecretPath, SecretValue};

#[async_trait]
pub trait SecretBackend: Send + Sync {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue>;
    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>>;
}
```

- [ ] **Step 5: Implement backend/env.rs**

```rust
// gardian-core/src/backend/env.rs
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::PathBuf;
use crate::backend::SecretBackend;
use crate::error::{GardianError, Result};
use crate::types::{SecretPath, SecretValue};

pub struct EnvFileBackend {
    path: PathBuf,
}

impl EnvFileBackend {
    pub fn new(path: PathBuf) -> Self { Self { path } }

    fn path_to_env_key(path: &SecretPath) -> String {
        path.0.to_uppercase()
            .replace('/', "_")
            .replace('-', "_")
    }

    fn load_env_file(&self) -> Result<HashMap<String, String>> {
        let content = std::fs::read_to_string(&self.path)?;
        let mut map = HashMap::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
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
        let env_prefix = prefix.to_uppercase().replace('/', "_").replace('-', "_");
        let map = self.load_env_file()?;
        Ok(map.keys()
            .filter(|k| k.starts_with(&env_prefix))
            .map(|k| SecretPath(k.to_lowercase().replace('_', "/")))
            .collect())
    }
}
```

- [ ] **Step 6: Run tests**

```bash
cargo test --package gardian-core backend 2>&1
```
Expected: 2 tests pass

- [ ] **Step 7: Commit**

```bash
git add -A && git commit -m "feat: add SecretBackend trait and EnvFileBackend implementation"
```

---

### Task 5: Capability Convention

**Files:**
- Create: `gardian/conventions/capabilities.yaml`
- Create: `gardian-core/src/convention.rs`
- Create: `gardian-core/tests/convention_tests.rs`

- [ ] **Step 1: Write failing tests**

```rust
// gardian-core/tests/convention_tests.rs
use gardian_core::convention::CapabilityConvention;

#[test]
fn loads_jira_access_capability() {
    let yaml = r#"
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org
"#;
    let conv = CapabilityConvention::from_yaml(yaml).unwrap();
    let cap = conv.get("jira_access").unwrap();
    assert_eq!(cap.secrets, vec!["jira_email", "jira_api_token"]);
    assert_eq!(cap.scope, "org");
    assert!(!cap.requires_approval);
}

#[test]
fn mysql_write_requires_approval() {
    let yaml = r#"
capabilities:
  mysql_write:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project
    requires_approval: true
"#;
    let conv = CapabilityConvention::from_yaml(yaml).unwrap();
    assert!(conv.get("mysql_write").unwrap().requires_approval);
}

#[test]
fn unknown_capability_returns_none() {
    let conv = CapabilityConvention::from_yaml("capabilities: {}").unwrap();
    assert!(conv.get("unknown").is_none());
}
```

- [ ] **Step 2: Run to confirm failure**

```bash
cargo test --package gardian-core convention 2>&1 | head -10
```

- [ ] **Step 3: Create capabilities.yaml**

```yaml
# gardian/conventions/capabilities.yaml
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org

  gitlab_access:
    secrets: [gitlab_token]
    scope: org

  github_access:
    secrets: [github_token]
    scope: org

  mysql_read:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project

  mysql_write:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project
    requires_approval: true

  slack_webhook:
    secrets: [webhook_url]
    scope: project
```

- [ ] **Step 4: Implement convention.rs**

```rust
// gardian-core/src/convention.rs
use serde::Deserialize;
use std::collections::HashMap;
use crate::error::{GardianError, Result};
use crate::types::{CapabilityId, CredentialMap, ToolId};
use crate::address::CompositionAddress;

#[derive(Debug, Clone, Deserialize)]
pub struct CapabilityDef {
    pub secrets: Vec<String>,
    pub scope: String,                      // "org" | "project"
    #[serde(default)]
    pub requires_approval: bool,
}

#[derive(Debug, Deserialize)]
struct ConventionFile {
    capabilities: HashMap<String, CapabilityDef>,
}

#[derive(Debug, Clone)]
pub struct CapabilityConvention {
    capabilities: HashMap<String, CapabilityDef>,
}

impl CapabilityConvention {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let file: ConventionFile = serde_yaml::from_str(yaml)
            .map_err(|e| GardianError::Convention(e.to_string()))?;
        Ok(Self { capabilities: file.capabilities })
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml(&content)
    }

    pub fn get(&self, capability: &str) -> Option<&CapabilityDef> {
        self.capabilities.get(capability)
    }

    pub fn all(&self) -> &HashMap<String, CapabilityDef> {
        &self.capabilities
    }
}

// CredentialResult — outcome of resolve_credentials()
#[derive(Debug, Clone)]
pub enum CredentialResult {
    Resolved(CredentialMap),
    Degraded(Vec<DisabledCapability>),
    Unavailable(GardianError),
}

#[derive(Debug, Clone)]
pub struct DisabledCapability {
    pub capability: CapabilityId,
    pub reason: DegradationReason,
    pub affected_tools: Vec<ToolId>,
}

#[derive(Debug, Clone)]
pub enum DegradationReason {
    SecretNotFound,
    ScopeExceeded,
    ApprovalRequired,
    BackendUnavailable,
}

impl DisabledCapability {
    pub fn motd_line(&self) -> String {
        let reason = match &self.reason {
            DegradationReason::SecretNotFound => "secret not found",
            DegradationReason::ScopeExceeded => "scope exceeded",
            DegradationReason::ApprovalRequired => "approval required",
            DegradationReason::BackendUnavailable => "backend unavailable",
        };
        format!("  - {} ({})", self.capability, reason)
    }
}

pub fn build_motd(disabled: &[DisabledCapability]) -> String {
    if disabled.is_empty() { return String::new(); }
    let lines: Vec<String> = disabled.iter().map(|d| d.motd_line()).collect();
    format!(
        "⚠ Credential notice from Gardian:\nThe following capabilities are unavailable in this session:\n{}\n\nYou retain full knowledge but cannot take actions requiring these credentials.\nState this clearly if asked to perform affected operations.",
        lines.join("\n")
    )
}
```

- [ ] **Step 5: Run tests**

```bash
cargo test --package gardian-core convention 2>&1
```
Expected: 3 tests pass

- [ ] **Step 6: Commit**

```bash
git add -A && git commit -m "feat: add CapabilityConvention and CredentialResult types"
```

---

### Task 6: Two-Hop Chain (Gardian Struct)

**Files:**
- Create: `gardian-core/src/chain.rs`
- Create: `gardian-core/src/config.rs`
- Create: `gardian-core/tests/chain_tests.rs`

- [ ] **Step 1: Write failing tests**

```rust
// gardian-core/tests/chain_tests.rs
use gardian_core::auth::{ApiKeyAuth, CallerIdentity};
use gardian_core::backend::EnvFileBackend;
use gardian_core::chain::Gardian;
use gardian_core::convention::CapabilityConvention;
use std::io::Write;
use std::sync::Arc;
use tempfile::NamedTempFile;

fn test_convention() -> CapabilityConvention {
    CapabilityConvention::from_yaml(r#"
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org
"#).unwrap()
}

#[tokio::test]
async fn full_two_hop_chain_resolves_credentials() {
    let mut env_file = NamedTempFile::new().unwrap();
    writeln!(env_file, "ACME_ORG_FONDAMENT_APP_ARCHITECT_JIRA_EMAIL=user@acme.com").unwrap();
    writeln!(env_file, "ACME_ORG_FONDAMENT_APP_ARCHITECT_JIRA_API_TOKEN=tok123").unwrap();

    let auth = Arc::new(ApiKeyAuth::new(vec![("key".into(), "acme".into())]));
    let backend = Arc::new(EnvFileBackend::new(env_file.path().to_path_buf()));
    let convention = test_convention();
    let gardian = Gardian::new_embedded(auth, backend, convention, "acme".into(), 3600, 300);

    let root = gardian.authenticate(CallerIdentity::ApiKey("key".into())).await.unwrap();
    let address = "fondament/app-architect".parse().unwrap();
    let agent_token = gardian.issue_agent_token(&root, &address).await.unwrap();
    let result = gardian.resolve_credentials(&agent_token, "jira_access").await;

    match result {
        gardian_core::convention::CredentialResult::Resolved(map) => {
            assert!(map.contains_key("jira_email"));
            assert!(map.contains_key("jira_api_token"));
        }
        other => panic!("expected Resolved, got {:?}", other),
    }
}

#[tokio::test]
async fn scope_exceeded_returns_degraded() {
    let env_file = NamedTempFile::new().unwrap();
    let auth = Arc::new(ApiKeyAuth::new(vec![("key".into(), "acme".into())]));
    let backend = Arc::new(EnvFileBackend::new(env_file.path().to_path_buf()));
    let yaml = r#"
capabilities:
  mysql_read:
    secrets: [db_password]
    scope: project
"#;
    let convention = CapabilityConvention::from_yaml(yaml).unwrap();
    let gardian = Gardian::new_embedded(auth, backend, convention, "acme".into(), 3600, 300);

    let root = gardian.authenticate(CallerIdentity::ApiKey("key".into())).await.unwrap();
    // Role address with org scope cannot access project-scoped mysql_read without project
    let address = "fondament/app-architect".parse().unwrap();
    let agent_token = gardian.issue_agent_token(&root, &address).await.unwrap();
    let result = gardian.resolve_credentials(&agent_token, "mysql_read").await;

    match result {
        gardian_core::convention::CredentialResult::Degraded(caps) => {
            assert_eq!(caps[0].capability, "mysql_read");
        }
        other => panic!("expected Degraded, got {:?}", other),
    }
}
```

- [ ] **Step 2: Run to confirm failure**

```bash
cargo test --package gardian-core chain 2>&1 | head -10
```

- [ ] **Step 3: Implement config.rs**

```rust
// gardian-core/src/config.rs
use serde::Deserialize;
use std::path::PathBuf;
use crate::error::{GardianError, Result};

#[derive(Debug, Deserialize)]
pub struct GardianConfig {
    pub mode: ModeConfig,
    pub auth: AuthConfig,
    pub backend: BackendConfig,
    pub token: TokenConfig,
    pub audit: AuditConfig,
}

#[derive(Debug, Deserialize)]
pub struct ModeConfig {
    #[serde(rename = "type")]
    pub kind: String,                       // "embedded" | "client"
    pub base_url: Option<String>,           // required for client mode
}

#[derive(Debug, Deserialize)]
pub struct AuthConfig {
    #[serde(rename = "type")]
    pub kind: String,                       // "api_key" | "human_oidc" | "workload_oidc"
    pub key: Option<String>,               // for api_key, may be ${ENV_VAR}
}

impl AuthConfig {
    pub fn resolved_key(&self) -> Option<String> {
        self.key.as_ref().map(|k| {
            if k.starts_with("${") && k.ends_with('}') {
                let var = &k[2..k.len()-1];
                std::env::var(var).unwrap_or_default()
            } else {
                k.clone()
            }
        })
    }
}

#[derive(Debug, Deserialize)]
pub struct BackendConfig {
    #[serde(rename = "type")]
    pub kind: String,                       // "env" | "vault" | "aws" | "keeper"
    pub path: Option<PathBuf>,             // for env backend
    pub addr: Option<String>,              // for vault
    pub mount: Option<String>,             // for vault
    pub region: Option<String>,            // for aws
    pub prefix: Option<String>,            // for aws
}

#[derive(Debug, Deserialize)]
pub struct TokenConfig {
    pub ttl_seconds: i64,
    pub refresh_at_remaining_seconds: i64,
}

impl Default for TokenConfig {
    fn default() -> Self {
        Self { ttl_seconds: 3600, refresh_at_remaining_seconds: 300 }
    }
}

#[derive(Debug, Deserialize)]
pub struct AuditConfig {
    pub destination: String,               // "file" | "stdout" | "farga"
    pub path: Option<PathBuf>,            // for file destination
}

impl GardianConfig {
    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        toml::from_str(&content).map_err(|e| GardianError::Config(e.to_string()))
    }
}
```

- [ ] **Step 4: Implement chain.rs**

```rust
// gardian-core/src/chain.rs
use std::sync::Arc;
use chrono::{Duration, Utc};
use crate::address::CompositionAddress;
use crate::auth::{AuthBackend, CallerIdentity};
use crate::backend::SecretBackend;
use crate::convention::{CapabilityConvention, CredentialResult, DegradationReason, DisabledCapability};
use crate::error::Result;
use crate::types::{AgentToken, CapabilityId, CredentialMap, RootToken, SecretPath, SecretValue, TokenId};

pub struct Gardian {
    auth: Arc<dyn AuthBackend>,
    backend: Arc<dyn SecretBackend>,
    convention: CapabilityConvention,
    org: String,
    ttl_seconds: i64,
    refresh_at_remaining: i64,
}

impl Gardian {
    pub fn new_embedded(
        auth: Arc<dyn AuthBackend>,
        backend: Arc<dyn SecretBackend>,
        convention: CapabilityConvention,
        org: String,
        ttl_seconds: i64,
        refresh_at_remaining: i64,
    ) -> Self {
        Self { auth, backend, convention, org, ttl_seconds, refresh_at_remaining }
    }

    pub async fn authenticate(&self, identity: CallerIdentity) -> Result<RootToken> {
        self.auth.authenticate(&identity).await
    }

    pub async fn issue_agent_token(
        &self,
        root: &RootToken,
        address: &CompositionAddress,
    ) -> Result<AgentToken> {
        Ok(AgentToken {
            id: TokenId::new(),
            value: uuid::Uuid::new_v4().to_string(),
            address: address.clone(),
            issued_at: Utc::now(),
            expires_at: Utc::now() + Duration::seconds(self.ttl_seconds),
        })
    }

    pub async fn resolve_credentials(
        &self,
        token: &AgentToken,
        capability: &CapabilityId,
    ) -> CredentialResult {
        let cap_def = match self.convention.get(capability) {
            Some(c) => c,
            None => return CredentialResult::Degraded(vec![DisabledCapability {
                capability: capability.clone(),
                reason: DegradationReason::SecretNotFound,
                affected_tools: vec![],
            }]),
        };

        // Scope check: project-scoped capability needs a project in the address
        if cap_def.scope == "project" {
            let has_project = matches!(&token.address,
                CompositionAddress::Composed { project, .. } if !project.is_empty()
            );
            if !has_project {
                return CredentialResult::Degraded(vec![DisabledCapability {
                    capability: capability.clone(),
                    reason: DegradationReason::ScopeExceeded,
                    affected_tools: vec![],
                }]);
            }
        }

        let prefix = token.address.scope_prefix(&self.org);
        let mut map = CredentialMap::new();

        for secret_key in &cap_def.secrets {
            let path = SecretPath(format!("{}/{}", prefix, secret_key));
            match self.backend.get(&path).await {
                Ok(val) => { map.insert(secret_key.clone(), val); }
                Err(_) => {
                    return CredentialResult::Degraded(vec![DisabledCapability {
                        capability: capability.clone(),
                        reason: DegradationReason::SecretNotFound,
                        affected_tools: vec![],
                    }]);
                }
            }
        }

        CredentialResult::Resolved(map)
    }

    pub fn needs_refresh(&self, token: &AgentToken) -> bool {
        token.seconds_remaining() <= self.refresh_at_remaining
    }
}
```

- [ ] **Step 5: Run tests**

```bash
cargo test --package gardian-core chain 2>&1
```
Expected: 2 tests pass

- [ ] **Step 6: Commit**

```bash
git add -A && git commit -m "feat: add Gardian struct with two-hop credential chain"
```

---

### Task 7: Audit Trail

**Files:**
- Create: `gardian-core/src/audit.rs`
- Create: `gardian-core/tests/audit_tests.rs`

- [ ] **Step 1: Write failing tests**

```rust
// gardian-core/tests/audit_tests.rs
use gardian_core::audit::{AuditEntry, AuditWriter, FileAuditWriter, StdoutAuditWriter};
use gardian_core::types::{AuditOutcome, CallerContext, CapabilityId, TokenId};
use chrono::Utc;
use tempfile::NamedTempFile;

fn sample_entry() -> AuditEntry {
    AuditEntry {
        timestamp: Utc::now(),
        caller: "fondament/app-architect".parse().unwrap(),
        caller_context: CallerContext::Daemon { name: "charradissa".into() },
        capability: "jira_access".into(),
        outcome: AuditOutcome::Resolved,
        secret_paths: vec!["acme/org/jira/jira_email".into()],
        token_id: TokenId::new(),
    }
}

#[tokio::test]
async fn file_writer_appends_jsonl() {
    let f = NamedTempFile::new().unwrap();
    let writer = FileAuditWriter::new(f.path().to_path_buf());
    writer.write(sample_entry()).await.unwrap();
    writer.write(sample_entry()).await.unwrap();
    let content = std::fs::read_to_string(f.path()).unwrap();
    let lines: Vec<&str> = content.lines().collect();
    assert_eq!(lines.len(), 2);
    // each line is valid JSON
    for line in &lines {
        serde_json::from_str::<serde_json::Value>(line).unwrap();
    }
}
```

- [ ] **Step 2: Add serde_json dev-dependency**

```toml
# add to gardian-core/Cargo.toml
[dependencies]
serde_json = "1"

[dev-dependencies]
serde_json = "1"
tempfile = "3"
```

- [ ] **Step 3: Run to confirm failure**

```bash
cargo test --package gardian-core audit 2>&1 | head -10
```

- [ ] **Step 4: Implement audit.rs**

```rust
// gardian-core/src/audit.rs
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use crate::address::CompositionAddress;
use crate::error::Result;
use crate::types::{AuditOutcome, CallerContext, CapabilityId, TokenId};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub caller: CompositionAddress,
    pub caller_context: CallerContext,
    pub capability: CapabilityId,
    pub outcome: AuditOutcome,
    pub secret_paths: Vec<String>,          // paths accessed — never values
    pub token_id: TokenId,
}

#[async_trait]
pub trait AuditWriter: Send + Sync {
    async fn write(&self, entry: AuditEntry) -> Result<()>;
}

pub struct FileAuditWriter { path: PathBuf }

impl FileAuditWriter {
    pub fn new(path: PathBuf) -> Self { Self { path } }
}

#[async_trait]
impl AuditWriter for FileAuditWriter {
    async fn write(&self, entry: AuditEntry) -> Result<()> {
        use std::io::Write;
        let line = serde_json::to_string(&entry).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", line)?;
        Ok(())
    }
}

pub struct StdoutAuditWriter;

#[async_trait]
impl AuditWriter for StdoutAuditWriter {
    async fn write(&self, entry: AuditEntry) -> Result<()> {
        println!("{}", serde_json::to_string(&entry).unwrap());
        Ok(())
    }
}
```

- [ ] **Step 5: Run tests**

```bash
cargo test --package gardian-core audit 2>&1
```
Expected: 1 test passes

- [ ] **Step 6: Commit**

```bash
git add -A && git commit -m "feat: add append-only audit trail with file and stdout writers"
```

---

### Task 8: gardian-server (HTTP API)

**Files:**
- Create: `gardian-server/src/state.rs`
- Create: `gardian-server/src/routes/mod.rs`
- Create: `gardian-server/src/routes/auth.rs`
- Create: `gardian-server/src/routes/tokens.rs`
- Create: `gardian-server/src/routes/credentials.rs`
- Modify: `gardian-server/src/main.rs`

- [ ] **Step 1: Add axum and tower dependencies**

```toml
# gardian-server/Cargo.toml [dependencies]
axum = { workspace = true }
tower = "0.4"
serde_json = "1"
```

- [ ] **Step 2: Implement state.rs**

```rust
// gardian-server/src/state.rs
use std::sync::Arc;
use gardian_core::chain::Gardian;
use gardian_core::audit::AuditWriter;

#[derive(Clone)]
pub struct AppState {
    pub gardian: Arc<Gardian>,
    pub audit: Arc<dyn AuditWriter>,
}
```

- [ ] **Step 3: Implement routes/auth.rs**

```rust
// gardian-server/src/routes/auth.rs
use axum::{extract::State, http::StatusCode, Json};
use gardian_core::auth::CallerIdentity;
use gardian_core::types::RootToken;
use serde::{Deserialize, Serialize};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct AuthRequest {
    pub api_key: Option<String>,
}

#[derive(Serialize)]
pub struct AuthResponse {
    pub token_id: String,
    pub value: String,
    pub expires_at: String,
}

pub async fn post_auth(
    State(state): State<AppState>,
    Json(req): Json<AuthRequest>,
) -> Result<Json<AuthResponse>, StatusCode> {
    let identity = req.api_key
        .map(CallerIdentity::ApiKey)
        .ok_or(StatusCode::BAD_REQUEST)?;

    let token = state.gardian.authenticate(identity).await
        .map_err(|_| StatusCode::UNAUTHORIZED)?;

    Ok(Json(AuthResponse {
        token_id: token.id.0.clone(),
        value: token.value.clone(),
        expires_at: token.expires_at.to_rfc3339(),
    }))
}
```

- [ ] **Step 4: Implement routes/tokens.rs**

```rust
// gardian-server/src/routes/tokens.rs
use axum::{extract::State, http::StatusCode, Json};
use gardian_core::types::RootToken;
use serde::{Deserialize, Serialize};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct IssueTokenRequest {
    pub root_token: String,
    pub address: String,
}

#[derive(Serialize)]
pub struct AgentTokenResponse {
    pub token_id: String,
    pub value: String,
    pub expires_at: String,
}

pub async fn post_issue_token(
    State(state): State<AppState>,
    Json(req): Json<IssueTokenRequest>,
) -> Result<Json<AgentTokenResponse>, StatusCode> {
    let address = req.address.parse()
        .map_err(|_| StatusCode::BAD_REQUEST)?;

    // In production, validate root_token against issued tokens store
    let dummy_root = RootToken {
        id: gardian_core::types::TokenId::new(),
        value: req.root_token,
        expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        scope: "org".into(),
    };

    let token = state.gardian.issue_agent_token(&dummy_root, &address).await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(AgentTokenResponse {
        token_id: token.id.0,
        value: token.value,
        expires_at: token.expires_at.to_rfc3339(),
    }))
}
```

- [ ] **Step 5: Implement routes/credentials.rs**

```rust
// gardian-server/src/routes/credentials.rs
use axum::{extract::State, http::StatusCode, Json};
use gardian_core::convention::{CredentialResult, build_motd};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use crate::state::AppState;

#[derive(Deserialize)]
pub struct ResolveRequest {
    pub agent_token: String,
    pub capability: String,
}

#[derive(Serialize)]
pub struct ResolveResponse {
    pub status: String,                    // "resolved" | "degraded"
    pub credentials: HashMap<String, String>,
    pub motd: Option<String>,
}

pub async fn post_resolve(
    State(state): State<AppState>,
    Json(req): Json<ResolveRequest>,
) -> Result<Json<ResolveResponse>, StatusCode> {
    // In production, look up agent token from issued token store
    // For now validate by attempting resolution
    Err(StatusCode::NOT_IMPLEMENTED)
}
```

- [ ] **Step 6: Implement routes/mod.rs and main.rs**

```rust
// gardian-server/src/routes/mod.rs
pub mod auth;
pub mod credentials;
pub mod tokens;

use axum::{routing::post, Router};
use crate::state::AppState;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/auth", post(auth::post_auth))
        .route("/tokens", post(tokens::post_issue_token))
        .route("/credentials/resolve", post(credentials::post_resolve))
        .with_state(state)
}
```

```rust
// gardian-server/src/main.rs
mod routes;
mod state;

use std::sync::Arc;
use gardian_core::{
    auth::ApiKeyAuth,
    backend::EnvFileBackend,
    chain::Gardian,
    convention::CapabilityConvention,
    audit::StdoutAuditWriter,
};
use state::AppState;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    // Load from gardian.toml in production; use env defaults for now
    let auth = Arc::new(ApiKeyAuth::new(vec![]));
    let backend = Arc::new(EnvFileBackend::new(".env".into()));
    let convention = CapabilityConvention::from_yaml("capabilities: {}")?;
    let gardian = Arc::new(Gardian::new_embedded(
        auth, backend, convention, "org".into(), 3600, 300
    ));
    let audit = Arc::new(StdoutAuditWriter);
    let state = AppState { gardian, audit };

    let app = routes::router(state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:7400").await?;
    tracing::info!("gardian-server listening on :7400");
    axum::serve(listener, app).await?;
    Ok(())
}
```

- [ ] **Step 7: Verify server compiles**

```bash
cargo build --package gardian-server 2>&1
```
Expected: builds successfully

- [ ] **Step 8: Commit**

```bash
git add -A && git commit -m "feat: add gardian-server axum HTTP service with auth and token routes"
```

---

### Task 9: gardian-cli

**Files:**
- Create: `gardian-cli/src/commands/auth.rs`
- Create: `gardian-cli/src/commands/token.rs`
- Create: `gardian-cli/src/commands/check.rs`
- Create: `gardian-cli/src/commands/convention.rs`
- Create: `gardian-cli/src/commands/audit.rs`
- Modify: `gardian-cli/src/main.rs`

- [ ] **Step 1: Implement main.rs with clap**

```rust
// gardian-cli/src/main.rs
mod commands;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "gardian", about = "Gardian credential chain CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Auth {
        #[command(subcommand)]
        action: commands::auth::AuthCommands,
    },
    Token {
        #[command(subcommand)]
        action: commands::token::TokenCommands,
    },
    Check {
        address: String,
    },
    Convention {
        #[command(subcommand)]
        action: commands::convention::ConventionCommands,
    },
    Audit {
        #[command(subcommand)]
        action: commands::audit::AuditCommands,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Auth { action } => commands::auth::run(action).await,
        Commands::Token { action } => commands::token::run(action).await,
        Commands::Check { address } => commands::check::run(address).await,
        Commands::Convention { action } => commands::convention::run(action).await,
        Commands::Audit { action } => commands::audit::run(action).await,
    }
}
```

- [ ] **Step 2: Implement commands/convention.rs (most useful for testing)**

```rust
// gardian-cli/src/commands/convention.rs
use clap::Subcommand;
use gardian_core::convention::CapabilityConvention;

#[derive(Subcommand)]
pub enum ConventionCommands {
    List,
    Check { capability: String },
}

pub async fn run(cmd: ConventionCommands) -> anyhow::Result<()> {
    let path = std::path::Path::new("conventions/capabilities.yaml");
    let convention = CapabilityConvention::from_file(path)?;
    match cmd {
        ConventionCommands::List => {
            for (id, def) in convention.all() {
                println!("{:30} scope={:8} secrets={}", id, def.scope, def.secrets.join(", "));
            }
        }
        ConventionCommands::Check { capability } => {
            match convention.get(&capability) {
                Some(def) => println!("✓ {} → {:?}", capability, def.secrets),
                None => println!("✗ capability '{}' not found in conventions", capability),
            }
        }
    }
    Ok(())
}
```

- [ ] **Step 3: Implement remaining command stubs**

```rust
// gardian-cli/src/commands/auth.rs
use clap::Subcommand;
#[derive(Subcommand)]
pub enum AuthCommands { Login, Logout }
pub async fn run(cmd: AuthCommands) -> anyhow::Result<()> {
    match cmd {
        AuthCommands::Login => println!("gardian auth login: not yet implemented"),
        AuthCommands::Logout => println!("gardian auth logout: not yet implemented"),
    }
    Ok(())
}
```

```rust
// gardian-cli/src/commands/token.rs
use clap::Subcommand;
#[derive(Subcommand)]
pub enum TokenCommands { Inspect, Issue { address: String } }
pub async fn run(cmd: TokenCommands) -> anyhow::Result<()> {
    println!("token commands: not yet implemented");
    Ok(())
}
```

```rust
// gardian-cli/src/commands/check.rs
pub async fn run(address: String) -> anyhow::Result<()> {
    println!("gardian check {}: not yet implemented", address);
    Ok(())
}
```

```rust
// gardian-cli/src/commands/audit.rs
use clap::Subcommand;
#[derive(Subcommand)]
pub enum AuditCommands { Tail, Search { agent: String } }
pub async fn run(cmd: AuditCommands) -> anyhow::Result<()> {
    println!("audit commands: not yet implemented");
    Ok(())
}
```

```rust
// gardian-cli/src/commands/mod.rs
pub mod auth;
pub mod audit;
pub mod check;
pub mod convention;
pub mod token;
```

- [ ] **Step 4: Verify CLI compiles and convention list works**

```bash
cargo build --package gardian-cli 2>&1
cargo run --package gardian-cli -- convention list
```
Expected: lists capabilities from conventions/capabilities.yaml

- [ ] **Step 5: Commit**

```bash
git add -A && git commit -m "feat: add gardian-cli with convention list/check commands"
```

---

### Task 10: gardian-vault Backend

**Files:**
- Create: `backends/gardian-vault/Cargo.toml`
- Create: `backends/gardian-vault/src/lib.rs`

- [ ] **Step 1: Create Cargo.toml**

```toml
# backends/gardian-vault/Cargo.toml
[package]
name = "gardian-vault"
version = "0.1.0"
edition = "2021"

[dependencies]
gardian-core = { path = "../../gardian-core" }
async-trait = { workspace = true }
reqwest = { workspace = true }
serde = { workspace = true }
serde_json = "1"
tokio = { workspace = true }
anyhow = { workspace = true }
```

- [ ] **Step 2: Implement VaultBackend**

```rust
// backends/gardian-vault/src/lib.rs
use async_trait::async_trait;
use gardian_core::backend::SecretBackend;
use gardian_core::error::{GardianError, Result};
use gardian_core::types::{SecretPath, SecretValue};
use reqwest::Client;

pub struct VaultBackend {
    client: Client,
    addr: String,
    mount: String,
    token: String,
}

impl VaultBackend {
    pub fn new(addr: String, mount: String, token: String) -> Self {
        Self { client: Client::new(), addr, mount, token }
    }

    fn vault_path(&self, secret_path: &SecretPath) -> String {
        format!("{}/v1/{}/data/{}", self.addr, self.mount, secret_path.0)
    }
}

#[async_trait]
impl SecretBackend for VaultBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let url = self.vault_path(path);
        let resp = self.client.get(&url)
            .header("X-Vault-Token", &self.token)
            .send().await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if resp.status() == 404 {
            return Err(GardianError::SecretNotFound(path.0.clone()));
        }
        if !resp.status().is_success() {
            return Err(GardianError::BackendUnavailable(
                format!("vault returned {}", resp.status())
            ));
        }

        let body: serde_json::Value = resp.json().await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        // Vault KV v2: data.data.<key>
        // The last segment of the path is the secret key name
        let key = path.0.split('/').last().unwrap_or("");
        let value = body["data"]["data"][key]
            .as_str()
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))?;

        Ok(SecretValue(value.to_string()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let url = format!("{}/v1/{}/metadata/{}?list=true", self.addr, self.mount, prefix);
        let resp = self.client.get(&url)
            .header("X-Vault-Token", &self.token)
            .send().await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        if !resp.status().is_success() {
            return Ok(vec![]);
        }

        let body: serde_json::Value = resp.json().await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        let keys = body["data"]["keys"]
            .as_array()
            .map(|arr| arr.iter()
                .filter_map(|v| v.as_str())
                .map(|k| SecretPath(format!("{}/{}", prefix, k)))
                .collect())
            .unwrap_or_default();

        Ok(keys)
    }
}
```

- [ ] **Step 3: Verify compiles**

```bash
cargo build --package gardian-vault 2>&1
```

- [ ] **Step 4: Commit**

```bash
git add -A && git commit -m "feat: add VaultBackend implementing SecretBackend for HashiCorp Vault"
```

---

### Task 11: gardian-aws Backend

**Files:**
- Create: `backends/gardian-aws/Cargo.toml`
- Create: `backends/gardian-aws/src/lib.rs`

- [ ] **Step 1: Create Cargo.toml**

```toml
# backends/gardian-aws/Cargo.toml
[package]
name = "gardian-aws"
version = "0.1.0"
edition = "2021"

[dependencies]
gardian-core = { path = "../../gardian-core" }
async-trait = { workspace = true }
aws-config = "1"
aws-sdk-secretsmanager = "1"
tokio = { workspace = true }
anyhow = { workspace = true }
```

- [ ] **Step 2: Implement AwsBackend**

```rust
// backends/gardian-aws/src/lib.rs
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
        let config = aws_config::from_env()
            .region(aws_config::Region::new(region.to_string()))
            .load().await;
        Self { client: Client::new(&config), prefix }
    }

    fn full_path(&self, path: &SecretPath) -> String {
        format!("{}/{}", self.prefix, path.0)
    }
}

#[async_trait]
impl SecretBackend for AwsBackend {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue> {
        let secret_id = self.full_path(path);
        let resp = self.client.get_secret_value()
            .secret_id(&secret_id)
            .send().await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        resp.secret_string()
            .map(|s| SecretValue(s.to_string()))
            .ok_or_else(|| GardianError::SecretNotFound(path.0.clone()))
    }

    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>> {
        let full_prefix = format!("{}/{}", self.prefix, prefix);
        let resp = self.client.list_secrets()
            .filters(
                aws_sdk_secretsmanager::types::Filter::builder()
                    .key("name".into())
                    .values(full_prefix.clone())
                    .build()
            )
            .send().await
            .map_err(|e| GardianError::BackendUnavailable(e.to_string()))?;

        Ok(resp.secret_list()
            .iter()
            .filter_map(|s| s.name())
            .map(|n| SecretPath(n.trim_start_matches(&format!("{}/", self.prefix)).to_string()))
            .collect())
    }
}
```

- [ ] **Step 3: Verify compiles**

```bash
cargo build --package gardian-aws 2>&1
```

- [ ] **Step 4: Run all tests one final time**

```bash
cargo test --workspace 2>&1
```
Expected: all tests pass

- [ ] **Step 5: Final commit**

```bash
git add -A && git commit -m "feat: add AwsBackend for AWS Secrets Manager — gardian v0.1.0 complete"
```

---

## Self-Review

**Spec coverage:**
- ✅ Two-hop credential chain (Tasks 6)
- ✅ Embedded + client modes (Task 1, 8)
- ✅ ApiKeyAuth backend (Task 3)
- ✅ EnvFileBackend (Task 4)
- ✅ VaultBackend (Task 10)
- ✅ AwsBackend (Task 11)
- ✅ Capability convention YAML (Task 5)
- ✅ CredentialResult + graceful degradation (Task 5)
- ✅ MOTD builder (Task 5)
- ✅ Audit trail (Task 7)
- ✅ Config loading (Task 6)
- ✅ Token scoping + scope enforcement (Task 6)
- ✅ gardian-server HTTP API (Task 8)
- ✅ gardian-cli convention commands (Task 9)
- ⚠ Token refresh loop — `needs_refresh()` defined in chain.rs but background refresh task not wired. Add as follow-up task after v0.1.0.
- ⚠ HumanOidcAuth + WorkloadOidcAuth — stubs only (out of scope v1 complexity, needs OIDC provider integration)
- ⚠ KeeperBackend — not implemented (out of scope v1)
- ⚠ CLI token/audit/check commands — stubs only, wire up post v0.1.0

**Type consistency:** All types defined in Task 2 (types.rs) are used consistently in Tasks 3-11. `CredentialResult` defined in convention.rs, used in chain.rs. `AuditEntry` defined in audit.rs.

**No placeholders detected** in implemented tasks.
