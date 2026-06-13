# Gardian Design Spec
_2026-06-12_

## 1. Purpose

Gardian (Occitan: *guardian*) is the credential chain and secrets gateway for the Occitan stack. It provides two-hop credential resolution — moderator authenticates to get a root token, which is used to issue scoped per-agent tokens, which resolve to actual credentials (API keys, DB passwords, tokens) at dispatch time.

Gardian is secret-management-system agnostic (factory pattern), auth-backend agnostic, and operates in two modes — embedded for local dev and Claude Code sessions, client for production automated daemons — behind a single API surface.

---

## 2. Crate Structure

```
gardian/
├── Cargo.toml
├── gardian-core/           # client library + embedded mode — consumed by all daemons
├── gardian-server/         # standalone HTTP service for production automated systems
├── gardian-cli/            # auth login, token inspect, convention check, audit tail
└── backends/
    ├── gardian-vault/      # HashiCorp Vault      (feature = "vault")
    ├── gardian-aws/        # AWS Secrets Manager  (feature = "aws")
    ├── gardian-keeper/     # Keeper               (feature = "keeper")
    └── gardian-env/        # env file — dev/local (feature = "env", always compiled)
```

---

## 3. Operation Modes

Two modes, same API. Mode is selected by `gardian.toml` — callers never know which is active.

```rust
pub enum GardianMode {
    Embedded(Arc<dyn SecretBackend>),              // reads secrets directly — dev, Claude Code
    Client { base_url: Url, token: ApiKey },       // delegates to gardian-server — production
}

pub struct Gardian {
    mode: GardianMode,
    auth: Arc<dyn AuthBackend>,
    convention: CapabilityConvention,
}
```

| Context | Mode | Auth backend |
|---|---|---|
| Automated daemons (Charradissa, GitLab CI) | Client | api_key |
| Local Claude Code session | Embedded | human_oidc |
| Cloud workload (AWS, K8s) | Client | workload_oidc |
| Local dev / testing | Embedded | env_file |

---

## 4. Two-Hop Credential Chain

```
Moderator
  │  authenticate(caller_identity) → root_token
  ▼
Gardian
  │  issue_agent_token(root_token, composition_address) → agent_token (scoped, TTL-bound)
  ▼
Agent
  │  resolve_credentials(agent_token, capability_id) → { jira_email, jira_api_token, … }
  ▼
Tool execution
```

**Core traits:**

```rust
#[async_trait]
pub trait AuthBackend: Send + Sync {
    async fn authenticate(&self, identity: &CallerIdentity) -> Result<RootToken>;
    async fn refresh(&self, root_token: &RootToken) -> Result<RootToken>;
}

#[async_trait]
pub trait SecretBackend: Send + Sync {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue>;
    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>>;
}
```

**Gardian API:**

```rust
impl Gardian {
    pub async fn authenticate(&self, identity: CallerIdentity) -> Result<RootToken>;

    pub async fn issue_agent_token(
        &self,
        root: &RootToken,
        address: &CompositionAddress,
    ) -> Result<AgentToken>;    // TTL from config, carries composition address as scope

    pub async fn resolve_credentials(
        &self,
        token: &AgentToken,
        capability: &CapabilityId,     // "jira_access", "mysql_read", "gitlab_access"
    ) -> Result<CredentialResult>;
}
```

**Token scoping**: an `AgentToken` carries the `CompositionAddress` it was issued for. `resolve_credentials` enforces that only secrets within that address scope are returned. A `project/data-db-mysql+builder` token cannot fetch Jira credentials even if it requests them.

**Token refresh**: `gardian-core` transparently refreshes the agent token before TTL expiry. The daemon never sees a stale token. Refresh window configurable via `token.refresh_at_remaining_seconds`.

---

## 5. Auth Backends

Three auth backends, same `AuthBackend` trait:

```rust
// A — automated daemons: API key in config or env var
pub struct ApiKeyAuth {
    valid_keys: HashMap<ApiKey, Scope>,
}

// B — local Claude Code: human logs in via browser, short-lived token
pub struct HumanOidcAuth {
    issuer: Url,
    audience: String,
}

// C — cloud workload identity: AWS IAM, K8s service accounts, GitHub Actions OIDC
pub struct WorkloadOidcAuth {
    trusted_issuers: Vec<TrustedIssuer>,
}
```

**Caller identity:**

```rust
pub enum CallerIdentity {
    ApiKey(String),
    HumanOidc { token: String },
    WorkloadOidc { jwt: String, issuer: Url },
}
```

---

## 6. Secret Backends

All implement `SecretBackend`. Selected by `gardian.toml`:

```rust
pub struct EnvFileBackend { path: PathBuf }         // reads KEY=value files
pub struct VaultBackend { addr: Url, mount: String, auth: VaultAuth }
pub struct AwsBackend { region: String, prefix: String }
pub struct KeeperBackend { api_url: Url, device_token: String }
```

**Secret path convention** — project-bound paths enforce scope at the backend level:

```
<org>/<project>/<agent-role>/<secret-key>

acme/auth-service/data-db-mysql/db_password
acme/auth-service/jira/jira_api_token
acme/org/gitlab/gitlab_token              ← org-wide, not project-bound
```

The `AgentToken`'s `CompositionAddress` maps directly to a path prefix. Gardian only fetches paths that match the token's scope.

---

## 7. Capability Convention & Graceful Degradation

The capability convention file lives in Gardian. It maps Fondament capability IDs to expected secret keys — the capability ID is the shared contract between Fondament and Gardian.

```yaml
# gardian/conventions/capabilities.yaml

capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org

  gitlab_access:
    secrets: [gitlab_token]
    scope: org

  mysql_read:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project

  mysql_write:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project
    requires_approval: true

  github_access:
    secrets: [github_token]
    scope: org

  slack_webhook:
    secrets: [webhook_url]
    scope: project
```

**Credential resolution result:**

```rust
pub enum CredentialResult {
    Resolved(CredentialMap),
    Degraded(Vec<DisabledCapability>),    // partial — some caps resolved, some not
    Unavailable(GardianError),            // Gardian unreachable entirely
}

pub struct DisabledCapability {
    pub capability: CapabilityId,
    pub reason: DegradationReason,
    pub affected_tools: Vec<ToolId>,
}

pub enum DegradationReason {
    SecretNotFound,
    ScopeExceeded,
    ApprovalRequired,
    BackendUnavailable,
}
```

**Agent MOTD** — assembled by `fondament-core::resolver` when any capability is degraded. Injected as the final block of the assembled system prompt, before dispatch:

```
⚠ Credential notice from Gardian:
The following tools are unavailable in this session:
  - schema_reader, query_explainer (mysql_read: secret not found for this project)
  - slow_log_analyzer (mysql_read: same)

You retain full knowledge of MySQL but cannot access live data or take actions.
State this clearly if asked to perform affected operations.
```

The agent presents its own limitations naturally — the engine does not intercept or override tool calls.

---

## 8. Audit Trail

Every credential fetch is logged to an append-only structured log. No entry is ever mutated or deleted.

```rust
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub caller: CompositionAddress,
    pub caller_context: CallerContext,    // ChatRoom | ClaudeCodeSession | Daemon
    pub capability: CapabilityId,
    pub outcome: AuditOutcome,            // Resolved | Degraded | Denied
    pub secret_paths: Vec<SecretPath>,    // paths accessed — never values
    pub token_id: TokenId,
}
```

Log destination: configurable (file, stdout, Farga write path for long-term retention). Written by `gardian-server` in client mode, by `gardian-core` in embedded mode.

---

## 9. CLI (`gardian-cli`)

```
gardian auth login                        # human OIDC — opens browser, stores short-lived token
gardian auth logout
gardian token inspect                     # show current token scope, TTL, capabilities
gardian token issue <address>             # manually issue an agent token (admin only)
gardian check <address>                   # dry-run: what credentials would this agent receive?
gardian convention list                   # show all capability → secret key mappings
gardian convention check <capability>     # verify a capability's secrets exist in the backend
gardian audit tail                        # stream audit log entries live
gardian audit search --agent <address>    # filter audit log by agent address
```

---

## 10. Configuration (`gardian.toml`)

```toml
[mode]
type = "client"              # "embedded"
base_url = "http://gardian.internal:7400"

[auth]
type = "api_key"             # "human_oidc" | "workload_oidc"
key = "${GARDIAN_API_KEY}"   # env var reference — never literal in config

[backend]
type = "vault"               # "aws" | "keeper" | "env"
addr = "https://vault.internal:8200"
mount = "secret"

[token]
ttl_seconds = 3600
refresh_at_remaining_seconds = 300

[audit]
destination = "file"         # "stdout" | "farga"
path = "/var/log/gardian/audit.jsonl"
```

---

## 11. Key Crates

- `tokio` — async runtime
- `axum` — HTTP server (`gardian-server`)
- `serde` + `serde_yaml` / `toml` — config and convention parsing
- `async-trait` — AuthBackend, SecretBackend traits
- `reqwest` — Vault, AWS, Keeper HTTP clients
- `jsonwebtoken` — OIDC JWT verification
- `clap` — CLI argument parsing

---

## 12. Out of Scope (v1)

- mTLS client certificate auth backend
- Secret rotation triggering (Gardian reads, does not rotate)
- Web UI for audit trail
- Multi-region Gardian server clustering
- Secret caching / local secret store (always fetches fresh)
- Non-YAML convention file formats
