# Gardian — Credential Chain Gateway

**Gardian** (Occitan: *guardian*) is the credential chain and secrets gateway for the
[Occitan](https://github.com/bedardpl/project/Cor) multi-agent AI platform. It provides
two-hop credential resolution: a coordinator authenticates once to obtain a root token,
uses that root token to issue scoped per-agent tokens, and each agent exchanges its token
for the actual secrets it needs at dispatch time. Gardian sits between the orchestration
layer and every secret store so no agent ever holds long-lived credentials directly.

Grok support: seed XAI_API_KEY as occitan/xai for agents using Grok models (complementary to Claude).

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Core Concepts](#core-concepts)
   - [CompositionAddress](#compositionaddress)
   - [Two-Hop Credential Chain](#two-hop-credential-chain)
   - [Capability Conventions](#capability-conventions)
   - [Graceful Degradation and Agent MOTD](#graceful-degradation-and-agent-motd)
   - [Audit Trail](#audit-trail)
   - [Token Refresh](#token-refresh)
4. [Crates](#crates)
   - [gardian-core](#gardian-core)
   - [gardian-server](#gardian-server)
   - [gardian-cli](#gardian-cli)
   - [backends/gardian-vault](#backendsgardian-vault)
   - [backends/gardian-aws](#backendsgardian-aws)
5. [Operation Modes](#operation-modes)
6. [Configuration](#configuration)
7. [HTTP API (server mode)](#http-api-server-mode)
8. [Embedded Library Mode](#embedded-library-mode)
9. [CLI Reference](#cli-reference)
10. [Secret Path Convention](#secret-path-convention)
11. [Auth Backends](#auth-backends)
12. [Secret Backends](#secret-backends)
13. [Integration with Occitan Services](#integration-with-occitan-services)
14. [Testing](#testing)
15. [Key Dependencies](#key-dependencies)
16. [Out of Scope (v1)](#out-of-scope-v1)

---

## Overview

Gardian solves credential distribution for multi-agent systems where each agent composition
has a different identity and a different set of secrets. The key properties are:

- **Two-hop design** — no agent ever receives the root credential; it only ever holds a
  short-lived, scoped agent token.
- **Capability-scoped secrets** — a capability ID (e.g. `jira_access`, `mysql_read`) maps
  to a specific set of secret keys. An agent token for one project cannot reach secrets
  belonging to another project or a different capability.
- **Backend-agnostic** — the same API works whether secrets live in a local `.env` file,
  HashiCorp Vault, or AWS Secrets Manager. Add a new backend by implementing one trait.
- **Graceful degradation** — when a secret is missing or access is denied, Gardian returns
  a `Degraded` result with a human-readable MOTD rather than crashing the agent.
- **Dual mode** — Embedded mode for local development and Claude Code sessions; client mode
  for production daemons that delegate to `gardian-server`.

---

## Architecture

```
gardian/
├── Cargo.toml                   # workspace root
├── gardian-core/                # library — chain logic, traits, types, config
├── gardian-server/              # axum HTTP server (client mode target)
├── gardian-cli/                 # operator CLI — login, inspect, check, audit
├── backends/
│   ├── gardian-vault/           # HashiCorp Vault KV v2
│   └── gardian-aws/             # AWS Secrets Manager
└── conventions/
    └── capabilities.yaml        # capability → secret-key mapping (the contract)
```

All crates share workspace-level dependencies declared in the root `Cargo.toml`.

---

## Core Concepts

### CompositionAddress

Every agent composition in the Occitan stack has a `CompositionAddress`. Gardian uses this
address as the scope for token issuance and secret path construction.

```
fondament/app-architect            → Role  { role: "fondament/app-architect" }
fondament/app-architect+breaker    → Role  { role: "fondament/app-architect",
                                             stance_override: Some("breaker") }
myproject+builder                  → Composed { project: "myproject",
                                                facet: None,
                                                stance: "builder" }
myproject/data-db+analyst          → Composed { project: "myproject",
                                                facet: Some("data-db"),
                                                stance: "analyst" }
```

**Parsing rules** (`address.rs`):

- A `+` separates path from stance. If the path starts with `fondament/` the address is a
  `Role`; otherwise it is `Composed`.
- Omitting `+` and the `fondament/` prefix also produces a `Role` (bare role names).

The `scope_prefix(org)` method converts an address to the path prefix used when fetching
secrets from the backend:

| Address kind | `scope_prefix("acme")` |
|---|---|
| `Role { role: "fondament/app-architect" }` | `acme/org/fondament/app-architect` |
| `Composed { project: "myproject", facet: Some("data-db"), .. }` | `acme/myproject/data-db` |
| `Composed { project: "myproject", facet: None, .. }` | `acme/myproject` |

### Two-Hop Credential Chain

```
Moderator / Coordinator
  │  authenticate(CallerIdentity) → RootToken  (scoped, TTL-bound)
  ▼
Gardian
  │  issue_agent_token(root_token, address) → AgentToken  (scoped to one address)
  ▼
Agent
  │  resolve_credentials(agent_token, capability_id) → CredentialMap
  ▼
Tool execution  (agent uses secrets; Gardian has recorded the access in the audit log)
```

**RootToken** — issued by `authenticate`. Carries a `scope` string, an expiry, and a
random opaque `value`. Used only to issue agent tokens; it never reaches tool-level code.

**AgentToken** — issued by `issue_agent_token`. Carries the `CompositionAddress` it was
scoped to. `resolve_credentials` enforces that only secrets whose path falls within that
address scope are returned.

**CredentialMap** — a `HashMap<String, SecretValue>` returned by `resolve_credentials`
when all secrets for a capability are found. Keys match the `secrets` list in the
capability convention file.

### Capability Conventions

The file `conventions/capabilities.yaml` is the shared contract between Fondament (the
composition engine) and Gardian. It maps logical capability IDs to the exact secret keys
that must exist in the backend and declares whether the capability is org-scoped or
project-scoped.

```yaml
capabilities:
  jira_access:
    secrets: [jira_email, jira_api_token]
    scope: org                       # same credentials across all projects

  gitlab_access:
    secrets: [gitlab_token]
    scope: org

  github_access:
    secrets: [github_token]
    scope: org

  mysql_read:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project                   # credentials differ per project

  mysql_write:
    secrets: [db_host, db_port, db_user, db_password]
    scope: project
    requires_approval: true          # future: human-in-the-loop gate

  slack_webhook:
    secrets: [webhook_url]
    scope: project
```

**Scope enforcement** — when `scope: project` is set, `resolve_credentials` verifies that
the agent token was issued for a `Composed` address (not a bare `Role`). If the token
lacks a project, the result is `Degraded` with reason `ScopeExceeded`.

### Graceful Degradation and Agent MOTD

`resolve_credentials` never panics. It returns one of three variants:

```rust
pub enum CredentialResult {
    Resolved(CredentialMap),                 // all secrets found
    Degraded(Vec<DisabledCapability>),       // some capabilities unavailable
    Unavailable(GardianError),               // backend or service entirely unreachable
}
```

Each `DisabledCapability` carries a `DegradationReason`:

| Reason | Meaning |
|---|---|
| `SecretNotFound` | The secret path does not exist in the backend |
| `ScopeExceeded` | Token address does not satisfy the capability's scope requirement |
| `ApprovalRequired` | Capability is gated behind human approval (not yet wired) |
| `BackendUnavailable` | The secret backend returned an error |

`build_motd(disabled)` converts degradation results into an agent MOTD block that
Fondament injects at the end of the assembled system prompt before dispatch:

```
Warning: Credential notice from Gardian:
The following capabilities are unavailable in this session:
  - mysql_read (secret not found)
  - slack_webhook (scope exceeded)

You retain full knowledge but cannot take actions requiring these credentials.
State this clearly if asked to perform affected operations.
```

### Audit Trail

Every call to `resolve_credentials` should be logged through an `AuditWriter`. The entry
records what was accessed but **never the secret values themselves**:

```rust
pub struct AuditEntry {
    pub timestamp: DateTime<Utc>,
    pub caller: CompositionAddress,
    pub caller_context: CallerContext,    // ChatRoom | ClaudeCodeSession | Daemon
    pub capability: CapabilityId,
    pub outcome: AuditOutcome,            // Resolved | Degraded | Denied
    pub secret_paths: Vec<String>,        // paths accessed, never values
    pub token_id: TokenId,
}
```

Two built-in writers ship with `gardian-core`:

- `FileAuditWriter` — appends newline-delimited JSON to a file; never mutates or deletes.
- `StdoutAuditWriter` — prints JSON lines to stdout; useful in containerised environments.

The `AuditWriter` trait is `Send + Sync + async_trait`, so callers can plug in a custom
writer (e.g. Farga write path for long-term retention).

### Token Refresh

`Gardian::needs_refresh(token)` returns `true` when the token's remaining TTL drops below
`refresh_at_remaining_seconds` (default: 300 seconds). The daemon layer is responsible for
calling `auth.refresh(root_token)` and re-issuing an agent token before the old one
expires. Because the threshold is configurable, a short-TTL token in a test environment
can use a small window; long-lived production tokens can use the default five-minute window.

---

## Crates

### gardian-core

The library crate consumed by all other crates and by external services (Fondament,
Charradissa, etc.).

| Module | Responsibility |
|---|---|
| `address` | `CompositionAddress` — parse, display, `scope_prefix` |
| `auth` | `AuthBackend` trait, `CallerIdentity` enum, `ApiKeyAuth` impl |
| `backend` | `SecretBackend` trait + impls: `EnvFileBackend`, `JsonFileBackend`, `SubprocessBackend`, `OpenBaoBackend` (see [Secret Backends](#secret-backends)) |
| `chain` | `Gardian` struct — the main orchestration type |
| `config` | `GardianConfig` — deserialized from `gardian.toml` |
| `convention` | `CapabilityConvention`, `CredentialResult`, `DisabledCapability`, `build_motd` |
| `audit` | `AuditEntry`, `AuditWriter` trait, `FileAuditWriter`, `StdoutAuditWriter` |
| `refresh` | Token refresh stub (to be expanded) |
| `types` | `RootToken`, `AgentToken`, `TokenId`, `SecretPath`, `SecretValue`, `CredentialMap`, `CallerContext`, `AuditOutcome` |
| `error` | `GardianError` enum, `Result<T>` alias |

**Constructing `Gardian` in embedded mode:**

```rust
use std::sync::Arc;
use gardian_core::{
    auth::ApiKeyAuth,
    backend::EnvFileBackend,
    chain::Gardian,
    convention::CapabilityConvention,
};

let auth = Arc::new(ApiKeyAuth::new(vec![
    ("my-api-key".into(), "org".into()),
]));
let backend = Arc::new(EnvFileBackend::new(".env".into()));
// Or front OpenBao / Vault (KV v2) — gardian-server picks this automatically when
// BAO_ADDR is set; see "OpenBao backend" below.
let convention = CapabilityConvention::from_file(
    std::path::Path::new("conventions/capabilities.yaml")
)?;

let gardian = Gardian::new_embedded(
    auth,
    backend,
    convention,
    "acme".into(),      // org name — used as root of all secret paths
    3600,               // token TTL in seconds
    300,                // refresh window in seconds
);
```

### OpenBao backend

`OpenBaoBackend` (`backend/openbao.rs`) fronts an [OpenBao](https://openbao.org) or Vault
**KV v2** engine over HTTP. A `SecretPath` maps to a KV path under the mount, and `get`
returns the configured field. Store secrets as `{ "<field>": "<value>" }`, e.g.
`bao kv put secret/occitan/anthropic value=sk-ant-...`.

`gardian-server` selects it automatically when `BAO_ADDR` is set (otherwise it falls back to
`EnvFileBackend`):

| Env var | Default | Meaning |
|---|---|---|
| `BAO_ADDR` | — | OpenBao address, e.g. `http://openbao:8200`. Unset → use `.env`. |
| `BAO_TOKEN` | _(empty)_ | token sent as `X-Vault-Token` |
| `BAO_MOUNT` | `secret` | KV v2 mount |
| `BAO_FIELD` | `value` | field within the secret to return |

```rust
use gardian_core::backend::OpenBaoBackend;
let backend = OpenBaoBackend::from_env()        // None if BAO_ADDR unset
    .map(|b| Arc::new(b) as Arc<dyn SecretBackend>)
    .unwrap_or_else(|| Arc::new(EnvFileBackend::new(".env".into())));
```

### gardian-server

A standalone `axum` HTTP server. Binds on `:7400` by default (override with `GARDIAN_PORT`).
Exposes a `GET /health` probe plus three credential endpoints (see
[HTTP API](#http-api-server-mode)). The server holds an `AppState` with a shared `Arc<Gardian>`
and an `Arc<dyn AuditWriter>`.

Production deployment: run `gardian-server` as a sidecar or internal service; daemons point
`gardian.toml` at it with `mode.type = "client"`.

### gardian-cli

An operator CLI built with `clap`. Useful for local development, debugging secret paths,
and tailing the audit log. See [CLI Reference](#cli-reference) for the full command list.

### backends/gardian-vault

Implements `SecretBackend` against HashiCorp Vault KV v2.

- Reads via `GET /v1/<mount>/data/<path>`.
- Lists via `GET /v1/<mount>/metadata/<prefix>?list=true`.
- Extracts the value at `body["data"]["data"][last_key_segment]`.
- Returns `BackendUnavailable` on non-2xx; `SecretNotFound` on 404.

```rust
use gardian_vault::VaultBackend;

let backend = Arc::new(VaultBackend::new(
    "https://vault.internal:8200".into(),
    "secret".into(),
    std::env::var("VAULT_TOKEN")?,
));
```

### backends/gardian-aws

Implements `SecretBackend` against AWS Secrets Manager using the official
`aws-sdk-secretsmanager` crate.

- Fetches via `GetSecretValue` (string secrets only — binary blobs are unsupported in v1).
- Lists via `ListSecrets` filtered by name prefix.
- The `prefix` field is prepended to every secret path so multiple environments can share
  one AWS account (`prod/`, `staging/`).

```rust
use gardian_aws::AwsBackend;

let backend = Arc::new(AwsBackend::new("us-east-1", "prod".into()).await);
```

---

## Operation Modes

| Context | Mode | Auth backend |
|---|---|---|
| Local Claude Code session | Embedded | `human_oidc` (planned) or `api_key` |
| Local development / CI | Embedded | `api_key` or env file |
| Automated daemons (Charradissa, GitLab CI) | Client → `gardian-server` | `api_key` |
| Cloud workload (AWS, Kubernetes, GitHub Actions) | Client | `workload_oidc` (planned) |

Both modes expose the same `Gardian` API. The `ModeConfig` in `gardian.toml` selects which
one is active. In embedded mode, `Gardian` talks directly to the `SecretBackend`. In client
mode (planned), it delegates all operations over HTTP to a running `gardian-server`.

---

## Configuration

All runtime configuration is via environment variables. The binary reads them at startup; no config file is required.

| Env var | Default | Description |
|---|---|---|
| `GARDIAN_PORT` | `7400` | TCP port the HTTP server binds on |
| `GARDIAN_API_KEY` | _(unset)_ | API key accepted by `POST /auth`. If unset, the server starts but every auth request returns `401`. Log a warning is emitted at startup. |
| `GARDIAN_ORG` | `occitan` | Org name used as the root prefix for all secret paths (e.g. `occitan/myproject/...`) |
| `GARDIAN_ROOT_TOKEN` | _(unset)_ | Root bearer token required by `POST /tokens`. If unset, that endpoint fails closed (`401` always). |
| `GARDIAN_TOKEN_STORE` | `memory` | Where RootTokens/AgentTokens live. `memory` (default): process-local, lost on restart. `openbao`: persisted in OpenBao KV v2 (needs `BAO_ADDR`/`BAO_TOKEN`/`BAO_MOUNT`); survives restarts and supports revocation. With `openbao`, the server refuses to start if the store is unusable, and returns `503` (fail closed) if it becomes unreachable. |
| `GARDIAN_TOKEN_PREFIX` | `_gardian/tokens` | KV path prefix for the OpenBao token store. Only the SHA-256 of each token is stored, never the value. Ready-made `BAO_TOKEN` policy: [`docs/openbao-token-store-policy.hcl`](docs/openbao-token-store-policy.hcl). Agents must have no access to that path. |
| `GARDIAN_CAPABILITIES_PATH` | `conventions/capabilities.yaml` (the container image sets `/etc/gardian/conventions/capabilities.yaml`) | Path to the capability conventions YAML (capabilities and per-address `policies:`). **If set, the file must exist and parse, otherwise the server refuses to start.** If unset and the default file is absent (local dev), an empty convention is used with a warning and every capability check returns `degraded`. A file that exists but is invalid is always a startup error. |
| `GARDIAN_OIDC_POLICY_PATH` | `conventions/oidc-policy.yaml` | Path to the OIDC identity → scope policy (issuer, audience, `jwks_ttl_seconds`, claim→scope `rules`). If the file exists and parses, `POST /authorize` is enabled. If it is absent, `POST /authorize` returns `501`; if it exists but fails to parse, a warning is logged and `POST /authorize` is disabled (`501`). Relative paths resolve against the server's working directory. See [`conventions/oidc-policy.yaml`](conventions/oidc-policy.yaml) for the format, including `min_remaining_seconds` (default 30). |
| `BAO_ADDR` | _(unset)_ | OpenBao / Vault address (e.g. `http://openbao:8200`). Unset → fall back to `EnvFileBackend` reading `.env`. |
| `BAO_TOKEN` | _(empty)_ | Token sent as `X-Vault-Token` to OpenBao |
| `BAO_MOUNT` | `secret` | KV v2 mount name |
| `BAO_FIELD` | `value` | Field within each secret to return |

> **`gardian-server --check-config`** loads the capabilities file (and the OIDC policy, if configured) exactly as startup does, prints a one-line summary and exits non-zero if the file is missing, empty or invalid. CI runs it against the built image so a missing runtime file cannot ship.

> **`GARDIAN_MODE`** — set by the Helm chart as an informational label, but is not currently read by the binary. The binary always starts in server mode regardless of this variable.

### `gardian.toml` (defined, not yet loaded)

A `GardianConfig` struct is defined in `gardian-core::config` and can deserialize the TOML file below, but the binary does not yet load it at startup. All configuration is currently via environment variables above.

> Note: `gardian.toml` is defined but not yet loaded at startup. All configuration is currently via environment variables.

```toml
[mode]
type = "embedded"            # "embedded" | "client"
# base_url = "http://gardian.internal:7400"   # required for client mode

[auth]
type = "api_key"             # "api_key" | "human_oidc" | "workload_oidc"
key = "${GARDIAN_API_KEY}"   # env-var reference — never a literal secret in config

[backend]
type = "vault"               # "vault" | "aws" | "env"
addr = "https://vault.internal:8200"
mount = "secret"
# region = "us-east-1"       # for aws
# prefix = "prod"             # for aws
# path = ".env"               # for env backend

[token]
ttl_seconds = 3600
refresh_at_remaining_seconds = 300

[audit]
destination = "file"         # "file" | "stdout" | "farga"
path = "/var/log/gardian/audit.jsonl"
```

**Auth key resolution** — when `auth.key` is of the form `${VAR_NAME}`, `GardianConfig::resolved_key()` reads `std::env::var("VAR_NAME")` at load time. The literal string is used otherwise.

---

## HTTP API (server mode)

The server listens on `0.0.0.0:$GARDIAN_PORT` (defaults to `7400`). All endpoints accept
and return `application/json`.

### `GET /health`

Liveness/readiness probe. Takes no body and requires no authentication.

**Response 200**
```json
{ "status": "ok" }
```

---

### `POST /auth`

Exchange an API key for a root token.

**Request**
```json
{ "api_key": "my-api-key" }
```

**Response 200**
```json
{
  "token_id": "550e8400-e29b-41d4-a716-446655440000",
  "value": "a1b2c3d4-...",
  "expires_at": "2026-06-12T15:00:00Z"
}
```

**Errors** — `400 Bad Request` (missing key), `401 Unauthorized` (invalid key).

---

### `POST /tokens`

Issue a scoped agent token from a root token. This endpoint is root-privileged:
callers must present the configured root credential as a bearer token.

**Authentication** — requires `Authorization: Bearer $GARDIAN_ROOT_TOKEN`. The
presented token is compared against the `GARDIAN_ROOT_TOKEN` environment variable
in constant time. The endpoint fails closed: if `GARDIAN_ROOT_TOKEN` is unset, or
the header is missing or does not match, the request is rejected with `401`.

**Request**
```
Authorization: Bearer <GARDIAN_ROOT_TOKEN>
```
```json
{
  "root_token": "a1b2c3d4-...",
  "address": "myproject/data-db+analyst"
}
```

**Response 200**
```json
{
  "token_id": "...",
  "value": "...",
  "expires_at": "2026-06-12T15:00:00Z"
}
```

**Errors** — `400 Bad Request` (unparseable address), `401 Unauthorized` (missing,
malformed, or mismatched root bearer token; or `GARDIAN_ROOT_TOKEN` unset),
`500 Internal Server Error`.

The `address` field is parsed by `CompositionAddress::from_str`. See
[CompositionAddress](#compositionaddress) for the syntax.

---

### `POST /authorize`

Exchange an Authentik-issued OIDC ID token for a scoped RootToken (human identity path).
Enabled only when an OIDC policy is loaded (see `GARDIAN_OIDC_POLICY_PATH` in
[Configuration](#configuration)); otherwise returns `501 Not Implemented`.

**Authentication** — none at the HTTP layer; the OIDC ID token in the body *is* the credential.
Gardian validates it against the policy: RS256 only, signature checked against the issuer's JWKS
(cached for `jwks_ttl_seconds`), `iss` and `aud` must match the policy, and the token must be
unexpired. Scopes are derived from the `sub` / `groups` claims via the policy `rules` (exact match, additive).

**Request**
```json
{ "id_token": "<raw Authentik OIDC ID token (JWT)>" }
```

**Response 200**
```json
{
  "token_id": "…",
  "value": "<RootToken>",
  "expires_at": "2026-01-01T12:00:00+00:00",
  "scopes": ["*"]
}
```

`expires_at` is the earlier of the ID token's `exp` and the server max TTL (3600 s). The token is held
in the server's token store: in-memory by default (lost on restart), or OpenBao-backed with
`GARDIAN_TOKEN_STORE=openbao`; revocable before expiry via `DELETE /tokens/:id` (see below). `scopes` is the
comma-split scope list recorded on the token (may be empty if no rule matched).

**Using the result** — the `value` is accepted as `root_token` in the `POST /tokens` body. Note that
`POST /tokens` is *also* gated by `Authorization: Bearer $GARDIAN_ROOT_TOKEN`, so an OIDC-issued
RootToken alone does not unlock it.

**Single use:** each ID token can be exchanged once; reuse returns `401` (audited as `replay`). Tokens with
less than `min_remaining_seconds` left are also refused (`401`, `too-short-lived`). Each call needs a fresh ID
token. Tracking is shared across replicas only with `GARDIAN_TOKEN_STORE=openbao`.

**Errors** — `401 Unauthorized` (malformed, expired, wrong-issuer/audience, badly signed, replayed or near-expiry token;
JWKS unreachable with a cold cache), `501 Not Implemented` (OIDC not configured).

> **Security note:** this endpoint returns the RootToken value on the wire. See Gardian#18 (I-1) and
> Gardian#19 (TLS): it must only be reached over TLS.

---

### `DELETE /tokens/:id`

Revoke a RootToken or AgentToken before its TTL (Gardian#20).

**Authentication** — `Authorization: Bearer $GARDIAN_ROOT_TOKEN` (same gate as `POST /tokens`).
`:id` is the `token_id` returned when the token was issued.

**Responses** — `204` revoked; `400` `:id` is not a UUID (nothing else reaches the store); `404` unknown
id (never issued, already revoked, expired and purged, or a stale index) so the call is idempotent;
`401` bad/missing bearer; `500` the audit trail could not be written (nothing was revoked); `503`
token store unreachable (fail closed: the token may still be live, retry).

Revocation hard-deletes the record, so the token fails every later lookup (`401` on
`/credentials/resolve` or `/tokens`), including after a restart when `GARDIAN_TOKEN_STORE=openbao`.
An `attempt` admin audit entry is written *before* acting (no audit, no revocation), then a result
entry (`revoked` / `not_found` / `stale_index` / `store_error`); both carry a request id and the peer
address (not `X-Forwarded-For`) and never a token value. The actor is always the shared root bearer.

**Cascade:** revoking a RootToken also revokes every AgentToken it minted, and a `POST /tokens` that
fetched the root just before revocation cannot mint a surviving child (the write is refused `401`).

---

### `POST /credentials/resolve`

Resolve credentials for a capability using an agent token.

**Request**
```json
{
  "agent_token": "...",
  "capability": "jira_access"
}
```

**Response 200**
```json
{
  "status": "resolved",
  "credentials": {
    "jira_email": "bot@acme.com",
    "jira_api_token": "ATATT3x..."
  },
  "motd": null
}
```

**Degraded response 200**
```json
{
  "status": "degraded",
  "credentials": {},
  "motd": "Warning: Credential notice from Gardian:\n..."
}
```

**Unauthorized 401** — returned when `agent_token` is unknown or expired.

> Note: an unknown or unmapped `capability` returns the **degraded** response above
> (HTTP 200, `status: "degraded"`), not a 404 — the agent continues with reduced
> capability rather than hard-failing. The HTTP route and the embedded
> `Gardian::resolve_credentials` are both fully functional and covered by tests.

---

## Embedded Library Mode

Import `gardian-core` directly and instantiate `Gardian` in process. No network hop.
Useful for Claude Code sessions and local development.

```rust
use std::sync::Arc;
use gardian_core::{
    auth::{ApiKeyAuth, CallerIdentity},
    backend::EnvFileBackend,
    chain::Gardian,
    convention::CapabilityConvention,
    audit::FileAuditWriter,
    types::AuditOutcome,
};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let auth = Arc::new(ApiKeyAuth::new(vec![
        ("secret-key".into(), "acme".into()),
    ]));
    let backend = Arc::new(EnvFileBackend::new(".env".into()));
    let convention = CapabilityConvention::from_file(
        std::path::Path::new("conventions/capabilities.yaml")
    )?;
    let audit = FileAuditWriter::new("/var/log/gardian/audit.jsonl".into());

    let gardian = Gardian::new_embedded(
        auth, backend, convention, "acme".into(), 3600, 300,
    );

    // Hop 1 — authenticate
    let root = gardian.authenticate(CallerIdentity::ApiKey("secret-key".into())).await?;

    // Hop 2 — issue a scoped agent token
    let address = "myproject/data-db+analyst".parse()?;
    let agent_token = gardian.issue_agent_token(&root, &address).await?;

    // Resolve credentials for a capability
    let result = gardian.resolve_credentials(&agent_token, "mysql_read").await;

    // Check whether refresh is needed
    if gardian.needs_refresh(&agent_token) {
        // re-issue agent token before it expires
    }

    Ok(())
}
```

---

## CLI Reference

The `gardian` binary is built from `gardian-cli`.

```
gardian <COMMAND>

Commands:
  auth       Authenticate with Gardian
  token      Manage agent tokens
  check      Dry-run credential resolution for an address
  convention Inspect capability conventions
  audit      Search or tail the audit log
  list       List secret paths from an .env file or the process environment
```

> **Implementation status** — `auth`, `token`, `check`, and `audit` are currently stubs
> that print `not yet implemented` and exit; only `convention` and `list` are functional
> today. See the deferred items below for tracking.

### `gardian auth`

```
gardian auth login    # Open browser for human OIDC login; stores short-lived token locally
gardian auth logout   # Remove stored token
```

### `gardian token`

```
gardian token inspect              # Show current token scope, TTL, and capability coverage
gardian token issue <address>      # Manually issue an agent token (admin use)
```

### `gardian check <address>`

Dry-run: resolve what credentials the agent at `<address>` would receive without storing
anything or making real backend calls. Useful during onboarding a new project.

```
gardian check "myproject/data-db+analyst"
```

### `gardian convention`

```
gardian convention list                        # Print all capability → secret-key mappings
gardian convention check <capability>          # Verify a capability's secrets exist in the backend
```

`convention list` reads `conventions/capabilities.yaml` from the current directory and
prints a formatted table:

```
jira_access                    scope=org      secrets=jira_email, jira_api_token
gitlab_access                  scope=org      secrets=gitlab_token
mysql_read                     scope=project  secrets=db_host, db_port, db_user, db_password
```

### `gardian audit`

```
gardian audit tail                      # Stream live audit log entries to stdout
gardian audit search --agent <address>  # Filter audit entries by agent address
```

### `gardian list`

```
gardian list [PREFIX]                   # List secret paths matching PREFIX
gardian list --env-file <path> [PREFIX] # List from a specific .env file instead of
                                         # the process environment
```

Without `--env-file`, lists keys from the process environment whose uppercased,
`/`-and-`-`-to-`_`-converted form starts with the (similarly converted) `PREFIX`, printing
them back out in lowercase path form. With `--env-file`, delegates to `EnvFileBackend::list`
against the given file. `PREFIX` defaults to the empty string (list everything).

---

## Secret Path Convention

Gardian constructs backend secret paths from the agent token's `CompositionAddress` and
the org name. The layout is:

```
<org>/<project>/<facet>/<secret-key>       for Composed addresses with a facet
<org>/<project>/<secret-key>               for Composed addresses without a facet
<org>/org/<role-path>/<secret-key>         for Role addresses
```

Examples for org `acme`:

```
acme/myproject/data-db/db_password         address: myproject/data-db+analyst  capability: mysql_read
acme/myproject/jira_api_token              address: myproject+builder           capability: jira_access
acme/org/fondament/app-architect/gh_token  address: fondament/app-architect     capability: github_access
```

The `EnvFileBackend` maps these paths to env-file keys by uppercasing and replacing `/`
and `-` with `_`:

```
acme/myproject/data-db/db_password  →  ACME_MYPROJECT_DATA_DB_DB_PASSWORD
```

---

## Transport Security

`gardian-server` serves plain HTTP; **TLS is delegated to infrastructure** (ingress or service mesh)
and Gardian must never be reachable in plaintext outside the cluster network. See
[docs/transport-security.md](docs/transport-security.md) for the required invariants and what the
Caissa Helm chart currently does and does not provide.

> **Invariant I-1 (amended):** no *agent* ever holds a RootToken; `POST /authorize` (E-1) and
> `POST /auth` (E-2) are the only, bounded bootstrap exceptions. See [docs/invariant-i1.md](docs/invariant-i1.md).

### GitHub App tokens

A capability with `kind: github_app_token` mints a short-lived GitHub App installation token at
`/credentials/resolve` (default-deny; the App key never leaves Gardian). See
[docs/github-app-token.md](docs/github-app-token.md). Optional env `GARDIAN_GITHUB_API_URL`
(default `https://api.github.com`).

### Per-address capability policies

`conventions/capabilities.yaml` may carry a `policies:` allow-list restricting an address to named
capabilities (e.g. `occitan/farga-writer` → `farga_write` only). See
[docs/farga-write-capability.md](docs/farga-write-capability.md) for the Farga write secret, the
minter flow, OpenBao seed path and rotation.

## Auth Backends

Three identity types are defined in `gardian-core::auth`:

```rust
pub enum CallerIdentity {
    ApiKey(String),
    HumanOidc { token: String },
    WorkloadOidc { jwt: String, issuer: String },
}
```

**ApiKeyAuth** (implemented) — validates a key against a static map and returns a
`RootToken` scoped to the configured scope string. TTL defaults to 3600 seconds.
Suitable for automated daemons and local development.

**HumanOidcAuth** (planned) — browser-based OIDC flow for interactive Claude Code
sessions. The CLI's `gardian auth login` opens a browser and stores the resulting token.

**WorkloadOidcAuth** (planned) — verifies a JWT from a trusted issuer (AWS IAM roles,
Kubernetes service accounts, GitHub Actions). No long-lived credentials needed.

---

## Secret Backends

All backends implement the `SecretBackend` trait from `gardian-core::backend`:

```rust
#[async_trait]
pub trait SecretBackend: Send + Sync {
    async fn get(&self, path: &SecretPath) -> Result<SecretValue>;
    async fn list(&self, prefix: &str) -> Result<Vec<SecretPath>>;
}
```

| Backend | Crate | Backed by |
|---|---|---|
| `EnvFileBackend` | `gardian-core` | `.env` key=value files; dev and CI |
| `JsonFileBackend` | `gardian-core` | A flat JSON object mapping full secret paths to values; `get`/`list` read the file directly (no path transformation, unlike `EnvFileBackend`) |
| `SubprocessBackend` | `gardian-core` | Shells out to an external command with a `{path}` placeholder (e.g. `"pass show {path}"`, `"vault kv get -field=value {path}"`). `list` is unsupported and always returns empty — the wrapped CLI has no generic listing contract |
| `OpenBaoBackend` | `gardian-core` | OpenBao / Vault KV v2 over HTTP, selected automatically via `BAO_ADDR` — see [OpenBao backend](#openbao-backend) |
| `VaultBackend` | `gardian-vault` | HashiCorp Vault KV v2 |
| `AwsBackend` | `gardian-aws` | AWS Secrets Manager (string secrets) |
| `KeeperBackend` | planned | Keeper Secrets Manager |

Select the backend via `[backend] type = "..."` in `gardian.toml`. Gardian never reads
from two backends simultaneously; swap backends by changing config, not code.

---

## Integration with Occitan Services

**Fondament** (composition engine) calls `resolve_credentials` during prompt assembly. If
the result is `Degraded`, Fondament inserts the MOTD block (`build_motd`) at the end of
the system prompt so the agent knows which tools it cannot use before the first message
arrives.

**Charradissa** (automated daemons) run in client mode. Each daemon has one API key. At
startup it authenticates to obtain a root token, then issues an agent token per dispatch
task. Tokens are refreshed automatically via `needs_refresh` before the refresh window
elapses.

**Farga** (log and memory store) is a planned audit destination. Setting
`[audit] destination = "farga"` will route structured `AuditEntry` records to Farga for
long-term retention, querying, and anomaly detection.

---

## Testing

Run the full workspace test suite:

```sh
cargo test --workspace
```

`gardian-core` uses `tempfile` in dev-dependencies for backend tests that require
temporary files. The `EnvFileBackend` is the easiest backend to test with: write a temp
`.env` file, assert `get` and `list` return expected values.

Example integration test pattern:

```rust
#[tokio::test]
async fn test_resolve_jira_credentials() {
    use std::sync::Arc;
    use gardian_core::{
        auth::{ApiKeyAuth, CallerIdentity},
        backend::EnvFileBackend,
        chain::Gardian,
        convention::CapabilityConvention,
    };

    let mut env = tempfile::NamedTempFile::new().unwrap();
    writeln!(env, "ACME_ORG_JIRA_EMAIL=bot@acme.com").unwrap();
    writeln!(env, "ACME_ORG_JIRA_API_TOKEN=secret").unwrap();

    let auth = Arc::new(ApiKeyAuth::new(vec![("k".into(), "acme".into())]));
    let backend = Arc::new(EnvFileBackend::new(env.path().to_path_buf()));
    let convention = CapabilityConvention::from_yaml(
        "capabilities:\n  jira_access:\n    secrets: [jira_email, jira_api_token]\n    scope: org"
    ).unwrap();

    let g = Gardian::new_embedded(auth, backend, convention, "acme".into(), 3600, 300);
    let root = g.authenticate(CallerIdentity::ApiKey("k".into())).await.unwrap();
    let addr = "fondament/app-architect".parse().unwrap();
    let token = g.issue_agent_token(&root, &addr).await.unwrap();

    let result = g.resolve_credentials(&token, "jira_access").await;
    // assert Resolved(...)
}
```

---

## Key Dependencies

| Crate | Used by | Purpose |
|---|---|---|
| `tokio` | all | async runtime |
| `axum` | `gardian-server` | HTTP server |
| `serde` + `serde_yaml` + `toml` | `gardian-core` | config and convention parsing |
| `async-trait` | `gardian-core` | `AuthBackend`, `SecretBackend`, `AuditWriter` traits |
| `reqwest` | `gardian-vault` | Vault HTTP client |
| `aws-sdk-secretsmanager` | `gardian-aws` | AWS Secrets Manager SDK |
| `jsonwebtoken` | planned | OIDC JWT verification |
| `clap` | `gardian-cli` | CLI argument parsing |
| `uuid` | `gardian-core` | `TokenId` and token value generation |
| `chrono` | `gardian-core` | Token TTL and audit timestamps |
| `thiserror` | `gardian-core` | `GardianError` derive |
| `tracing` | `gardian-server` | structured logging |

---

## Out of Scope (v1)

- mTLS client certificate auth backend
- Secret rotation triggering (Gardian reads; it does not rotate)
- Web UI for the audit trail
- Multi-region `gardian-server` clustering
- Secret caching / local secret store (always fetches fresh from the backend)
- Non-YAML convention file formats
- KeeperBackend implementation
- `HumanOidcAuth` and `WorkloadOidcAuth` implementations
- Persistent / multi-token store in `gardian-server` (the `/tokens` endpoint is gated by a single configured root credential, `GARDIAN_ROOT_TOKEN`; per-caller root identities and revocation are not yet modelled)

---

## Container image

The Docker image builds straight from the repo root with `rust:1.90-slim` as the builder:

```sh
docker build -t ghcr.io/occitan/gardian:latest .
# local kind:
kind load docker-image ghcr.io/occitan/gardian:latest --name occitan
```

`gardian-server` honours these environment variables (see [Configuration](#configuration) for the full table):

- `GARDIAN_PORT` — listen port (defaults to `7400`).
- `GARDIAN_API_KEY` — API key for `POST /auth`; if unset the server starts but auth always returns `401`.
- `GARDIAN_ORG` — org name prefix for secret paths (defaults to `occitan`).
- `GARDIAN_CAPABILITIES_PATH` — path to `capabilities.yaml` (defaults to `conventions/capabilities.yaml`).
- `GARDIAN_ROOT_TOKEN` — the root credential gating `POST /tokens`. Callers must send
  it as `Authorization: Bearer <token>`; it is compared in constant time. **If it is
  unset, `POST /tokens` rejects every request with `401` (fail closed).** Set it to a
  high-entropy secret resolved from your secret backend, not a hard-coded value.

The server also exposes `GET /health` returning `200 application/json {"status":"ok"}`
for readiness probes. See `Caissa/docs/install.md` for the full-stack deploy.

