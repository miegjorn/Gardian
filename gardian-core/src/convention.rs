use crate::audit::MintedAudit;
use crate::error::{GardianError, Result};
use crate::types::{CapabilityId, CredentialMap, ToolId};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};

/// How a capability's credentials are produced.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityKind {
    /// Read the listed secrets from the backend and return them as they are.
    #[default]
    Static,
    /// Mint a short-lived GitHub App installation token just in time (Gardian#39).
    GithubAppToken,
}

/// Where the GitHub App credentials live (secret names under the capability's `secrets_path`) and
/// what the minted token may do.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GithubAppSpec {
    pub app_id_secret: String,
    pub installation_id_secret: String,
    pub private_key_secret: String,
    /// Repository names (not `owner/name`) the token is limited to.
    pub repositories: Vec<String>,
    /// e.g. `contents: write`, `pull_requests: write`.
    pub permissions: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilityDef {
    #[serde(default)]
    pub secrets: Vec<String>,
    pub scope: String, // "org" | "project"
    #[serde(default)]
    pub requires_approval: bool,
    /// Read the secrets from this shared path prefix (`{org}` is substituted) instead of the
    /// caller's own `<org>/org/<address>/` path. Such a capability is **default-deny**: the
    /// caller's own path no longer isolates the secrets, so only addresses whose `policies:`
    /// entry lists the capability may resolve it (Gardian#39).
    #[serde(default)]
    pub secrets_path: Option<String>,
    /// Default-deny without a shared path: only addresses whose policy lists the capability may
    /// resolve it. Implied by `secrets_path`.
    #[serde(default)]
    pub restricted: bool,
    #[serde(default)]
    pub kind: CapabilityKind,
    /// Required for (and only valid with) `kind: github_app_token`.
    #[serde(default)]
    pub github: Option<GithubAppSpec>,
}

impl CapabilityDef {
    /// Restricted capabilities may be resolved only by addresses whose policy lists them.
    pub fn is_restricted(&self) -> bool {
        self.restricted || self.secrets_path.is_some() || self.kind != CapabilityKind::Static
    }
}

/// A shared secret path must be a plain relative path: no empty or dot segments, so a config
/// typo can never read outside the intended prefix.
fn valid_segment(s: &str) -> bool {
    crate::address::valid_path_segment(s)
}

/// Capability names are plain identifiers (this also rejects YAML merge keys such as `<<`).
fn valid_capability_name(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
}

fn validate_github_spec(cap: &str, def: &CapabilityDef) -> Result<()> {
    let err = |m: &str| GardianError::Convention(format!("capability '{}': {}", cap, m));
    if def.kind == CapabilityKind::Static {
        return if def.github.is_some() {
            Err(err("`github` is only valid with kind: github_app_token"))
        } else {
            Ok(())
        };
    }
    let spec = def
        .github
        .as_ref()
        .ok_or_else(|| err("kind github_app_token requires `github`"))?;
    if def.secrets_path.is_none() {
        return Err(err("kind github_app_token requires `secrets_path`"));
    }
    // Minting reads org-wide credentials; a project scope gate does not apply to it, so refuse the
    // combination instead of leaving the two code paths to disagree.
    if def.scope != "org" {
        return Err(err("kind github_app_token requires `scope: org`"));
    }
    for s in [
        &spec.app_id_secret,
        &spec.installation_id_secret,
        &spec.private_key_secret,
    ] {
        if !valid_segment(s) {
            return Err(err("invalid secret name in `github`"));
        }
    }
    if spec.repositories.is_empty()
        || !spec
            .repositories
            .iter()
            .all(|r| valid_segment(r) && r.len() <= 100)
    {
        return Err(err(
            "`repositories` must be a non-empty list of plain repository names",
        ));
    }
    if spec.permissions.is_empty() {
        return Err(err("`permissions` must not be empty"));
    }
    for (k, v) in &spec.permissions {
        if k.is_empty() || !k.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
            return Err(err("invalid permission name"));
        }
        if !matches!(v.as_str(), "read" | "write" | "admin") {
            return Err(err("permission level must be read, write or admin"));
        }
    }
    Ok(())
}

fn validate_secrets_path(cap: &str, path: &str) -> Result<()> {
    let ok = !path.is_empty()
        && !path.starts_with('/')
        && path.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '{' | '}'))
        });
    if ok {
        Ok(())
    } else {
        Err(GardianError::Convention(format!(
            "capability '{}': invalid secrets_path '{}'",
            cap, path
        )))
    }
}

/// Per-address allow-list. An address with a policy may resolve **only** the listed capabilities;
/// addresses without a policy keep the default behaviour (any defined capability, limited by the
/// secrets that exist under their own path). Matching is exact on
/// [`CompositionAddress::policy_key`](crate::address::CompositionAddress::policy_key).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddressPolicy {
    pub address: String,
    pub allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConventionFile {
    capabilities: HashMap<String, CapabilityDef>,
    #[serde(default)]
    policies: Vec<AddressPolicy>,
}

#[derive(Debug, Clone)]
pub struct CapabilityConvention {
    capabilities: HashMap<String, CapabilityDef>,
    policies: HashMap<String, Vec<String>>,
}

impl CapabilityConvention {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        // Parse into a generic value first: unlike a typed map, it rejects duplicate keys (a second
        // `capabilities:` or a repeated capability name must never silently override the first).
        let value: serde_yaml::Value =
            serde_yaml::from_str(yaml).map_err(|e| GardianError::Convention(e.to_string()))?;
        let file: ConventionFile =
            serde_yaml::from_value(value).map_err(|e| GardianError::Convention(e.to_string()))?;
        if let Some(bad) = file.capabilities.keys().find(|n| !valid_capability_name(n)) {
            return Err(GardianError::Convention(format!(
                "invalid capability name '{}'",
                bad
            )));
        }
        for (name, def) in &file.capabilities {
            if let Some(sp) = &def.secrets_path {
                validate_secrets_path(name, sp)?;
            }
            validate_github_spec(name, def)?;
        }
        for (name, def) in &file.capabilities {
            // `scope: projet` would silently skip the project check
            if !matches!(def.scope.as_str(), "org" | "project") {
                return Err(GardianError::Convention(format!(
                    "capability '{}': scope must be 'org' or 'project', got '{}'",
                    name, def.scope
                )));
            }
        }
        let mut policies: HashMap<String, Vec<String>> = HashMap::new();
        for p in file.policies {
            // A policy that can never match (typo, `+stance`, space, case) would silently leave
            // the address on the default-allow path, so the address must be well-formed...
            if p.address.len() > crate::address::MAX_ADDRESS_LEN
                || !p.address.split('/').all(valid_segment)
            {
                return Err(GardianError::Convention(format!(
                    "invalid policy address '{}': use '/'-separated plain segments, no '+stance'",
                    p.address
                )));
            }
            // ... and listed once: two entries for one address would be unioned and widen access.
            if policies.contains_key(&p.address) {
                return Err(GardianError::Convention(format!(
                    "duplicate policy for address '{}'",
                    p.address
                )));
            }
            if let Some(unknown) = p.allow.iter().find(|c| !file.capabilities.contains_key(*c)) {
                return Err(GardianError::Convention(format!(
                    "policy for '{}' allows undefined capability '{}'",
                    p.address, unknown
                )));
            }
            policies.insert(p.address, p.allow);
        }
        Ok(Self {
            capabilities: file.capabilities,
            policies,
        })
    }

    pub fn from_file(path: &std::path::Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)?;
        Self::from_yaml(&content)
    }

    pub fn get(&self, capability: &str) -> Option<&CapabilityDef> {
        self.capabilities.get(capability)
    }

    /// Like [`is_allowed`](Self::is_allowed), but also enforces default-deny: a **restricted**
    /// capability (shared `secrets_path`, or `restricted: true`) is permitted only to an address
    /// whose policy lists it. An address with no policy is refused, so an identity can never reach
    /// org-wide secrets just because it has no allow-list.
    pub fn is_permitted(&self, policy_key: &str, capability: &str) -> bool {
        match self.policies.get(policy_key) {
            Some(allow) => allow.iter().any(|c| c == capability),
            None => !self
                .capabilities
                .get(capability)
                .map(CapabilityDef::is_restricted)
                .unwrap_or(false),
        }
    }

    /// Number of per-address policies loaded.
    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }

    /// Alias of [`is_permitted`](Self::is_permitted). It used to fail open for restricted
    /// capabilities; it now enforces default-deny so no caller can bypass it by using this name.
    pub fn is_allowed(&self, policy_key: &str, capability: &str) -> bool {
        self.is_permitted(policy_key, capability)
    }

    pub fn all(&self) -> &HashMap<String, CapabilityDef> {
        &self.capabilities
    }
}

// CredentialResult — outcome of resolve_credentials()
#[derive(Debug, Clone)]
pub enum CredentialResult {
    Resolved(CredentialMap),
    /// Minted just in time (Gardian#39): the credentials, when they expire, and what to audit.
    Minted {
        credentials: CredentialMap,
        expires_at: DateTime<Utc>,
        audit: MintedAudit,
    },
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
    /// An upstream service refused the request. The text is a *static* explanation: it can never
    /// carry a response body, a token or a secret.
    UpstreamRejected(&'static str),
}

impl DisabledCapability {
    /// Short, static, non-sensitive explanation of why the capability is unavailable.
    pub fn reason_text(&self) -> String {
        match &self.reason {
            DegradationReason::SecretNotFound => "secret not found".to_string(),
            DegradationReason::ScopeExceeded => "scope exceeded".to_string(),
            DegradationReason::ApprovalRequired => "approval required".to_string(),
            DegradationReason::BackendUnavailable => "backend unavailable".to_string(),
            DegradationReason::UpstreamRejected(why) => format!("upstream rejected: {}", why),
        }
    }

    pub fn motd_line(&self) -> String {
        format!("  - {} ({})", self.capability, self.reason_text())
    }
}

pub fn build_motd(disabled: &[DisabledCapability]) -> String {
    if disabled.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = disabled.iter().map(|d| d.motd_line()).collect();
    format!(
        "Warning: Credential notice from Gardian:\nThe following capabilities are unavailable in this session:\n{}\n\nYou retain full knowledge but cannot take actions requiring these credentials.\nState this clearly if asked to perform affected operations.",
        lines.join("\n")
    )
}
