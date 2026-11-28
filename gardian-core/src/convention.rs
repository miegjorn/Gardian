use crate::error::{GardianError, Result};
use crate::types::{CapabilityId, CredentialMap, ToolId};
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize)]
pub struct CapabilityDef {
    pub secrets: Vec<String>,
    pub scope: String, // "org" | "project"
    #[serde(default)]
    pub requires_approval: bool,
}

/// Per-address allow-list. An address with a policy may resolve **only** the listed capabilities;
/// addresses without a policy keep the default behaviour (any defined capability, limited by the
/// secrets that exist under their own path). Matching is exact on
/// [`CompositionAddress::policy_key`](crate::address::CompositionAddress::policy_key).
#[derive(Debug, Clone, Deserialize)]
pub struct AddressPolicy {
    pub address: String,
    pub allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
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
        let file: ConventionFile =
            serde_yaml::from_str(yaml).map_err(|e| GardianError::Convention(e.to_string()))?;
        let mut policies: HashMap<String, Vec<String>> = HashMap::new();
        for p in file.policies {
            if let Some(unknown) = p.allow.iter().find(|c| !file.capabilities.contains_key(*c)) {
                return Err(GardianError::Convention(format!(
                    "policy for '{}' allows undefined capability '{}'",
                    p.address, unknown
                )));
            }
            // Duplicate entries for one address are merged (union), never silently replaced.
            policies.entry(p.address).or_default().extend(p.allow);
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

    /// Number of per-address policies loaded.
    pub fn policy_count(&self) -> usize {
        self.policies.len()
    }

    /// `true` unless `policy_key` has a policy that does not list `capability`.
    pub fn is_allowed(&self, policy_key: &str, capability: &str) -> bool {
        match self.policies.get(policy_key) {
            Some(allow) => allow.iter().any(|c| c == capability),
            None => true,
        }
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
    if disabled.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = disabled.iter().map(|d| d.motd_line()).collect();
    format!(
        "Warning: Credential notice from Gardian:\nThe following capabilities are unavailable in this session:\n{}\n\nYou retain full knowledge but cannot take actions requiring these credentials.\nState this clearly if asked to perform affected operations.",
        lines.join("\n")
    )
}
