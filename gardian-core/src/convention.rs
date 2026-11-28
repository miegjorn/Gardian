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
        let file: ConventionFile =
            serde_yaml::from_str(yaml).map_err(|e| GardianError::Convention(e.to_string()))?;
        Ok(Self {
            capabilities: file.capabilities,
        })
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
    if disabled.is_empty() {
        return String::new();
    }
    let lines: Vec<String> = disabled.iter().map(|d| d.motd_line()).collect();
    format!(
        "Warning: Credential notice from Gardian:\nThe following capabilities are unavailable in this session:\n{}\n\nYou retain full knowledge but cannot take actions requiring these credentials.\nState this clearly if asked to perform affected operations.",
        lines.join("\n")
    )
}
