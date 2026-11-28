use crate::error::{GardianError, Result};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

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
            CompositionAddress::Role {
                role,
                stance_override,
            } => {
                write!(f, "{}", role)?;
                if let Some(s) = stance_override {
                    write!(f, "+{}", s)?;
                }
                Ok(())
            }
            CompositionAddress::Composed {
                project,
                facet,
                stance,
            } => {
                write!(f, "{}", project)?;
                if let Some(fa) = facet {
                    write!(f, "/{}", fa)?;
                }
                write!(f, "+{}", stance)
            }
        }
    }
}

impl CompositionAddress {
    /// The address without its stance (`role`, or `project[/facet]`). Per-address capability
    /// policies match on this, so appending `+stance` can never escape a policy.
    pub fn policy_key(&self) -> String {
        match self {
            CompositionAddress::Role { role, .. } => role.clone(),
            CompositionAddress::Composed { project, facet, .. } => match facet {
                Some(f) => format!("{}/{}", project, f),
                None => project.clone(),
            },
        }
    }

    pub fn scope_prefix(&self, org: &str) -> String {
        match self {
            CompositionAddress::Role { role, .. } => format!("{}/org/{}", org, role),
            CompositionAddress::Composed { project, facet, .. } => match facet {
                Some(f) => format!("{}/{}/{}", org, project, f),
                None => format!("{}/{}", org, project),
            },
        }
    }
}
