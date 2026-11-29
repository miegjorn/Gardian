//! Startup configuration loading, shared by `main` and `gardian-server --check-config`.
//!
//! Policy (Gardian#36): a configuration file that was **asked for** must be usable. Silently
//! degrading hid a broken image for weeks (the capabilities file was missing, every capability
//! check degraded, and nothing failed). So:
//!
//! - `GARDIAN_CAPABILITIES_PATH` / `GARDIAN_OIDC_POLICY_PATH` **set** and the file is missing or
//!   does not parse -> startup error.
//! - Variable **unset** and the default file does not exist -> the old behaviour (local dev):
//!   capabilities degrade with a warning, OIDC stays disabled.
//! - A default file that exists but does not parse -> startup error (never a silent empty
//!   convention).

use std::path::Path;

use anyhow::{bail, Context, Result};
use gardian_core::auth::OidcPolicy;
use gardian_core::convention::CapabilityConvention;

pub const DEFAULT_CAPABILITIES_PATH: &str = "conventions/capabilities.yaml";
pub const DEFAULT_OIDC_POLICY_PATH: &str = "conventions/oidc-policy.yaml";

pub fn load_convention(configured: Option<&str>) -> Result<CapabilityConvention> {
    load_convention_at(configured, DEFAULT_CAPABILITIES_PATH)
}

pub fn load_convention_at(configured: Option<&str>, default: &str) -> Result<CapabilityConvention> {
    let path = configured.unwrap_or(default);
    if !Path::new(path).exists() {
        if configured.is_some() {
            bail!(
                "GARDIAN_CAPABILITIES_PATH is set to '{path}' but the file does not exist \
                 (is it missing from the image or ConfigMap mount?)"
            );
        }
        tracing::warn!(
            path,
            "capabilities file not found; all capability checks return degraded. \
             Set GARDIAN_CAPABILITIES_PATH or place conventions/capabilities.yaml in the working directory."
        );
        return Ok(CapabilityConvention::from_yaml("capabilities: {}")?);
    }
    let c = CapabilityConvention::from_file(Path::new(path))
        .with_context(|| format!("capabilities file '{path}' is invalid"))?;
    tracing::info!(path, "loaded capability conventions");
    Ok(c)
}

pub fn load_oidc(configured: Option<&str>) -> Result<Option<OidcPolicy>> {
    load_oidc_at(configured, DEFAULT_OIDC_POLICY_PATH)
}

pub fn load_oidc_at(configured: Option<&str>, default: &str) -> Result<Option<OidcPolicy>> {
    let path = configured.unwrap_or(default);
    if !Path::new(path).exists() {
        if configured.is_some() {
            bail!("GARDIAN_OIDC_POLICY_PATH is set to '{path}' but the file does not exist");
        }
        tracing::info!(path, "OIDC policy not found; POST /authorize disabled");
        return Ok(None);
    }
    let policy = OidcPolicy::from_file(Path::new(path))
        .with_context(|| format!("OIDC policy '{path}' is invalid"))?;
    tracing::info!(issuer = %policy.issuer, audience = %policy.audience, "OIDC policy loaded");
    Ok(Some(policy))
}

/// `GARDIAN_GITHUB_API_URL` (optional). The JWT signed with the GitHub App key is sent there, so a
/// bad value is a startup error: https only, no credentials/query/fragment. Plain http to
/// loopback is accepted only with `GARDIAN_GITHUB_API_ALLOW_HTTP_LOOPBACK=1` (tests).
pub fn load_github_api_base(
    url: Option<&str>,
    allow_http_loopback: Option<&str>,
) -> Result<Option<String>> {
    match url {
        None => Ok(None),
        Some(u) => gardian_core::github_app::validate_api_base(u, allow_http_loopback == Some("1"))
            .map(Some)
            .map_err(|e| anyhow::anyhow!("GARDIAN_GITHUB_API_URL: {e}")),
    }
}

/// `gardian-server --check-config`: load exactly what the server loads at startup, but require
/// the capabilities file to exist and define at least one capability. Returns a one-line
/// summary; any error means the image / mounts are not runnable.
pub fn check(
    capabilities: Option<&str>,
    oidc: Option<&str>,
    github_api_url: Option<&str>,
    github_allow_http_loopback: Option<&str>,
) -> Result<String> {
    check_at(
        capabilities.unwrap_or(DEFAULT_CAPABILITIES_PATH),
        oidc,
        DEFAULT_OIDC_POLICY_PATH,
        github_api_url,
        github_allow_http_loopback,
    )
}

pub fn check_at(
    caps_path: &str,
    oidc: Option<&str>,
    oidc_default: &str,
    github_api_url: Option<&str>,
    github_allow_http_loopback: Option<&str>,
) -> Result<String> {
    if !Path::new(caps_path).exists() {
        bail!("capabilities file not found at '{caps_path}'");
    }
    let c = load_convention_at(Some(caps_path), caps_path)?;
    if c.all().is_empty() {
        bail!("capabilities file '{caps_path}' defines no capabilities");
    }
    let mut names: Vec<&str> = c.all().keys().map(String::as_str).collect();
    names.sort_unstable();
    let oidc_state = match load_oidc_at(oidc, oidc_default)? {
        Some(p) => format!("enabled (issuer {})", p.issuer),
        None => "disabled".to_string(),
    };
    let github_state = match load_github_api_base(github_api_url, github_allow_http_loopback)? {
        Some(_) => "overridden (validated)",
        None => "default",
    };
    Ok(format!(
        "config ok: capabilities '{caps_path}' defines {} [{}]; {} address polic(y/ies); oidc {}; github api {}",
        names.len(),
        names.join(", "),
        c.policy_count(),
        oidc_state,
        github_state
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn file(content: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::NamedTempFile::new().unwrap();
        write!(f, "{content}").unwrap();
        f
    }

    #[test]
    fn configured_but_missing_capabilities_is_a_startup_error() {
        let err = load_convention_at(Some("/nonexistent/caps.yaml"), "x").unwrap_err();
        assert!(
            err.to_string().contains("GARDIAN_CAPABILITIES_PATH"),
            "{err}"
        );
    }

    #[test]
    fn unset_and_default_missing_keeps_the_dev_fallback() {
        let c = load_convention_at(None, "/nonexistent/default.yaml").unwrap();
        assert!(c.all().is_empty());
    }

    #[test]
    fn unparseable_capabilities_is_an_error_not_a_silent_empty_convention() {
        let f = file("capabilities: [this is not a map");
        assert!(load_convention_at(Some(f.path().to_str().unwrap()), "x").is_err());
        // also when it is only the default path
        assert!(load_convention_at(None, f.path().to_str().unwrap()).is_err());
    }

    #[test]
    fn invalid_policy_in_capabilities_is_an_error() {
        let f = file(
            "capabilities:\n  a:\n    secrets: [s]\n    scope: org\npolicies:\n  - address: x/y\n    allow: [nope]\n",
        );
        assert!(load_convention_at(Some(f.path().to_str().unwrap()), "x").is_err());
    }

    #[test]
    fn oidc_configured_but_missing_or_invalid_is_an_error() {
        assert!(load_oidc_at(Some("/nonexistent/oidc.yaml"), "x").is_err());
        let f = file("issuer: [");
        assert!(load_oidc_at(Some(f.path().to_str().unwrap()), "x").is_err());
        assert!(load_oidc_at(None, "/nonexistent/default-oidc.yaml")
            .unwrap()
            .is_none());
    }

    #[test]
    fn check_passes_for_the_shipped_capabilities_file_and_lists_farga_write() {
        let shipped =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml");
        let out = check_at(
            shipped.to_str().unwrap(),
            None,
            "/nonexistent/oidc.yaml",
            None,
            None,
        )
        .unwrap();
        assert!(out.contains("farga_write"), "{out}");
        assert!(out.contains("oidc disabled"), "{out}");
    }

    #[test]
    fn check_fails_when_the_file_is_missing_or_empty() {
        assert!(check_at("/nonexistent/caps.yaml", None, "x", None, None).is_err());
        let f = file("capabilities: {}");
        assert!(check_at(f.path().to_str().unwrap(), None, "x", None, None).is_err());
    }

    #[test]
    fn github_api_url_is_validated_at_startup_and_by_check_config() {
        assert_eq!(load_github_api_base(None, None).unwrap(), None);
        assert!(load_github_api_base(Some("https://api.github.com"), None)
            .unwrap()
            .is_some());
        for bad in [
            "",
            "http://api.github.com",
            "https://u:p@x.com",
            "https://x.com?q=1",
            "gopher://x",
        ] {
            assert!(load_github_api_base(Some(bad), None).is_err(), "{bad:?}");
        }
        // loopback http only behind the explicit flag
        assert!(load_github_api_base(Some("http://127.0.0.1:8080"), None).is_err());
        assert!(load_github_api_base(Some("http://127.0.0.1:8080"), Some("1")).is_ok());
        assert!(load_github_api_base(Some("http://example.com"), Some("1")).is_err());
        // check-config fails on a bad value
        let shipped =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../conventions/capabilities.yaml");
        let p = shipped.to_str().unwrap();
        assert!(check_at(
            p,
            None,
            "/nonexistent/oidc.yaml",
            Some("http://evil.example"),
            None
        )
        .is_err());
        assert!(check_at(
            p,
            None,
            "/nonexistent/oidc.yaml",
            Some("https://ghe.example.com/api/v3"),
            None
        )
        .is_ok());
    }
}
