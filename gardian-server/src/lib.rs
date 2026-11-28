pub mod auth_mw;
pub mod config;
pub mod routes;
pub mod state;

/// Resolve the listen port from an optional `GARDIAN_PORT` value.
pub fn resolve_port(var: Option<String>) -> u16 {
    var.and_then(|p| p.parse::<u16>().ok()).unwrap_or(7400)
}
