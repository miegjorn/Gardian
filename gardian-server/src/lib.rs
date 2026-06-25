pub mod routes;
pub mod state;

/// Resolve the listen port from an optional `GARDIAN_PORT` value.
///
/// Honours a parseable `u16` value when present, otherwise falls back to the
/// default Gardian port `7400` (including when the value is missing or invalid).
pub fn resolve_port(var: Option<String>) -> u16 {
    var.and_then(|p| p.parse::<u16>().ok()).unwrap_or(7400)
}
