# Gardian

Credential chain gateway fronting OpenBao. Rust workspace: `gardian-core` (types, backends, chain logic) + `gardian-server` (axum HTTP server).

Key env vars: GARDIAN_PORT (default 7400), GARDIAN_API_KEY, GARDIAN_ORG (default "occitan"), BAO_ADDR, BAO_MOUNT, BAO_FIELD, BAO_TOKEN.

Backend selection: OpenBao is the active backend. AWS and Vault backends exist as opt-in crates (gardian-aws, gardian-vault) but are not wired in main.rs by default.

Run `cargo check` before committing.
