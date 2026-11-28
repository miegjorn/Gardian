# OpenBao policy for Gardian's token store (GARDIAN_TOKEN_STORE=openbao), Gardian#20.
#
# Attach to the token/auth role Gardian uses as BAO_TOKEN. Adjust `secret` (BAO_MOUNT) and
# `_gardian/tokens` (GARDIAN_TOKEN_PREFIX) if you changed them.
#
#   bao policy write gardian-token-store docs/openbao-token-store-policy.hcl
#
# Agents, provisioners and every other identity must have NO access to this path: the records
# hold token metadata (never values), but write access would allow forging records.
# Gardian's secret-read access (`secret/data/<org>/...`) is a separate, read-only grant.

path "secret/data/_gardian/tokens/*" {
  capabilities = ["create", "read", "update", "delete"]
}

# list, hard-delete (all versions) and the startup health check
path "secret/metadata/_gardian/tokens/*" {
  capabilities = ["read", "list", "delete"]
}
