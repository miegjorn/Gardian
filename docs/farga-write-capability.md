# `farga_write` — Farga write secret via the credential chain (Gardian#30)

Context: Farga is adding bearer authentication on its write routes (miegjorn/Farga#19). The
stream-provision Job (nervi #20(b)) and the SRE sensor (nervi #9) must be able to write signals.
**Decision (option C):** Caissa's deploy-time *minter* walks the credential chain and gives
consumers only the **resolved static secret**. Farga compares that value locally. Consumers never
hold an agent token or the root bearer.

## Pieces

| Piece | Where |
|---|---|
| Capability `farga_write` → secret `farga_api_token`, scope `org` | `conventions/capabilities.yaml` |
| Identity `occitan/farga-writer` allowed **only** `farga_write` | `policies:` block in the same file |
| Secret value | OpenBao KV v2 (see below) |

### The policy

`policies` is a per-address allow-list. An address listed there can resolve **only** the
capabilities named; anything else (including undefined capabilities) is denied as *scope exceeded*,
**even if secrets for it exist under that identity's path**. Matching is exact on the address
without its stance, so `occitan/farga-writer+anything` is bound by the same policy. Addresses with no
policy behave exactly as before. A policy naming an undefined capability is rejected at load.

The reverse direction is enforced by path layout: secrets are read from
`<org>/org/<address>/<key>`, so no other identity can read the writer's `farga_api_token`.

> **Rollout order:** the `policies` block is only honoured by a Gardian build that includes it.
> Older builds silently ignore it (the path layout still isolates the secret, but the allow-list
> is not enforced). Deploy the new image **before** relying on the restriction.

## OpenBao seed path

For address `occitan/farga-writer` and org `occitan`, Gardian reads (mount `secret`, field `value`):

```
secret/occitan/org/occitan/farga-writer/farga_api_token
```

Seed with the Caissa helper (value on stdin, never on the command line):

```sh
echo -n "$FARGA_WRITE_TOKEN" | scripts/seed-secret.sh occitan/org/occitan/farga-writer/farga_api_token
# equivalent: bao kv put secret/occitan/org/occitan/farga-writer/farga_api_token value=-
```

Use a long random value (≥ 32 bytes). The same value is what Farga is configured to accept.

## Minter flow (Caissa, deploy time)

The minter is the **only** component holding `GARDIAN_ROOT_TOKEN` (root bearer) and
`GARDIAN_API_KEY`. Consumers get neither.

```sh
G=http://gardian:7400
# 1. API key -> RootToken (value is returned; treat as secret)
ROOT=$(curl -sf -X POST $G/auth -H 'content-type: application/json' \
        -d "{\"api_key\":\"$GARDIAN_API_KEY\"}")
ROOT_VAL=$(echo "$ROOT" | jq -r .value); ROOT_ID=$(echo "$ROOT" | jq -r .token_id)

# 2. RootToken + root bearer -> AgentToken for the scoped identity
AG=$(curl -sf -X POST $G/tokens -H 'content-type: application/json' \
      -H "authorization: Bearer $GARDIAN_ROOT_TOKEN" \
      -d "{\"root_token\":\"$ROOT_VAL\",\"address\":\"occitan/farga-writer\"}")

# 3. Resolve the capability. CHECK .status: a denial is HTTP 200 with status "degraded".
OUT=$(curl -sf -X POST $G/credentials/resolve -H 'content-type: application/json' \
       -d "{\"agent_token\":\"$(echo "$AG" | jq -r .value)\",\"capability\":\"farga_write\"}")
[ "$(echo "$OUT" | jq -r .status)" = resolved ] || { echo "farga_write not resolved"; exit 1; }
FARGA_TOKEN=$(echo "$OUT" | jq -r .credentials.farga_api_token)

# 4. Hand $FARGA_TOKEN to consumers (k8s Secret). Then clean up: revoking the root also revokes
#    the agent token it minted (cascade).
curl -sf -X DELETE $G/tokens/$ROOT_ID -H "authorization: Bearer $GARDIAN_ROOT_TOKEN"
```

Notes for the minter:

- **Token lifetimes don't matter here.** The agent token lives ≤ 3600 s and is used once, seconds
  after minting; the consumers only ever hold the static secret. No TTL change is needed.
- **Authenticate the minter with the root bearer in the minter only.** Inject `GARDIAN_ROOT_TOKEN`
  and `GARDIAN_API_KEY` from OpenBao into the minter Job and nowhere else; never into the
  stream-provision Job, the SRE sensor, or Farga. Run it over the in-cluster network only
  (see [transport-security.md](./transport-security.md)); the chart does not yet provide TLS or a
  NetworkPolicy, so restrict who can reach `gardian:7400`.
- Always revoke at the end (step 4), also on failure paths, so a minter run leaves no live tokens.
- Treat `resolved` as the only success; never log `$OUT`, `$ROOT`, `$AG` or `$FARGA_TOKEN`.

## Agent tokens that must outlive the minter

The cleanup step above (`DELETE /tokens/<root token_id>`) is right when the minter only keeps a
**resolved secret**: revoking a root **cascades** to every agent token it issued.

When the thing that must survive is the **agent token itself** (e.g. Caissa mints a token for
`occitan/farga-optimizer` and hands it to a service, Caissa#151), do **not** revoke the root. Let the
root expire on its own TTL (1 hour):

- Natural expiry of a root does **not** cascade. Gardian removes only the expired record, and an
  agent token is validated on its own expiry, never against its root. An agent token issued from a
  root keeps working for its own full hour after that root has expired (pinned by
  `gardian-core/tests/token_lifecycle_tests.rs`, both token stores).
- A root value alone cannot mint anything: `POST /tokens` also needs the `GARDIAN_ROOT_TOKEN`
  bearer. Leaving an unrevoked root to expire therefore adds very little exposure.
- The agent token is exactly 1 hour and cannot be renewed by its holder; refresh it before it
  expires by minting a new one. It can still be revoked individually with `DELETE /tokens/<id>`.
- Once a root has expired, no new agent token can be minted from it.

| Minter keeps | Root at the end |
|---|---|
| a resolved secret only | revoke it (cascades; leaves nothing live) |
| the agent token itself | do not revoke; it expires within 1 h |

## Rotation

1. Generate a new value and re-seed: `echo -n "$NEW" | scripts/seed-secret.sh occitan/org/occitan/farga-writer/farga_api_token`.
2. Caissa re-runs the minter. It resolves the new value (Gardian reads OpenBao on every resolve;
   nothing is cached) and updates the consumers' Secret **and** Farga's accepted value together.
3. Restart consumers/Farga to pick it up.

Agent-token expiry does not affect this: nothing long-lived holds an agent token. A brief window
where Farga and a consumer disagree is possible during step 2–3; if that is unacceptable, Farga#19
could accept two values (current + previous) during rotation.

## Failure modes

| Symptom | Cause |
|---|---|
| `/auth` 401 | wrong `GARDIAN_API_KEY` |
| `/tokens` 401 | missing/wrong `GARDIAN_ROOT_TOKEN` bearer, or unknown/expired RootToken |
| `/credentials/resolve` 200, `status: degraded` | capability not allowed for the identity (policy), or the secret is not seeded |
| 503 | token store (OpenBao) unreachable — fail closed, retry |
