# `kind: github_app_token` — just-in-time GitHub App installation tokens (Gardian#39)

Gardian can mint a **short-lived GitHub App installation token** at `POST /credentials/resolve`
from the `guilhem-bot` App credentials. The App private key and the JWT signing stay inside
Gardian; the caller (e.g. Farga's optimizer, miegjorn/Farga#20) only ever receives the token.

> **Status:** implemented and tested against a mock GitHub. It has **not** been verified against
> real GitHub: the App does not exist yet (Occitan#41). Treat the first live run as a test.

## One-pass setup: create the GitHub App and seed OpenBao (for Occitan#41)

Do this once, as an owner of the `miegjorn` organisation. Total: one App, one key, three secrets.

**Which App?** Decision: the shipped default is a **dedicated minimal App**, `farga-optimizer-bot`
(Contents + Pull requests write only, installed on `Farga` only, no webhook). Its private key lives
**only in OpenBao and Gardian**, so a compromised agent pod, which today holds `guilhem-bot`'s key
in `/creds`, cannot mint anything for Farga.

The alternative is to **reuse `guilhem-bot`** (Contents, Pull requests and Issues write on all 9
repos, see the Occitan design spec): edit the three secret names as described above and skip the
App creation. Gardian still narrows each token to Farga and two permissions, but that App's key is
already in every agent pod, so the narrowing only limits what *this capability* hands out, not what
a compromised pod can do with the key. Creating the dedicated App takes the same one-pass effort.
The choice is the owner's; both are config-only.

### 1. Create the App (GitHub UI)

1. GitHub → the `miegjorn` organisation → **Settings → Developer settings → GitHub Apps → New GitHub App**.
2. Name (e.g. `farga-optimizer-bot`), Homepage URL (any URL, e.g. the organisation page).
3. **Webhook:** untick *Active* (no webhook, no secret needed).
4. **Repository permissions**, and nothing else:
   - Contents: **Read and write**
   - Pull requests: **Read and write**
   - (Metadata: Read-only is added automatically.) No organisation or account permissions.
5. **Where can this GitHub App be installed?** *Only on this account*. Click **Create GitHub App**.
6. Note the **App ID** (numeric, at the top of the App's settings page). It must be **digits only**:
   the Client ID (`Iv1.…`) is a different value and is rejected.
7. **Generate a private key** (bottom of the same page). A `.pem` file downloads; treat it like a
   password.

### 2. Install it on Farga only

1. In the App's settings → **Install App** → `miegjorn` → **Only select repositories** → `Farga`
   → **Install**.
2. Note the **Installation ID**: it is the number at the end of the URL you land on,
   `https://github.com/organizations/miegjorn/settings/installations/<INSTALLATION_ID>`.

### 3. Seed OpenBao (values on stdin, never on the command line)

Caissa's `scripts/seed-secret.sh` reads the value from stdin so it never lands in argv, shell
history or `ps`. The plain form (no `--field`) does `bao kv put secret/<path> value=-`: it creates
the secret or replaces it with `{value: ...}`, which is exactly right for these single-field
secrets and is also the rotation command. (With `--field <name>` the script patches one field
instead and needs `--create` for a first-time seed; not needed here. Check `--help` on your
checkout is current: these flags changed in Caissa #136.) Use `read -rs` so the IDs are neither
echoed nor kept in history:

```bash
cd Caissa
read -rsp "App ID: " APP_ID; echo
printf %s "$APP_ID"      | scripts/seed-secret.sh occitan/farga-github-app-id
read -rsp "Installation ID: " INSTALL_ID; echo
printf %s "$INSTALL_ID"  | scripts/seed-secret.sh occitan/farga-github-app-installation-id
scripts/seed-secret.sh occitan/farga-github-app-private-key < /path/to/downloaded-key.pem
unset APP_ID INSTALL_ID
shred -u /path/to/downloaded-key.pem    # the only copy now lives in OpenBao
```

How the `.pem` stays off the command line: `scripts/seed-secret.sh occitan/farga-github-app-private-key
< file.pem` redirects the *file contents* into the script's stdin. Only the file's path appears on the
command line, never its contents, so the key is not in argv, `ps` or shell history. (Do not use
`echo "$(cat key.pem)"` or pass the key as an argument.) After seeding, remove every local copy:
the browser download (check `~/Downloads`), any renamed copy and the trash. `shred -u` is best
effort: on journaling or copy-on-write file systems (and WSL) overwritten blocks may survive, so
also keep the key off synced folders and treat the **GitHub App's key list as the real control**:
if a copy might have leaked, generate a new key in the App settings, re-seed, and delete the old one.
To confirm the seed worked without printing the key: resolve `farga_docs_pr` as in step 4.

If you reuse `guilhem-bot` instead, nothing needs seeding (`occitan/github-app-*` already exist);
do **not** overwrite those paths with a different App's values, Guilhem and the component agents
use them.

### 4. Verify (token never printed)

With the minter flow from `docs/farga-write-capability.md`, get an agent token for address
`occitan/farga-optimizer` and resolve `farga_docs_pr`: expect `status: resolved`, a
`credentials.github_token` starting with `ghs_`, and an `expires_at` about an hour out. Then, from
the same shell, without echoing the token:

```bash
curl -s -H "Authorization: Bearer $TOKEN" -H "Accept: application/vnd.github+json" \
  https://api.github.com/installation/repositories | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d["total_count"], [r["name"] for r in d["repositories"]])'
# expect: 1 ['Farga']
```

An identity other than `occitan/farga-optimizer` must get `degraded` / `scope exceeded` for the same
capability.

## Caller contract (exact shapes, for the Farga side)

Capability `farga_docs_pr`, identity `occitan/farga-optimizer`. In-cluster URL
`http://gardian.occitan-system.svc:7400` (plain HTTP inside the cluster, see
[transport-security.md](./transport-security.md)).

**Request** (no `Authorization` header: the agent token goes in the body):

```http
POST /credentials/resolve HTTP/1.1
Content-Type: application/json

{"agent_token": "<agent token for occitan/farga-optimizer>", "capability": "farga_docs_pr"}
```

```sh
curl -sS -X POST "$GARDIAN_URL/credentials/resolve" -H 'content-type: application/json' \
  -d "{\"agent_token\":\"$AGENT_TOKEN\",\"capability\":\"farga_docs_pr\"}"
```

**Success** (`200`):

```json
{
  "status": "resolved",
  "credentials": { "github_token": "ghs_..." },
  "motd": null,
  "expires_at": "2026-11-29T13:04:05.123456789+00:00"
}
```

- `credentials` contains exactly one key, `github_token`. Use it as `Authorization: Bearer <token>`
  (or `x-access-token:<token>` for git over HTTPS) against `miegjorn/Farga` only.
- `expires_at` is RFC 3339 and about one hour away. It is present **only** for minted credentials
  (absent for static capabilities). `motd` is always present and `null` on success.
- Do not store the token: resolve again for each PR (Gardian mints a fresh token every time).

**Refused / not available** (`200`, **not** 403; always check `status`):

```json
{
  "status": "degraded",
  "credentials": {},
  "motd": "degraded capabilities: farga_docs_pr (scope exceeded)"
}
```

`motd` reasons: `scope exceeded` (identity not allowed), `secret not found` (App secrets not seeded),
`upstream rejected: repository not in the app installation or permission not granted (HTTP 422)`.
There is no `expires_at` and `credentials` is empty.

**Errors:**

| HTTP | Meaning |
|---|---|
| `401` | agent token unknown, expired (agent tokens last 1 h) or revoked; get a new one |
| `503` | GitHub unreachable or refusing the App credentials, or the token store is down. Fail closed; retry later (the body is empty) |
| `4xx` | malformed JSON / wrong content type |

### How the caller obtains the agent token

`/credentials/resolve` needs an **agent token** for `occitan/farga-optimizer`. A service must never
hold the root bearer (`GARDIAN_ROOT_TOKEN`), and agent tokens live **1 hour (fixed)**. So the caller
must be handed a *fresh agent token*, minted by Caissa's minter with `POST /auth` + `POST /tokens`
(address `occitan/farga-optimizer`, see [farga-write-capability.md](./farga-write-capability.md)):

- **Job per run (simplest):** the minter creates the agent token when it starts the optimizer Job
  and passes it in (a Secret). One hour covers a run. No renewal logic in Farga.
- **Long-running service:** the minter must refresh a Secret with a new agent token well before the
  hour is up (every ~30 min), and the service must re-read it before each resolve. A service cannot
  renew it itself, because renewal needs the root bearer.

On `401` from resolve, re-read the Secret once; if still `401`, fail the run (do not retry in a loop).

## Configuration (`conventions/capabilities.yaml`)

```yaml
capabilities:
  farga_docs_pr:
    kind: github_app_token
    scope: org
    secrets_path: "{org}"               # shared path, not the caller's own
    github:
      app_id_secret: farga-github-app-id
      installation_id_secret: farga-github-app-installation-id
      private_key_secret: farga-github-app-private-key
      repositories: [Farga]             # repository names, not owner/name
      permissions: {contents: write, pull_requests: write}
policies:
  - address: occitan/farga-optimizer
    allow: [farga_docs_pr]
```

OpenBao paths read (KV v2, field `value`), with org `occitan`, for the **dedicated App** that is the
shipped default: `secret/occitan/farga-github-app-id`,
`secret/occitan/farga-github-app-installation-id`, `secret/occitan/farga-github-app-private-key`.

To reuse the existing `guilhem-bot` App instead, change those three names in `capabilities.yaml` to
`github-app-id`, `github-app-installation-id`, `github-app-private-key` (the paths Caissa already
seeds). That is a YAML-only change (covered by a test) with a security caveat, see below.

Optional env: `GARDIAN_GITHUB_API_URL` (default `https://api.github.com`; for GitHub Enterprise;
must be https, see the threat model). **An empty value is a startup failure**, so a Helm value that
renders to an empty string would crash-loop the pod: leave the variable unset instead.

The config is validated at startup (`gardian-server --check-config` too): the capability needs a
`github` section and a `secrets_path`; repository and permission names are checked; levels must be
`read`, `write` or `admin`.

## Who may resolve it: default-deny

The App credentials are org-wide, so the caller's own secret path no longer isolates them. A
capability with a `secrets_path` (or `restricted: true`) is therefore **default-deny**: only an
address whose `policies:` entry lists it may resolve it. An identity with no policy, or with a
policy that omits it, is refused *before* any secret is read or GitHub is contacted. Existing
capabilities (no `secrets_path`, not restricted) behave exactly as before.

## Threat model (read this before relying on the policy)

- **The policy keys on a self-asserted address.** `POST /tokens` accepts *any* address from the
  holder of the root bearer (`GARDIAN_ROOT_TOKEN`) and does not check it against the root token's
  scope. So `policies:` decides what an *agent token for address X* may resolve, but nothing stops a
  root-bearer holder from minting a token for `occitan/farga-optimizer` and resolving
  `farga_docs_pr`. **The real control is who holds the root bearer**: keep it in the minter only
  (see [farga-write-capability.md](./farga-write-capability.md)), never in a service. Anyone with the
  bearer plus the API key can already do everything the policy would deny.
- **What the policy does protect against:** a compromised *service* holding only its own agent
  token, and an identity that has no entry or an entry that omits the capability. It also stops
  an identity from reaching the App credentials through an unrestricted static capability, because
  addresses are restricted to `[A-Za-z0-9._-]` segments (no `.`/`..`, `/`, `?`, `#`, `%`, NUL or
  Unicode), the secret path is percent-encoded when it is sent to OpenBao, and dot segments are
  refused outright.
- **Reasons shown to callers are a deliberate choice.** The degraded `motd` tells the caller why
  (`scope exceeded`, `secret not found`, `upstream rejected ...`). That is a small oracle: an
  identity with no policy gets `scope exceeded` for a restricted capability but `secret not found`
  for an unknown one, so it can tell that `farga_docs_pr` exists. We accept this: capability names are
  not secret, the reasons are static strings, and clear reasons make operations much easier.
- **Config is fail-closed.** `capabilities.yaml` rejects unknown fields (a typo such as `restriced:`
  or `policy:` is an error, not a silently dropped restriction), duplicate keys and YAML merge keys.
- **`GARDIAN_GITHUB_API_URL`** must be `https` with no credentials, query or fragment (plain http
  only to loopback and only with `GARDIAN_GITHUB_API_ALLOW_HTTP_LOOPBACK=1`, for tests); a bad
  value stops the server at startup and fails `--check-config`. Only the host is logged. The client
  ignores proxy settings, does not follow redirects, and reads at most 64 KiB of response.
- **Other HTTP clients:** the OpenBao clients ignore proxy settings and do not follow redirects, and
  every HTTP client in the deployed `gardian-server` binary has connect and request timeouts (the
  optional `gardian-vault` backend crate, which is not part of that binary, uses a default client).
  The OIDC JWKS client has timeouts **only**: it keeps
  proxy settings and follows redirects on purpose, because an identity provider may legitimately
  redirect (for example http to https or to a canonical host).
- **Load:** at most 4 mints run at once (others wait up to 5 s, then get a 503); OpenBao requests
  have a 10 s timeout. Real rate limiting is tracked in Gardian#41.

## What GitHub is asked for

1. RS256 JWT signed with the App private key: `iss` = App ID, `iat` = now − 60 s, `exp` = now + 9 min.
2. `POST {api}/app/installations/{installation_id}/access_tokens` with
   `{"repositories": ["Farga"], "permissions": {"contents": "write", "pull_requests": "write"}}`.
   The token can only be narrower than what the App holds. The App itself must grant
   `contents: write` and `pull_requests: write` and be installed on `miegjorn/Farga`.
3. The answer is checked against the request: a token with permissions above what was asked (apart
   from the implicit `metadata: read`), or with `repository_selection` other than `selected`, or
   with repositories that were not requested, is refused.

Redirects are not followed; the HTTP client has a 5 s connect and 10 s total timeout.

## Failure behaviour

| Situation | Result |
|---|---|
| Identity not allowed by policy | `degraded`, `scope exceeded`; no secret read, no GitHub call |
| An App secret missing in OpenBao | `degraded`, `secret not found` |
| GitHub 422 (repo not in the installation / permission not granted) | `degraded`, `upstream rejected: ... (HTTP 422)` |
| GitHub unreachable, timeout, 429, 5xx | HTTP **503** (fail closed; retry) |
| GitHub 401/403/404 (bad key, wrong ids, App suspended), malformed or over-broad answer, invalid key/ids | HTTP **503** (operator must fix) |
| The audit entry cannot be written (before the mint, or for the result) | HTTP **500**; no token is returned |

Reasons shown to callers and logged are **static strings or status codes**. A GitHub response body,
a token, a key or an upstream error string is never placed in a response, a reason or a log line.

## Audit

A permitted mint leaves **two** audit entries. First an `Attempt` entry, written **before** GitHub
is contacted (if it cannot be written the request fails with HTTP 500 and GitHub is never called).
Then the result: capability, caller address, token id, the shared `secret_paths` read, and a
`minted` record with `provider`, `app_id`, `installation_id`, `repositories` and `permissions`.
Neither contains the token or the private key. **If the result entry cannot be written, the token
is not returned** (HTTP 500).

> **Honest limit:** the production audit writer today is `StdoutAuditWriter`, whose `write` never
> returns an error (it uses `println!`, which would only panic if stdout were closed), so those 500s
> are unreachable until a sink that can fail (a file, a remote writer) is used. The behaviour is
> tested with failing writers, including one that accepts the `Attempt` and fails the result.
>
> **Reading the trail:** an `Attempt` entry with no following result for the same caller and
> capability means the **outcome is unknown** (the process may have died after contacting GitHub, or
> the result could not be written); a token may have been minted and is valid at GitHub for up to 1 h. An identity refused by policy never reaches the
> attempt entry; it leaves only its `Denied` entry.
**Deliberate non-change:** on the *static* resolve path (all pre-existing capabilities) a failed audit
write is still only logged as a warning and the credentials are returned, so existing capabilities
behave exactly as before; fail-closed auditing applies to minted tokens only.
Audit outcomes: `Attempt` (before a mint), `Resolved`, `Denied` (policy refusal), `Degraded`
(secret or upstream problem) and `Unavailable` (a 503); caller and capability are also in the log line.

## Operations

- **Key rotation:** generate a new key in the App's settings, re-seed the private-key path (same
  stdin pattern as above), then delete the old key in the App settings. Gardian reads it on every
  resolve, so the next mint uses the new key; nothing to restart (unlike Caissa's agent pods, which
  cache it).
- **Revoking access:** remove the address from `policies:` (and redeploy the file), or suspend the
  App / uninstall it from the repository on GitHub. Minted tokens already issued live up to 1 h.
- **Caissa's shell minting** (`sandbox/mint-github-token.sh`) is unchanged; it still places the App
  key in those pods. This capability is the path for components that should not hold the key.

## Config validation notes

- Policy addresses must be `/`-separated plain segments (`[A-Za-z0-9._-]`, at most 128 each, 512 in
  total) with no `+stance`, no spaces and no empty segments, and each address may appear only once;
  otherwise the file does not load (a policy that could never match would silently leave the identity
  on the default-allow path). Case matters: `Occitan/x` is not `occitan/x`.
- `scope` must be `org` or `project`, and a minting capability (`kind: github_app_token`) must be
  `scope: org` (the project gate does not apply to org-wide App credentials, so the combination is
  refused instead of letting two code paths disagree).
- `requires_approval` is parsed but **never enforced** today; do not rely on it.
- Addresses read back from a stored token record are re-validated, so a tampered record cannot
  smuggle a traversal address.

## Not covered / follow-ups

- Zeroizing the App private key in memory after use (needs an extra dependency; noted on Gardian#39).
- Live verification against the real App (Occitan#41).
- Per-call repository or permission selection by the caller (deliberately fixed in config).
- Caching to save GitHub round-trips (not needed at the expected volume).
