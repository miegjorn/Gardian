# Invariant I-1 — amended (Gardian#18, option 1)

## Original text

> I-1: No agent ever sees or holds a root credential. RootToken held exclusively by Gardian;
> agents receive only scoped AgentTokens.

## Problem

`POST /authorize` returns a RootToken **value** in its JSON response to any caller presenting a
valid Authentik ID token. Read literally, that violates "held exclusively by Gardian". The intent was
always a human-operator bootstrap path; this document makes that exception explicit and bounded.

## Amended text

> **I-1 (amended).** No **agent** ever sees or holds a root credential. A RootToken is held by
> Gardian; agents receive only scoped AgentTokens.
>
> **Exception E-1 — OIDC human bootstrap (`POST /authorize`).** Gardian MAY return a RootToken
> value through `POST /authorize` to a caller presenting an OIDC ID token, if and only if **all**
> of the following hold:
>
> 1. **Who (as enforced):** *OIDC subjects that the policy maps to human groups.* Gardian
>    validates the ID token — RS256 only, signature verified against the issuer's JWKS, `iss` and
>    `aud` matching exactly, unexpired — and derives scopes from the policy `rules`. It does
>    **not** distinguish a human from a service-account or leaked token: any valid ID token that
>    the policy maps to scopes yields a RootToken. The policy MUST therefore only grant scopes to
>    groups that contain humans, and the issuer MUST NOT issue ID tokens for this audience to
>    service accounts or agents. Gardian never accepts an issuer or JWKS URL from the caller.
> 2. **Reachability (precondition, not enforced in code):** `/authorize` is unauthenticated at the
>    HTTP layer (the ID token *is* the credential). It MUST be reachable only through a
>    TLS-terminating ingress and/or restricted by NetworkPolicy so that agent pods cannot reach it
>    (see [transport-security.md](./transport-security.md), Gardian#19).
> 3. **What they get:** scopes derived only from the policy rules (exact `sub`/`groups` match,
>    additive). No matching rule ⇒ empty scope set, recorded on the token.
> 4. **How long:** `expires_at = min(OIDC exp, server max TTL)` (max TTL currently 3600 s).
> 5. **Audit:** every issuance is logged (see "Audit today" below).
> 6. **Handling:** the returned value is operator-only. It MUST NOT be placed in an agent's
>    context, prompt, environment, or any Nervi/Matrix message; and MUST NOT be logged.
>
> **Exception E-2 — API-key bootstrap (`POST /auth`).** Separate from E-1 and *not* covered by its
> rules. `GARDIAN_API_KEY` is a shared static secret held by **operator / infrastructure tooling
> only — never by an agent**. Whoever holds it can obtain a RootToken. Known gaps: fixed 3600 s TTL
> (no `exp` bound), no per-caller identity, and **no audit line at all**. Same TLS/reachability
> precondition as E-1.
>
> No other route may return a RootToken value to a caller.

### Audit today (honest state)

- `/authorize` success: the OIDC backend logs `sub`, `iss`, `scopes`, `expires_at`
  (`gardian-core/src/auth/oidc.rs`, "OIDC authentication succeeded"); the route separately logs
  `token_id`, `expires_at`, `scopes` (`routes/authorize.rs`). **No single record links `sub` to
  `token_id`**, and neither is an `AdminAuditEntry` or goes to the audit writer — they are ordinary
  tracing lines.
- `/authorize` failure: a `warn!` without caller address.
- `/auth`: nothing.

## Compensating controls (what is in place today)

| Control | State |
|---|---|
| Audience/issuer-restricted OIDC policy | in place (`conventions/oidc-policy.yaml`) |
| TTL bound by OIDC `exp` and server max TTL | in place |
| `POST /tokens` additionally requires `Authorization: Bearer $GARDIAN_ROOT_TOKEN` | in place — an OIDC RootToken alone cannot mint AgentTokens |
| Human/service separation of OIDC subjects | **policy-level only** (see E-1 rule 1) |
| TLS | **delegated to infra; not yet provided by the Caissa chart** (#19, #24) |
| Revocation before TTL | **absent** until #20 lands |

## Contract for consumers (Caissa and others)

**No API change.** `POST /authorize` request/response are exactly as before
(`{id_token}` → `{token_id, value, expires_at, scopes}`). Checked the sibling repos
(Caissa, Charradissa, Amassada, Cor): none call `/authorize`, `/tokens`, or send a `root_token`
today. Obligations on any future caller:

- Only humans' tooling (e.g. a future `gardian auth login`) may call `/authorize`. Agents and
  services must not, and must never be handed an ID token or the resulting RootToken.
- Treat `value` as a secret: memory only, no logs, no disk, no chat.
- Agents obtain AgentTokens through the operator/Caissa dispatch path, never by presenting a RootToken.

## Residual risks / follow-ups

1. **RootToken is still returnable over the wire.** This amendment documents the exception; it does
   not remove it. Options 2/3 in #18 (opaque handle / cookie, or mTLS / IP allowlist) remain open
   hardening.
2. **Audit is not linkable.** See "Audit today": `sub` and `token_id` are logged separately as
   tracing lines. Follow-up: emit one `AdminAuditEntry` per issuance carrying `sub`, `token_id`,
   `scopes` (needs the subject surfaced from `OidcAuth`), through the audit writer; and add an audit
   line to `/auth`.
3. **No revocation / persistence** of RootTokens until #26 (#20) merges *and* `GARDIAN_TOKEN_STORE=openbao` is enabled in the deployment.
4. **ID-token replay and `exp` edge cases.** The same ID token can be exchanged repeatedly until
   its `exp` (no `jti`/nonce tracking), each time minting a new RootToken. A near-expiry ID token
   yields a correspondingly short-lived RootToken (fine), but there is no minimum useful TTL.
5. **No OIDC session introspection or backchannel logout:** a revoked Authentik session still
   yields a valid RootToken until TTL.
6. **Scope `*` is not enforced at agent-token issuance** (Gardian#11 G-1).
7. Per #18, any change to this boundary needs adversarial review (non-admin identity, replay,
   MITM) before merge.

## Where the axiom lives

The axiom set is kept in Farga. This file is the in-repo normative text; the Farga node should be
updated to match when this merges (not done here).
