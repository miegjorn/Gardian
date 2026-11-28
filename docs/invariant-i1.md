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
> **Exception E-1 — human bootstrap.** Gardian MAY return a RootToken value to a **human
> operator** through `POST /authorize` if and only if **all** of the following hold:
>
> 1. **Who:** the caller presents an OIDC ID token that Gardian validated against the configured
>    policy — RS256 only, signature verified against the issuer's JWKS, `iss` and `aud` matching
>    exactly, unexpired. Gardian never accepts an issuer or JWKS URL from the caller.
> 2. **What they get:** scopes derived only from the policy `rules` (exact `sub`/`groups` match,
>    additive). No matching rule ⇒ empty scope set. The scope is recorded on the token.
> 3. **How long:** `expires_at = min(OIDC exp, server max TTL)` (max TTL currently 3600 s). A
>    RootToken never outlives the OIDC session that produced it.
> 4. **Transport:** only over TLS terminated by infrastructure (see
>    [transport-security.md](./transport-security.md), Gardian#19).
> 5. **Audit:** every issuance is recorded with `token_id`, scopes and expiry.
> 6. **Handling:** the returned value is operator-only. It MUST NOT be placed in an agent's
>    context, prompt, environment, or any Nervi/Matrix message; and MUST NOT be logged.
>
> No other route may return a RootToken value to a caller. `POST /auth` (API-key exchange) is
> part of the same bootstrap class and is bound by the same rules 3–6.

## Compensating controls (what is in place today)

| Control | State |
|---|---|
| Audience/issuer-restricted OIDC policy | in place (`conventions/oidc-policy.yaml`) |
| TTL bound by OIDC `exp` and server max TTL | in place |
| `POST /tokens` additionally requires `Authorization: Bearer $GARDIAN_ROOT_TOKEN` | in place — an OIDC RootToken alone cannot mint AgentTokens |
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
2. **Audit is thin.** `/authorize` issuance is currently a `tracing::info!` line, not an
   `AuditEntry` (that type is shaped for credential resolution), and the OIDC `sub` is not recorded.
   A rule-5-complete audit should add the subject and a dedicated entry type.
3. **No revocation / persistence** of RootTokens until #20.
4. **No OIDC session introspection or backchannel logout:** a revoked Authentik session still
   yields a valid RootToken until TTL.
5. **Scope `*` is not enforced at agent-token issuance** (Gardian#11 G-1).
6. Per #18, any change to this boundary needs adversarial review (non-admin identity, replay,
   MITM) before merge.

## Where the axiom lives

The axiom set is kept in Farga. This file is the in-repo normative text; the Farga node should be
updated to match when this merges (not done here).
