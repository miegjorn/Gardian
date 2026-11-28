# Transport security (TLS) — deployment requirements

**Decision (Gardian#19, option a):** `gardian-server` does **not** terminate TLS. It binds plain
HTTP on `0.0.0.0:$GARDIAN_PORT`. TLS is **delegated to infrastructure** (ingress controller or
service mesh). This is an explicit invariant, not an oversight.

## Why it matters

These responses carry live credential material in the JSON body:

| Route | Secret on the wire |
|---|---|
| `POST /auth` | RootToken value |
| `POST /authorize` | RootToken value (OIDC human bootstrap, see Gardian#18) |
| `POST /tokens` | AgentToken value (request also carries the RootToken) |
| `POST /credentials/resolve` | the resolved secrets, and the AgentToken in the request |

Anyone on the network path of a plaintext hop can read or replay these.

## Required deployment invariants

1. **Plaintext HTTP must never be reachable from outside the cluster network.** Gardian must not be
   exposed via `NodePort`, `LoadBalancer`, or a plain-HTTP ingress.
2. **Every route is a credential route.** Don't split "public" and "private" paths at the proxy:
   `/auth`, `/authorize`, `/tokens` and `/credentials/resolve` must all sit behind TLS. Only
   `/health` is safe to expose plain (it carries nothing).
3. **External access** (humans calling `/authorize`, CLI users) goes through a TLS-terminating
   ingress with a valid certificate, HSTS, and HTTP→HTTPS redirect.
4. **In-cluster callers** (Charradissa, Amassada, Caissa, agents) either use a service mesh that
   provides mTLS pod-to-pod, or the cluster network must be trusted/isolated by NetworkPolicy so
   that only the known callers can reach Gardian's port.
5. **Local dev** (`cargo run`, env-file backend, dev-mode OpenBao) is plaintext on loopback by
   design. Never bind the dev server to a non-loopback interface with real secrets.

## What the Caissa Helm chart does today (`deploy/charts/occitan`, checked at Caissa `ae1724a`)

Honest status — **invariants 3 and 4 are not currently satisfied by the chart**:

- `templates/gardian.yaml` creates a `Deployment` and a **`ClusterIP` Service** (`gardian:7400`).
  Nothing else is exposed: this satisfies invariant 1 (no external plaintext path) as long as nobody
  adds a NodePort/LoadBalancer/Ingress.
- There is **no `Ingress`, `IngressRoute`, `Gateway`, `NetworkPolicy`, or mesh annotation** anywhere
  in the chart. So in-cluster traffic to Gardian is plaintext HTTP, reachable by any pod in the
  cluster.
- The Gardian→Authentik OIDC issuer is `http://authentik:9000/...` and Gardian→OpenBao is
  `http://openbao:8200` (plaintext, in-cluster).
- `authentik.externalUrl` and Synapse's `publicBaseurl` are `http://` as well.

### Follow-ups (Caissa, not this repo)

- Add a `NetworkPolicy` restricting ingress to Gardian's port to the known caller namespaces.
- Add either a mesh (mTLS) or a TLS ingress before Gardian is exposed to humans for `/authorize`.
- Move the Authentik issuer / OpenBao address to `https://` once certificates exist.

## Verification checklist for an environment

- `kubectl get svc,ingress -n occitan-system` shows Gardian only as `ClusterIP` or behind a
  TLS-terminating ingress.
- `curl http://<external-host>/health` redirects to HTTPS (or is refused).
- A pod outside the allow-list cannot connect to `gardian:7400` (NetworkPolicy test).
