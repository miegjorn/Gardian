FROM rust:1.90-slim AS builder
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY . .
RUN cargo build --release --bin gardian-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/gardian-server /usr/local/bin/gardian-server
# Runtime data the binary reads at startup (Gardian#36). The capability conventions (including the
# per-address `policies:`) are required: without them every capability check degrades. The path is
# absolute so it does not depend on the working directory, and the chart may override it with a
# ConfigMap mount. conventions/oidc-policy.yaml is deliberately NOT copied: it is a deployment-
# specific example, and shipping it would enable POST /authorize by default; the chart mounts the
# real policy and sets GARDIAN_OIDC_POLICY_PATH.
COPY conventions/capabilities.yaml /etc/gardian/conventions/capabilities.yaml
ENV GARDIAN_CAPABILITIES_PATH=/etc/gardian/conventions/capabilities.yaml
EXPOSE 7400
ENTRYPOINT ["gardian-server"]
