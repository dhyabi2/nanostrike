# NanoStrike web control-plane server.
# Multi-stage: build the Rust server, then a slim runtime that also carries the
# docker CLI so the server can launch ephemeral arsenal containers on the host
# (via the mounted docker socket).

FROM rust:1-slim AS build
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release

FROM debian:stable-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates docker-cli && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /app/target/release/nanostrike /usr/local/bin/nanostrike
COPY web ./web
# NOTE: neither the LLM API key (config/llm.json) nor the auth token
# (config/security.json) is baked in — mount config/, pass env, or use the
# in-app Settings screen. See docker-compose.yml and deploy/README.md.
EXPOSE 3333
ENV NANOSTRIKE_PORT=3333
# Bind all interfaces inside the container so the published port is reachable.
# Because this is non-loopback, authentication turns ON automatically: a bearer
# token is generated and written to config/security.json (and printed to the
# logs) on first boot unless NANOSTRIKE_API_TOKEN is supplied.
ENV NANOSTRIKE_BIND=0.0.0.0
ENV NANOSTRIKE_AUDIT_DIR=/app/audit
CMD ["nanostrike"]
