# syntax=docker/dockerfile:1
# Multi-stage production build for Veyra Axum server (matches Orbit docker/ layout)

FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ARG CARGO_BUILD_JOBS
COPY Cargo.toml Cargo.lock ./
COPY assets ./assets
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry,id=veyra-cargo-registry \
    --mount=type=cache,target=/usr/local/cargo/git,id=veyra-cargo-git \
    --mount=type=cache,target=/app/target,id=veyra-cargo-target \
    sh -c 'if [ -n "$CARGO_BUILD_JOBS" ]; then \
      CARGO_BUILD_JOBS="$CARGO_BUILD_JOBS" cargo build --release --locked --bin veyra; \
    else \
      cargo build --release --locked --bin veyra; \
    fi && cp /app/target/release/veyra /usr/local/bin/veyra-built'

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 1001 circleit \
    && useradd --uid 1001 --gid circleit --create-home circleit

WORKDIR /srv/veyra
COPY --from=builder /usr/local/bin/veyra-built /usr/local/bin/veyra
RUN install -d -o circleit -g circleit -m 755 /data \
    && chown circleit:circleit /srv/veyra

USER circleit
ENV HOME=/home/circleit \
    BIND_ADDR=0.0.0.0 \
    PORT=8080

EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -sf http://127.0.0.1:8080/ready >/dev/null || exit 1

ENTRYPOINT ["/usr/local/bin/veyra"]
