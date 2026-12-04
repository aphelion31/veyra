FROM rust:alpine AS builder
WORKDIR /app

RUN apk add --no-cache build-base musl-dev pkgconfig

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src

COPY assets ./assets
COPY src ./src
RUN touch src/main.rs && cargo build --release

FROM alpine:3.21
RUN apk add --no-cache ca-certificates libgcc wget \
    && adduser -D -u 1000 veyra \
    && mkdir -p /data \
    && chown veyra:veyra /data

COPY --from=builder /app/target/release/veyra /usr/local/bin/veyra

WORKDIR /
USER veyra
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=2s --retries=3 CMD wget -qO- http://127.0.0.1:8080/health || exit 1

ENTRYPOINT ["/usr/local/bin/veyra"]
