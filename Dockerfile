# Stage 1: Build (Rust 1.100 for tiny_http_dh's 1.98.1 MSRV; wasmtime 48)
FROM rust:1.100-slim-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential pkg-config libssl-dev cmake clang && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src/ ./src/
COPY tests/ ./tests/
COPY sdk/ ./sdk/
COPY benches/ ./benches/
RUN cargo build --release

# Stage 2: Runtime
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* && \
    groupadd -r baals --gid=1000 && \
    useradd -r -g baals --uid=1000 --home=/data --no-create-home baals
COPY --from=builder /app/target/release/baalsd /usr/local/bin/baalsd
RUN mkdir -p /data && chown -R baals:baals /data && chmod 0700 /data
VOLUME /data
EXPOSE 18080
USER baals
ENTRYPOINT ["/usr/local/bin/baalsd"]
CMD ["node", "start", "--data-dir", "/data"]
