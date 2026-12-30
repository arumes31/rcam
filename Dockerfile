# ---- build ----
FROM rust:1.100-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release --locked && rm -rf src
COPY src ./src
COPY web ./web
RUN touch src/main.rs && cargo build --release --locked

# ---- runtime ----
FROM debian:bookworm-slim
LABEL org.opencontainers.image.source="https://github.com/arumes31/rcam"
LABEL org.opencontainers.image.description="Self-hosted Rust NVR and IP-camera workstation with zero license limits"
LABEL org.opencontainers.image.licenses="MIT OR Apache-2.0"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg rsync ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/rcam /usr/local/bin/rcam
WORKDIR /
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/usr/local/bin/rcam","healthcheck"]
ENTRYPOINT ["/usr/local/bin/rcam"]
