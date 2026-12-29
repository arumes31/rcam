# ---- build ----
FROM rust:1.99-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo "fn main() {}" > src/main.rs && cargo build --release && rm -rf src
COPY src ./src
COPY web ./web
RUN touch src/main.rs && cargo build --release

# ---- runtime ----
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg rsync ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/rcam /usr/local/bin/rcam
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/rcam"]