# Private-testnet image. The runtime user is not root.
# Build from the repository root:
#   docker build -f deploy/testnet/Dockerfile -t aegis-testnet .

FROM rust:1.87-bookworm AS build
WORKDIR /src
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p aegis-node

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --create-home --home-dir /var/lib/aegis aegis
COPY --from=build /src/target/release/aegis /usr/local/bin/aegis
USER aegis
WORKDIR /var/lib/aegis
VOLUME ["/var/lib/aegis"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["aegis"]
