# Private-testnet image. The runtime user is not root.
# Build from the repository root:
#   docker build -f deploy/testnet/Dockerfile -t aegis-testnet .

FROM rust:1.100.1-bookworm AS build
WORKDIR /src
ARG AEGIS_BUILD_COMMIT=unrecorded
ENV AEGIS_BUILD_COMMIT=${AEGIS_BUILD_COMMIT}
COPY rust-toolchain.toml Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p aegis-node --bin aegis

FROM debian:bookworm-slim
ARG AEGIS_BUILD_COMMIT=unrecorded
LABEL org.opencontainers.image.revision=${AEGIS_BUILD_COMMIT}
LABEL org.opencontainers.image.source="https://github.com/MIRE-Institute/aegis"
RUN useradd --system --uid 10001 --create-home --home-dir /var/lib/aegis aegis
COPY --from=build /src/target/release/aegis /usr/local/bin/aegis
USER aegis
WORKDIR /var/lib/aegis
VOLUME ["/var/lib/aegis"]
STOPSIGNAL SIGTERM
ENTRYPOINT ["aegis"]
