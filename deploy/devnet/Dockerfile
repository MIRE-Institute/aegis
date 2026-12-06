FROM rust:1.87-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p aegis-node

FROM debian:bookworm-slim
COPY --from=build /src/target/release/aegis /usr/local/bin/aegis
ENTRYPOINT ["aegis"]
