#!/bin/sh
# Build the locked release binary and print its SHA-256.
# This records the artifact produced on this machine. It is not a claim that
# every machine emits identical bytes.
set -eu
cd "$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
. "$HOME/.cargo/env"
cargo build --release --locked -p aegis-node
sha256sum target/release/aegis
