#!/bin/sh
# Copy one existing ledger into five homes and pin them to each other.
# Usage: AEGIS=/path/to/aegis deploy/devnet/prepare.sh /path/to/source-home
set -eu
SRC=${1:?source home with genesis.bin}
ROOT=$(CDPATH= cd -- "$(dirname "$0")" && pwd)/data
AEGIS=${AEGIS:?set AEGIS to the aegis binary}
for i in 0 1 2 3 4; do
  home="$ROOT/node$i"
  if [ -e "$home/state.bin" ]; then
    echo "error: $home already has a ledger" >&2
    exit 1
  fi
  "$AEGIS" --home "$home" net bootstrap --from "$SRC"
  "$AEGIS" --home "$home" net id >/dev/null
done
for i in 0 1 2 3 4; do
  : >"$ROOT/node$i/seeds.txt"
  mkdir -p "$ROOT/node$i/pins"
done
for i in 0 1 2 3 4; do
  id=$("$AEGIS" --home "$ROOT/node$i" net id | awk '/^peer_id: / { print $2 }')
  cert="$ROOT/node$i/peer.cert.der"
  for j in 0 1 2 3 4; do
    if [ "$i" = "$j" ]; then
      continue
    fi
    cp "$cert" "$ROOT/node$j/pins/$id.cert"
    printf 'node%s:7443 %s\n' "$i" "$id" >>"$ROOT/node$j/seeds.txt"
  done
done
echo "prepared $ROOT"
echo "node0 mines. RPC on the host is 127.0.0.1:9730 through 127.0.0.1:9734."
echo "The token for each process is data/nodeN/rpc.token after the first start."
