# Local five-process devnet

This runs the same `aegis net run` binary in five containers. It is the first place to watch peers sync. It is not a public testnet, and the devnet proof-of-work target is still the maximum.

Build the image from the repository root:

```sh
docker build -f deploy/devnet/Dockerfile -t aegis-devnet .
```

Prepare five homes from a ledger that already exists. `devnet init` on that source home is the slow SLH-DSA step. The copies start at height 0 and learn later blocks from peers.

```sh
AEGIS=/path/to/aegis deploy/devnet/prepare.sh /path/to/source-home
docker compose -f deploy/devnet/compose.yaml up
```

`node0` mines. The others sync. Host status RPC is `127.0.0.1:9730` through `127.0.0.1:9734`. `GET /status` and `GET /health` need no token. Admin routes are inside the container on `127.0.0.1:9749` and are not published. From the host:

```sh
docker compose -f deploy/devnet/compose.yaml exec node0 \
  curl -s -H "Authorization: Bearer $(cat /data/rpc.token)" \
  http://127.0.0.1:9749/admin/pause
```

Pausing a process drops its peers and keeps mining if that process was started with `--mine`. Resuming dials the pinned seeds again. Fork choice is still the heavier chain.

Peer transport is TLS 1.3 with X25519MLKEM768 only, an ML-DSA-65 certificate, and a second ML-DSA-65 signature over the TLS exporter. Pins live in each home. A container cannot join by presenting an unpinned certificate. See `docs/adr/0013-devnet-transport.md`.
