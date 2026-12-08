# Private testnet deployment

This is a private network. Testnet units are valueless. They are not money. The proof-of-work target is the maximum, which is not hashpower security and not finality. A public mainnet is not described here.

The network id is the 32-byte ASCII value `AEGIS-TESTNET-NETWORK-ID-V1!!!!!`. The address prefix is `aegistest`. A transaction signed for the devnet id `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!` is rejected before signature verification. The two networks do not share a ledger.

## What a node is

Each machine runs one `aegis` process with its own home directory. The process listens for pinned peers, serves a public status RPC, and keeps mine, pause, partition, seed, and metrics on a loopback socket. Peers authenticate with TLS 1.3, the hybrid group X25519MLKEM768 only, an ML-DSA-65 certificate, and a second fips204 ML-DSA-65 signature over the TLS exporter. An unpinned certificate is refused. Seeds have no ledger authority.

A new machine does not copy another machine's block files or tip state. It receives the genesis manifest and the height-0 snapshot, then downloads later blocks and checks them with `Chain::ingest`.

## Install

Build the locked release binary and record its checksum:

```sh
scripts/release-checksum.sh
```

The script prints `sha256sum` of `target/release/aegis`. Copy that binary to each machine, as `/usr/local/bin/aegis`, and compare the checksum before starting it. The checksum is the artifact from that build. It is not a claim that every compiler emits identical bytes.

The container image is `deploy/testnet/Dockerfile`. The runtime user is uid 10001, not root. The image stops on SIGTERM.

```sh
docker build --build-arg AEGIS_BUILD_COMMIT="$(git rev-parse HEAD)" \
  -f deploy/testnet/Dockerfile -t aegis-testnet .
```

The build uses the repository's Rust 1.100.1 toolchain. `/status` reports
`build_revision`, and the image carries the same OCI revision label. These are
operator-supplied provenance fields; verify artifact checksums as well.

On a Linux host without Docker, install a systemd unit from `deploy/testnet/aegis.service`. Create the system user and the config directory, then install the example `deploy/testnet/node.conf` as `/etc/aegis/node.conf`. `StateDirectory=aegis` keeps the ledger in `/var/lib/aegis`. The unit restarts on failure and sends SIGTERM, which the process handles.

## Upgrade an existing node

Validate the exact release on the target architecture before replacing the live
process. Use disposable homes for tests and workloads. Record the old image ID,
new binary checksum, runtime UID, volume mounts, configuration and current status.

1. Keep the previous image under a rollback tag. Preserve the old source and
   Compose/configuration files in a private backup directory.
2. Stop only the intended node gracefully. Back up its entire home while stopped,
   including genesis, snapshots, blocks, state, pool, pins, seeds, transport
   identity and RPC token. Protect the backup as secret material.
3. Open the stopped home read-only with both old and new binaries and compare
   chain status. Confirm the same checkpoint before starting the new process.
   Check transport identity, pins, seeds and token by private hashes; never paste
   their contents into reports.
4. Start the tested image with the original home, runtime UID and configuration.
   Preserve any explicit deployment UID override so existing permissions work.
   With Compose, use the intended service and `up -d --no-build --no-deps
   --pull never`; do not recreate unrelated services.
5. Verify the expected revision, health, peer reconnection, synchronization,
   checkpoint continuity and subsequent normal block progress. Retain the old
   image and consistent backup until the upgrade has been observed.

If startup fails, stop the new process and restart the previous image using the
preserved configuration. Do not automatically restore an older ledger over newer
blocks. A data restore requires a separate decision about the missing interval.
Do not reinitialize genesis or regenerate identities during an upgrade.

## Disposable signed workload

Build both normal release binaries with a recorded source revision. The helper
generates real dual-family signatures; signing can take several minutes.

```sh
export AEGIS_BUILD_COMMIT="$(git rev-parse HEAD)"
cargo build --release --locked -p aegis-node --bins
python3 -m unittest discover -s scripts -p test_network_workload.py
python3 scripts/network-workload.py \
  --node-bin target/release/aegis \
  --fixture-bin target/release/workload-fixture \
  --revision "$AEGIS_BUILD_COMMIT" \
  --output private/workload-run
```

The output directory must be new. It holds private disposable node homes, logs,
resource samples and `result.json`. The default workload submits 32 queued
transfers, checks the per-account quota, then mines eight transfers at eight-second
intervals while a follower is paused. It resumes that follower and joins a fresh
genesis-only node. All processes and peer proxies bind to loopback. The driver
cleans up only processes it starts. Python 3.11 or later is required.

This bounded baseline measures signing separately from submission and mining.
Its paced rate is configured, not maximum capacity. TLS byte counters exclude
HTTP and TCP/IP headers; disk growth is logical file size, not device writes.
See the public research reports for sample counts and platform-specific limits.

For the longer four-account run, use the same normal release binaries and a new
private output directory:

```sh
python3 -m unittest discover -s scripts -p 'test_network_*.py'
python3 scripts/network-soak.py \
  --node-bin target/release/aegis \
  --fixture-bin target/release/workload-fixture \
  --revision "$AEGIS_BUILD_COMMIT" \
  --output private/soak-run
```

The fixture prepares 96 real transfers from four independent funded senders.
Signing precedes measurement and can take many minutes. The run queues 16
transfers per sender (64 total), mines that burst, then submits eight four-sender
rounds over ten minutes. Sender order rotates, a follower pauses and resumes,
and a fresh node joins from genesis afterward. Every account's balance and nonce,
tip/state commitment and empty pools are checked on all three nodes.

The polling guard stops owned processes if any process exceeds 512 MiB observed
peak RSS, a node exceeds 120 CPU seconds, the fixture exceeds 1,800 CPU seconds,
the run exceeds one hour, logical output exceeds 128 MiB, forwarded TLS bytes
exceed 64 MiB, or filesystem free space falls below 1 GiB. Linux also requires
at least 1 GiB host available memory. Sampling failures and unexpected node exit
stop the run. These are polled limits, with sampling overhead and response delay,
not kernel-enforced quotas. Raw output remains private. This deliberately paced
soak does not fill the global pool or establish maximum sustainable capacity.

Persistence boundary checks use disposable temporary homes:

```sh
cargo test --release --locked -p aegis-storage
```

They kill a child three times at each of payload flush, backup rename and final
publication, then compare complete state encodings and tip metadata after reopen.
Blocked payload/backup destinations test returned I/O errors and preservation of
the prior commit. The fixtures isolate storage behavior; they do not cut power,
inject every possible filesystem failure, or test a device's volatile write cache.

For deterministic syscall-failure cases, retain the case counts with:

```sh
cargo test --release --locked -p aegis-storage -- --nocapture
```

The private test backend injects errors before/after selected operations and
partial payload writes. Production always uses the real OS backend. Read-only
reopen still prefers primary, temporary, then backup. Before a later commit reuses
recovery files, it protects any selected fallback under the primary name through
separate repair staging. Initialization refuses existing recovery candidates.
An I/O error can follow publication; these tests verify retries of the same
encoded state, not automatic transaction resubmission after an uncertain result.
See [ADR 0017](adr/0017-persistence-fault-boundary.md) and the
[fault-validation report](research/PERSISTENCE_IO_FAULT_VALIDATION.md) for scope
and platform-specific counts.

## Uncertain commit results and retries

A failed chain save latches storage unavailable. The node stops mining and peer
activity; it does not keep retrying writes against a speculative in-memory tip.
Valid health, account/block, transaction, mining and resume requests return 503.
`/status` and loopback `/metrics` remain available: `storage_ready=false`,
`synced=false`, `sync_state=storage_fault`, and `aegis_storage_ready 0` identify
the fault. Checkpoint and pending-count fields are then cached diagnostics,
not an authoritative statement of the possibly newer on-disk outcome.

Inspect and fix the storage cause, preserve the home/recovery files and restart
the node. Administrative resume cannot clear this latch. Restart reopens and
checks the selected checkpoint and revalidates the pending pool. A complete
uncommitted block left on disk can be fetched and executed again; its presence
alone never makes it canonical.

Retain the original signed transaction after an uncertain result. Pending
duplicates and spent nonces still return 422; admission is not confirmation.
Neither 422, a changed nonce, nor header availability alone proves that the
particular transaction confirmed. Do not create a replacement with a higher
nonce merely to force acceptance after an uncertain response. Canonical receipt
lookup and competing-transaction reporting remain separate work.

See [ADR 0018](adr/0018-uncertain-chain-commits.md) and the
[retry validation report](research/UNCERTAIN_COMMIT_RETRY_VALIDATION.md).

## Genesis

Genesis is created once, on one machine, from four vaults. That step signs SLH-DSA-SHAKE-192s proofs of possession. It is slow. The allocation is an integer count of valueless units.

```sh
aegis --home /var/lib/aegis keys generate --name spend-mldsa --algorithm mldsa65 --passphrase-file /var/lib/aegis/pass
aegis --home /var/lib/aegis keys generate --name spend-slh --algorithm slh-shake-192s --passphrase-file /var/lib/aegis/pass
aegis --home /var/lib/aegis keys generate --name recovery-mldsa --algorithm mldsa65 --passphrase-file /var/lib/aegis/pass
aegis --home /var/lib/aegis keys generate --name recovery-slh --algorithm slh-shake-192s --passphrase-file /var/lib/aegis/pass
aegis --home /var/lib/aegis testnet init \
  --allocation 1000000 \
  --spend-mldsa spend-mldsa --spend-slh spend-slh \
  --recovery-mldsa recovery-mldsa --recovery-slh recovery-slh \
  --passphrase-file /var/lib/aegis/pass
```

Keep the passphrase file off the command line of long-running processes. Mode `0600` is appropriate. Do not commit it.

## Join another machine

On the new machine, bootstrap copies genesis and the height-0 snapshot only:

```sh
aegis --home /var/lib/aegis net bootstrap --from <path-to-genesis-home>
```

The path may be a copy of `genesis.bin` and `snapshots/` from the genesis operator, carried out of band. It must not be a copy of that operator's current `state.bin` or block files. After bootstrap, `aegis --home /var/lib/aegis chain status` reports height 0.

Create the transport identity and exchange pins. `net id` prints the peer id and writes `peer.cert.der`. On each home, `pins/<peer-id>.cert` is the other peer's certificate, and `seeds.txt` contains one line per peer:

```text
203.0.113.10:7443 <peer-id hex>
```

A peer can also be added at runtime with `POST /admin/seed` on the loopback admin port, or passed as `--seed host:port,peer-id-hex` when the pin file is already present. Discovery messages update the address of a peer that is already pinned. They do not add a new identity.

## Run

```sh
aegis --home /var/lib/aegis net run --rpc-public --config /etc/aegis/node.conf
```

`node.conf` sets the listen address, the public RPC, the loopback admin port, JSON logs, and unattended mining. Command-line flags win over `AEGIS_LISTEN`, `AEGIS_RPC`, `AEGIS_ADMIN`, `AEGIS_MINE`, `AEGIS_MINE_INTERVAL_MS`, and `AEGIS_LOG`. Those variables win over the file. The process does not read a `.env` file.

`--mine` produces blocks on an interval. The example uses 60000 ms. Devnet proof of work at the maximum target makes that interval the thing that paces blocks, not a search for a rare hash. Leave mining on one or a few operators. Every honest node still checks the blocks it receives.

Public routes, rate-limited, are `GET /health`, `GET /status`, `GET /account/<id>`,
`GET /block/<id>`, `GET /tx/<id>`, `GET /account/<id>/nonce/<nonce>`, and `POST /tx`.
Admin routes and `GET /metrics` are on the loopback admin port. A public bind
refuses to serve them. Metrics are Prometheus text. Health is a small JSON
document with `ok`, `storage_ready`, `height`, `synced`, and `sync_state`.

`GET /tx/<id>` reports exact signed-transaction inclusion, pending membership and
canonical nonce conflicts. `GET /account/<id>/nonce/<nonce>` identifies the
canonical spender and local pending candidate for that slot. Both return a
checkpoint and explicitly leave finality unestablished. Preserve original signed
bytes after uncertain results; compare both exact and intent IDs. Unknown is not
proof of rejection. Successful submission now follows an OS-flushed atomic queue
snapshot, subject to [the platform and retry contract](adr/0020-durable-pending-admission.md).
It does not promise finality or permanent retention. See also
[the receipt contract](adr/0019-canonical-transaction-receipts.md).
Valid receipt requests return 503 while storage is unavailable after a failed
save; restart and verify storage before retrying.

Queue write failures also return 503, halt mining/peer activity and latch storage
unavailable. A block can already be canonical when its subsequent queue cleanup
fails; do not infer rejection from that error. Preserve original signed bytes,
repair/restart, then query receipts before deciding how to retry. Startup validates
and republishes pending entries before listening. Legacy queues are migrated to
a checksummed envelope; older binaries cannot read it. Preserve the current home
and use a queue-aware recovery binary rather than downgrading a nonempty queue
or restoring older data. Stop the node before a CLI command mutates the same home.

Logs go to stderr. `log_json=true` or `AEGIS_LOG=json` selects JSON lines. `RUST_LOG` selects the tracing filter. The default filter is `info`.

SIGTERM and SIGINT stop the accept, dial, mine, and RPC tasks. A torn tip file is recovered from the backup on the next open. Open checks header linkage, proof of work, and the stored state root. It does not re-execute SLH-DSA transactions.

## Firewall

Allow TCP `7443` from the other operators' addresses only. Do not expose it to the whole internet if the peer set is known.

The public RPC, if you publish it, is status and transaction submission. Bind it to an address you intend to publish, and keep the admin port on `127.0.0.1`. Do not publish `9733` or whichever admin port `node.conf` sets.

No port receives a private key. The bearer token in `rpc.token` is mode `0600` and is created on first start. Treat it as an operator secret. The transport seed in `peer.seed` is a peer identity, not an account vault.

## Local three-process stand-in

`deploy/testnet/compose.yaml` runs three containers on one Docker network. It is a way to rehearse pins and ports. It is not a deployment across separate physical machines or separate internet connections. Host status URLs are `127.0.0.1:9740` through `127.0.0.1:9742`. Admin stays inside each container at `127.0.0.1:9733`.

The data directories must be writable by uid 10001 before `docker compose` starts.

## What this deployment is not

It is not a public testnet, not a mainnet, and not a statement that the devnet target secures the chain. Several operators at this target can still disagree with a later operator who has more work, and a person who can rewrite a disk can rewrite that disk. Consensus signatures remain fips204 ML-DSA-65 and fips205 SLH-DSA-SHAKE-192s. The binary has no flag that accepts a signature without checking it.
