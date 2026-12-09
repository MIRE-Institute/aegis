# Exact-state append admission validation

Started 2026-12-09, America/New_York. Self-run laboratory evidence on disposable
homes, not independent review, maximum-capacity validation or a power-loss test.

## Change and correctness boundary

Rust source `40aa5bb90c1cda27516664619471f632989f67f4` adds one volatile validated
prefix to the pending queue. Reuse requires exact equality of the entire base
ledger and a candidate strictly after the last queued `(subject, nonce)`. The
candidate still executes ordinary ledger application, including both signature
families. Earlier insertion or a different base executes full candidate replay.
There is no pointer/height-only key or persistent signature cache. Equal ledger
values determine the same transaction execution even on different histories;
this optimization does not make claims about chain agreement or finality.

Insertion/removal invalidates the old result; successful validation or sorted
rebuild installs a new result. Rejected candidates preserve the existing pool.
Pending read/write errors clear reuse and retain restart-only quarantine. Chain
storage quarantine still prevents admission through the node's existing gate. Durable
acknowledgement, gossip ordering, the queue envelope, block selection and
consensus verification retain their existing contracts. Complete flushed queue
snapshots still amplify writes; this change does not introduce a journal.
See [ADR 0022](../adr/0022-exact-state-append-admission.md) and
[ADR 0020](../adr/0020-durable-pending-admission.md).

The cache retains two ledger snapshots, independent of the number of pending
entries. Equality and cloning scale with ledger size; extra transient clones
also exist during application. An eight-account workload cannot establish
resources for a large ledger. Unfavorable interleaving still needs full replay.

New genuine-signature tests compare admission results, membership, byte counts
and all indexes with a reference forced to replay the complete queue. Invalid
ML-DSA and SLH-DSA witnesses are tested independently on a reusable prefix.
Other cases include duplicates, nonce conflicts, malformed bytes, earlier
unfunded dependent insertion, same-height changed balances/nonces, height change,
removal, revalidation, restart reload and uncertain persistence. This finite
set does not test every transition; full `LedgerState` equality is the binding
mechanism, including policy, recovery, fee and maturity bookkeeping fields.

## Measurement method

The [public queue driver](../../scripts/queue-load.py) retains rotated admission
as its default. Account order explicitly submits the same transactions sorted
by subject then nonce to exercise strict appends. It paces that burst at at most
40 admissions per second, clearing enrollment's public RPC rate window first.
The wait is outside individual RPC latency samples and inside burst wall time;
these timings do not measure unconstrained maximum throughput. A harness check
verifies both schedules contain the same 256 entries with each account's nonces
in order. The final harness revision is recorded with the results below.

Use the identical eight-account, forty-transfer-per-account real-signed input
set from the [previous report](QUEUE_LOAD_AND_READ_METADATA_VALIDATION.md).
Its generator is the previously verified normal Windows `36874fb` helper,
SHA-256 `56e321f60d8677036344b36b6103307540d2cdecefc080b915e2e3b6b2472468`.
Signing and input copying are outside admission timing. The fixture includes
genuine genesis/account-enrollment proofs; ordinary library verification is
used by every measured node. Input hashes normalize path separators only.

For each architecture, measure a new-build rotated 256-entry burst and ten-minute
paced phase, then new/previous-build account-order diagnostics. Every run checks
abrupt full-queue restart, two-block draining, 64 further transfers, fresh sync,
balances/nonces, equal final checkpoint, empty queues, 960 exact canonical
receipts and zero invalid-block/peer-violation counters. Account diagnostics
are explicitly shorter than the ten-minute workload. Their outcomes must not
be described as a soak or compared as the same admission order as rotated work.

Old and new account-order runs use the same final driver, inputs, request cap
and configured duration. Each reported profile has one run per architecture.
The previous rotated observations come from the preceding report and were run
at a different time. Background desktop/live laboratory services remain active;
there is no randomized trial, thermal isolation or statistical speedup claim.
Node CPU and RSS sampling, file lengths and process I/O retain the previous
report's OS qualifications. File length is not cumulative writes, and process
I/O counters are not physical drive writes or wear measurements.

Budgets remain 3,600 seconds wall, 900 sampled CPU seconds and 512 MiB RSS per
node process, 128 MiB logical files and summed peer-proxy TLS bytes, at least
1 GiB filesystem free space and at least 1 GiB Linux host available memory.
Startup/convergence deadline: 300 seconds. Checks are polled, not kernel limits;
only owned measurement PIDs are stopped. Normal artifacts are preserved before
test-feature builds, and native workloads begin after that platform's full
release suite. Linux builds/tests use one CPU/job with a memory stop guard.

Hardware/toolchain remain the same: Windows x86-64 MSVC, Core i5-9400F/six cores,
approximately 32 GiB RAM; Linux ARM64 GNU, Pi 4 Model B Rev 1.5/four cores,
approximately 8 GB RAM; Rust 1.100.1 with locked dependencies.

Reproduction:

Build at the recorded Rust source revision with `AEGIS_BUILD_COMMIT` set to that
revision. Preserve the normal node and fixture-helper binaries in a new private
artifact directory before workspace test features can replace build outputs.
Run the separately recorded final harness against those preserved binaries.

```sh
cargo fmt --all --check
cargo build --release --locked -p aegis-node --bins
# Preserve the normal release binaries here, before running the full tests.
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --workspace --locked --no-fail-fast
python -m unittest discover -s scripts -p 'test_*.py'
python scripts/queue-load.py --node-bin <normal-node> \
  --fixture-dir <private-inputs> --output <new-private-output> \
  --revision <full-node-source-revision> --burst-order rotated \
  --duration-seconds 600
```

Use `--burst-order account --duration-seconds 0` for the measured diagnostic.
Repeat with the previous normal `4de821a` node using the
same driver and a different new output directory. Never reuse a live node home.

## Results and rollout

The locked complete release suites pass **117 Rust tests and eight Python checks
per platform**, with zero Rust failures, ignored tests or filtered tests. Windows
formatting, shared-fixture formatting and strict all-target Clippy pass. The
measured Rust artifact is `40aa5bb`; the final measurement-only driver is
`07f2f19b9935935cb8ea357b7c0289b7c4173c9a`. Subsequent publication edits are
documentation only. Normal binaries are preserved before test-feature builds.

All six profiles pass: **5,760 exact canonical receipt checks**, identical final
ledger commitments and full-queue checksums, height 18 and empty final queues.
All 332 input-file hashes match after path-separator normalization. All three
measured Python driver hashes match byte-for-byte across hosts/profiles. No
polled resource stop triggers.

Measured script SHA-256 values (copied byte-for-byte between hosts):

| Script | SHA-256 |
|---|---|
| queue-load.py | `59dc035cfa9dff695b01c2db2042be96dcd0e7c27c51747345f91f03baac724d` |
| network-workload.py | `1f7ea9725b9434141c914e43f5408ce94b89bb756ca244d5712ce1afe2ffc84c` |
| network-soak.py | `3d0be46e64a1f646cb32bf8e555e802d0c44f028b19d4c9ec3e7b55b519a4bcd` |

The copied scripts preserve working-copy line endings. LF-normalized bytes
were checked against Git revision `07f2f19`; a fresh checkout can have different
raw line endings. Measured Python versions: Windows 3.14.4, ARM64 3.13.5.

| Profile | Host | Burst (s) | Full-queue restart (s) | Drain (s) | Actual paced phase (s) | Fresh sync (s) |
|---|---|---:|---:|---:|---:|---:|
| rotated-new | Windows | 138.653 | 1.154 | 3.293 | 600.098 | 2.006 |
| rotated-new | ARM64 | 277.169 | 2.657 | 7.247 | 600.002 | 4.287 |
| account-new | Windows | 33.041 | 1.122 | 3.369 | 3.775 | 1.955 |
| account-new | ARM64 | 27.594 | 2.308 | 7.141 | 7.693 | 4.375 |
| account-previous | Windows | 153.307 | 1.151 | 3.355 | 3.950 | 2.269 |
| account-previous | ARM64 | 305.924 | 2.324 | 7.148 | 7.741 | 4.237 |

Account diagnostics request a zero-second paced interval; the 64 transfers still
execute, with the actual elapsed time above. They are not ten-minute soaks.
Burst wall time includes request pacing, marker collection and other driver
overhead; RPC admission samples exclude that waiting.

Admission below is median / nearest-rank p95 / maximum in milliseconds. Bin
sample counts are 32, 32, 64 and 128. These are single-run sample distributions,
not repeated-trial confidence intervals.

| Profile / host | 0–31 | 32–63 | 64–127 | 128–255 |
|---|---:|---:|---:|---:|
| rotated-new / Windows | 65.3 / 154.2 / 433.1 | 180.5 / 243.9 / 340.1 | 366.2 / 472.7 / 537.8 | 715.3 / 1081.8 / 1353.6 |
| rotated-new / ARM64 | 159.0 / 272.4 / 291.3 | 403.6 / 545.8 / 564.7 | 809.0 / 1099.8 / 1133.6 | 1733.9 / 2454.8 / 2747.7 |
| account-new / Windows | 18.7 / 41.6 / 42.8 | 32.7 / 44.5 / 47.9 | 33.7 / 53.0 / 91.3 | 56.2 / 74.2 / 137.9 |
| account-new / ARM64 | 33.8 / 46.7 / 48.8 | 56.2 / 77.8 / 78.4 | 70.0 / 94.9 / 103.3 | 145.9 / 181.2 / 191.2 |
| account-previous / Windows | 78.4 / 139.5 / 145.9 | 202.0 / 307.3 / 316.2 | 419.1 / 520.4 / 547.6 | 773.7 / 963.5 / 1011.0 |
| account-previous / ARM64 | 168.4 / 286.8 / 298.9 | 422.8 / 559.7 / 574.7 | 873.5 / 1074.1 / 1113.5 | 1779.0 / 2329.7 / 2524.4 |

The account-order comparison uses the same driver and request schedule for the
previous `4de821a` and new node. It isolates a favorable append workload; it
does not establish equivalent gains under interleaving or a large ledger. The
preceding report records earlier rotated observations at another time.

| Profile / host | Origin sampled CPU (s) | Origin peak RSS (MiB) | Largest observed node RSS (MiB) |
|---|---:|---:|---:|
| rotated-new / Windows | 105.66 | 28.42 | 35.09 |
| rotated-new / ARM64 | 266.07 | 48.72 | 61.50 |
| account-new / Windows | 6.67 | 28.41 | 35.10 |
| account-new / ARM64 | 19.13 | 58.98 | 64.44 |
| account-previous / Windows | 120.14 | 28.76 | 35.21 |
| account-previous / ARM64 | 295.14 | 47.75 | 60.86 |

All runs recover the same acknowledged 256-entry envelope (5,153,348 bytes,
5,153,280 framed payload bytes) and mine 208 then 48 entries without eviction.
Full-queue SHA-256:
`393caae4f6bfa9da9202918c0185693cc2790acabbd1f0bde1b34d3e2ead2c93`.

Snapshot rewriting remains visible. Empty-to-full origin process I/O deltas:

| Profile / host | Counter deltas |
|---|---|
| rotated-new / Windows | `write_transfer_bytes` 662,213,888, `write_operations` 256 |
| rotated-new / ARM64 | `wchar` 667,739,559, `syscw` 1,882, `write_bytes` 662,736,896 |
| account-new / Windows | `write_transfer_bytes` 662,213,888, `write_operations` 256 |
| account-new / ARM64 | `wchar` 667,525,687, `syscw` 1,590, `write_bytes` 662,736,896 |
| account-previous / Windows | `write_transfer_bytes` 662,213,888, `write_operations` 256 |
| account-previous / ARM64 | `wchar` 667,666,837, `syscw` 1,922, `write_bytes` 662,736,896 |

OS counter meanings differ and include non-queue I/O. This is not physical
write amplification or wear evidence. Durable full-snapshot publication has
not been optimized in this change.

### Artifact provenance and controlled rollout

| Normal artifact | SHA-256 |
|---|---|
| aegis.exe | `585fce1c620fd326c22e61ef09bc70d1de2f7ddcc9e5c64fdadce9005b898e96` |
| workload-fixture.exe | `245c7ecc72ad206e3b21eb6d82da61abb821145829ca2b592ee86eea37070613` |
| linux-aegis | `2441cd8870adf5f3b9a185d5886e945de6d4a8ce5e65f2aae091e7c239cb45c8` |
| linux-workload-fixture | `e9014e3df41e0e8c5b561b5ae49ebbf0de0a7be1f93f37710bc0685d773dfe0b` |

The initial synced-peer preflight refused to start the upgrade because the
existing node had zero peers, `synced=false` and `sync_state=isolated`. Storage
was ready, invalid-block/peer-violation counters were zero, and repeated read-only
checks observed local mining advance from 11,086 to 11,087. The rollout preserves
the existing enabled mining flag and peer configuration, and verifies local
storage/progress separately from peer synchronization.

The Pi replacement compares identical old/new read-only checkpoint output at
stopped height 11,088, retains a checksummed consistent private backup and
previous image/source, and preserves identity/configuration hashes.
It advances locally to 11,089, storage ready with zero invalid-block/
peer-violation counters. Independent read-only storage health, receipt/nonce
routes and the empty queue envelope/checksum pass.
The replacement remains isolated with zero peers and `synced=false`. Live peer
synchronization is unverified.
The connected disposable profiles above validate peer synchronization separately.
No live fault/workload transactions are injected and no ledger/queue data is
restored from an older backup.

The stopped old/new history scans take 216.3/216.7 seconds.
Storage readiness and local progress verification allow 385 seconds:
`max(180, floor(1.5 * new_scan_seconds) + 61)`, computed from this stopped
checkpoint before replacement, with a predeclared 900-second maximum. This
accounts for growing history without an unbounded wait. Returned storage errors
remain a reason to leave the service stopped for inspection, not mask them
with older checkpoint fallback.

The runtime image ID is
`sha256:2548f11f9dca54bf4132061c0e22b61bee9ed1b8f450167b85055737fd6eca29`.
Its normal Linux binary SHA-256 matches the preserved artifact. Labels are
operator-supplied metadata, not a
reproducible-build or independent attestation claim. The deployed Rust source
revision is explicit above; later harness/publication commits do not identify
a different compiled Rust artifact.

## Remaining work

Snapshot write amplification remains, as do interleaved replay cost, large-ledger
cache resources, longer/near-capacity workloads, WAN fairness and independent
review. A journal or group acknowledgement needs a separate persistence design
that preserves durable admission and uncertainty quarantine. No protocol,
monetary, fee-allocation or finality rule changes in this milestone. Raw node
homes, transport secrets, inputs, logs and deployment paths remain private.
