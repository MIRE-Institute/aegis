# Larger-queue and storage read/metadata validation

Started 2026-12-08, America/New_York. Self-run laboratory evidence on disposable
homes, not an independent audit or a device-level power-loss experiment.

## Changes and rationale

Rust implementation `4de821a4e9e1329dd2185c1e9b377207ba149f13`, based on `0020283`,
extends the private filesystem boundary to reading and metadata. Inspection found
that some read failures were converted into missing/unusable candidates and
could select an older checkpoint. Only confirmed NotFound now means absence.
Returned open, metadata, read and directory-enumeration errors propagate. A
successfully read but corrupt/torn checkpoint still uses the established fallback
policy; an I/O failure must not silently become an older readable checkpoint.

Recovery protection follows the same rule before repair or temporary-file reuse.
Post-payload metadata errors abort before rotating the primary. Creation guards
refuse to overwrite existing material when metadata is unavailable. Optional blob
absence remains distinct from errors; a listed file disappearing before read is
an error, not an incomplete successful inventory. Pending loads remain bounded,
strictly decoded and quarantined on read failure by their caller.

Queue inspection also found whole-pool selection could exceed one block's byte
limit. Node and offline CLI selection now use the exact header/coinbase/count
overhead and each transaction's length prefix. Unselected entries remain queued
for subsequent blocks. Queue reload/revalidation sorts once and applies each
candidate to the already-verified prefix once, instead of repeatedly verifying
that prefix. Ordinary signature checks, quotas, duplicate/conflict rejection and
stale-nonce behavior remain. New live admission still validates the full ordered
candidate queue and publishes its flushed snapshot before acknowledgement.

See [ADR 0021](../adr/0021-storage-read-failures-and-bounded-queue-drain.md) and
[ADR 0020](../adr/0020-durable-pending-admission.md). No block limit, ledger/queue
format, consensus authorization or monetary rule changes.

## Read/metadata fault cases

The new private matrix uses real disposable files with returned errors before and
after operations, plus interrupted reads after consuming bytes. Expected injected
errors must reach the caller; a generic failure or older recovered value is not
sufficient. File payloads/names are compared, and pre-repair failures must produce
no write events.

| Boundary | Cases per platform |
|---|---:|
| Checkpoint open, primary/TMP/BAK selection | 53 |
| Recovery reads before repair/payload writes | 14 |
| Metadata after payload publication preparation | 4 |
| Pending read, absence and staging checks | 15 |
| Blob reads and directory enumeration | 27 |
| Initialization metadata guards | 6 |
| **Total** | **119** |

Healthy primary, corrupt primary with valid newer temporary state, and missing
primary/temporary with backup exercise the distinct selection paths. Error
injection does not pretend that an absent file exists or a successful NotFound
is a hardware error; it checks the returned-error branches at the boundary.
Directory enumeration aggregates its inner entry/type calls, which are not each
individually fault-injected. Initialization can create its empty directories
before refusing existing material; read-only open does not promise unchanged
access timestamps. No production runtime fault selector is introduced.

A genuine-signed HTTP regression temporarily replaces the disposable primary
path with a directory. Mining returns 503, preserves cached checkpoint/pending
membership, pauses and records no invalid block or peer violation. Restoring the
file does not clear quarantine. Restart then mines the original pending bytes
once, exposes their exact canonical receipt and rejects a spent retry. This is
one actual OS metadata/open failure composed through HTTP, not every injected
read boundary exercised inside the network process.

The block-budget regression uses real signed sequential nonces and an exact
one-transaction budget: it mines the fitting prefix and retains the remainder
for the next block. A separate rebuild test compares one-pass reconstruction to
the previous full-replay admission algorithm with genuine witnesses, an invalid
witness, malformed bytes, duplicates and competing nonce intents, then repeats
after a canonical state change. These do not introduce signature-cache trust.

## Workload and provenance

The public [queue driver](../../scripts/queue-load.py) measures one fixed profile:
eight independently funded accounts, 256 acknowledged transactions at once,
an abrupt owned-origin termination and restart, multi-block draining, then 64
more transfers over ten minutes and a fresh node syncing from genesis. It checks
all 320 exact canonical receipts on all three final nodes, balances/nonces,
checkpoint equality, empty persisted queues and honest-peer counters.

One real ML-DSA-65 plus SLH-DSA-SHAKE-192s fixture is generated on Windows using
the previously verified `36874fb` helper (SHA-256
`56e321f60d8677036344b36b6103307540d2cdecefc080b915e2e3b6b2472468`).
That input set is copied unchanged to
ARM64, with a complete per-file SHA-256 manifest. Signing/setup are outside timed
admission. Generator provenance is separate from the measured node revision;
both nodes execute ordinary verification. The workload includes genuine genesis
and account-enrollment proofs, not a structural-only genesis shortcut.

The measurement-only ownership/cleanup refinement is committed as
`16f093e58fef752cc87d7228fb9968131214ad47`, followed by planned-exit handling
in `5f4916bd9f119fed351f4b1d9faa990eb875d3f1`. Rust sources are unchanged after
`4de821a`; binary labels refer to that tested Rust source. Seven Python checks
validate the final harness separately on both systems. Record exact script and
binary hashes rather than assuming the latest repository head produced a binary.

Admission samples are binned by prior occupancy 0–31, 32–63, 64–127 and 128–255.
Resource sampling runs every two seconds. Queue markers record file length,
envelope checksum, exact transaction IDs, process I/O and status; status and file
reads are separate observations. At quiescent full queue, the ID set and restart
snapshot checksum must match every acknowledgement. Quota-full probes cannot
replace queued entries. Mining must progress in bounded blocks without eviction.

Predefined workload stop budgets: 3,600 seconds wall time, 900 CPU seconds and
512 MiB RSS per node process, 128 MiB logical output-file lengths, 128 MiB summed
peer-proxy TLS bytes, at least 1 GiB filesystem free space and, on Linux, at least
1 GiB host available memory. The startup/convergence deadline is 300 seconds.
Only owned PIDs are stopped, including processes still starting. These are polled
budgets, not hard kernel memory/CPU enforcement. Logical file length is not
cumulative writes. Process I/O counters include non-queue I/O and have different
OS meanings; they are not physical drive-write or wear measurements.

Windows is x86-64 MSVC on an Intel Core i5-9400F with six cores and approximately
32 GiB RAM. Linux is ARM64 GNU on a Raspberry Pi 4 Model B Rev 1.5 with four cores
and approximately 8 GB RAM. Rust 1.100.1 and locked dependencies are used. Both
hosts retain background desktop/laboratory work. Rust tests/builds on Linux use
one CPU/job in the Bookworm toolchain container, with a 1-GiB available-memory stop
guard. Normal artifacts are preserved before test-feature builds. Workload
measurements use native owned processes after full validation, not the live home.

Reproduction:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --workspace --locked --no-fail-fast
python -m unittest discover -s scripts -p 'test_*.py'
workload-fixture --output <private-inputs> --accounts 8 --transfers 40
python scripts/queue-load.py --node-bin <normal-release-node> \
  --fixture-dir <private-inputs> --output <new-private-output> \
  --revision <full-node-source-revision> --duration-seconds 600
```

## Results and rollout

The complete locked release suites passed **115 Rust tests per platform**,
zero failed, ignored or filtered, plus **seven Python harness checks each**.
Windows workspace/shared-fixture formatting and strict all-target Clippy passed.
Both native workload runs passed all checks without triggering a stop budget:
320 transfers, 960 exact canonical receipt checks, equal final state commitments,
height 18, empty queues and zero invalid-block/peer-violation counters. All 332
input-file hashes match across platforms after normalizing path separators.
The shared network/guard driver hashes match across hosts. The queue driver
has SHA-256 `871bddbe5993fd43c86c7c8ec01b2154b3ab3cd6ce970204abd3417e0ef6b2cf`
on Windows and `01198e6a7f068f61787697bab431287fd02819dc0e2713433c58745f4aec93dc`
on ARM64; direct byte comparison confirms only LF/CRLF line endings differ.

| Measurement | Windows x86-64 | Linux ARM64 |
|---|---:|---:|
| 256-entry burst (s) | 159.352 | 303.573 |
| Full-queue restart (s) | 1.220 | 2.511 |
| Two-block drain (s) | 4.478 | 7.125 |
| Paced phase (s) | 600.063 | 600.003 |
| Fresh sync (s) | 1.949 | 4.269 |

Admission times are milliseconds; p95 uses nearest rank. Each bin contains
32, 32, 64 and 128 sequential admission samples respectively.

| Prior occupancy | Windows median / p95 / max | ARM64 median / p95 / max |
|---|---:|---:|
| 0-31 | 105.1 / 187.4 / 423.1 | 162.5 / 279.8 / 290.0 |
| 32-63 | 226.7 / 292.9 / 420.2 | 424.9 / 547.7 / 557.0 |
| 64-127 | 414.8 / 522.6 / 626.4 | 855.0 / 1110.8 / 1149.4 |
| 128-255 | 826.0 / 1061.0 / 1363.5 | 1727.6 / 2362.1 / 2445.1 |

| Process role | Windows sampled CPU (s) / peak RSS (MiB) | ARM64 sampled CPU (s) / peak RSS (MiB) |
|---|---:|---:|
| origin | 121.41 / 28.34 | 290.15 / 56.57 |
| follower | 123.91 / 31.52 | 297.01 / 61.08 |
| origin-restart | 6.41 / 34.93 | 14.53 / 62.60 |
| late | 1.75 / 25.34 | 3.67 / 26.77 |

The further 64 paced admissions have median / p95 / maximum latency of
33.4 / 70.0 / 97.3 ms on Windows and 51.7 / 84.7 / 87.7 ms on ARM64. The eight
paced mining calls have median / p95 / maximum 142.1 / 176.1 / 176.1 ms and
257.2 / 264.1 / 264.1 ms respectively. Summed peer-proxy TLS bytes are
21,351,614 on Windows and 21,190,600 on ARM64.

Both runs retain exactly the acknowledged 256 entries after abrupt restart and
mine 208 then 48 entries in two blocks. The queue envelope is 5,153,348 bytes,
including 5,153,280 bytes of framed payload (4.915 MiB); in-memory transaction
bytes exclude those length prefixes. Its full-queue SHA-256 is
`393caae4f6bfa9da9202918c0185693cc2790acabbd1f0bde1b34d3e2ead2c93`.

The Windows origin's empty-to-full process WriteTransferCount increases by
662,213,888 bytes (631.536 MiB), with 256 write operations. That is about 128.5
times the final framed payload and is consistent with rewriting successively
larger snapshots. Linux origin deltas over the same interval are 667,846,875
`wchar`, 1,933 `syscw` and 662,736,896 `write_bytes`. These counters include all
process I/O and use different OS semantics; neither measures physical device
writes. Sampled CPU/RSS are observed values, not exact lifetime totals or hard maximum guarantees.

Live admission still replays the complete ordered candidate queue. Its rising
latency and CPU cost remain visible despite faster reload/revalidation. A
journal could reduce snapshot rewriting but would not remove that verification
cost. Checkpoint-aware reuse or batching needs a separate correctness design.

### Previous-version comparison

The previously verified normal `36874fb` binary opens a separate copy of the
same full-queue home, with network seeds cleared. On Windows, startup takes
137.310 seconds; attempting to mine returns `block exceeds 4 MiB`, preserving
the height, tip and all 256 queued entries. The new build restarts in 1.220 seconds
and drains the queue as shown above.

On ARM64 previous-version startup takes 267.146 seconds and
mining also returns `block exceeds 4 MiB`, preserving height, tip and queued bytes.

This is one startup/comparison per platform, not a distribution or universal
speedup claim. The baseline startup timer includes snapshot validation and has
no peers; the new restart timer begins after copying the stopped home and uses
a disposable follower. Background load and these method differences limit
direct timing comparisons. Baseline wall/CPU budgets are 600/550 seconds, with
a 300-second startup deadline and the same RSS/free-space guards.

### Normal artifacts and controlled rollout

Binary SHA-256 values for Rust source `4de821a`:

| Artifact | SHA-256 |
|---|---|
| Windows node | `32ffe47e9f0a2a427aabb46af7167c8ff6dee8350a3513036d66be7fd9d7c2f2` |
| Windows fixture helper | `ca2dd28766157aaf48bd403fe91f389bdea67d3bc056c117b086f48b3ed8b1df` |
| Linux ARM64 node | `dbedffbd0a0182eeaf811a6b7c5eb4e94f9cd4a4c5971279e95f7f93a6ff7b3b` |
| Linux ARM64 fixture helper | `6647ef3c667a33e7ae01d387222b22735ca3c88bf600fa9fcd67f4e367a34778` |

The controlled Pi replacement compares identical old/new read-only checkpoint
output at stopped height 9,677, retains a consistent checksummed private
backup and previous image/source, and preserves identity and configuration hashes.
It reaches height 9,703, storage ready and synced with one peer, with
zero invalid blocks or peer violations. An independent read-only check verifies
readiness, receipt routes and the empty queue envelope/checksum. No live faults
or workload transactions are injected, and ledger data is never rolled back.

Automatic software fallback remains conservative about nonempty/uncertain queues
and now also requires the new build to read the checkpoint successfully; an
older build must not mask a new read failure by choosing an older checkpoint.
The runtime image contains the verified normal Linux binary; its image ID is
`sha256:e1a8d8d7f8ebf315d5ffc0fbaa8e0eaa68831c13bd867098aa79017589f72875`.
Revision labels are operator-supplied metadata, not a reproducible-build proof.
The final publication commit includes later harness and documentation changes;
the measured and deployed Rust artifact remains explicitly identified above.

## Limits and next work

This is one bounded profile per architecture, far below the global 128-MiB queue
limit. It does not establish near-capacity or multi-hour stability, WAN fairness,
all read/metadata failures, malicious-disk protection, concurrent-writer safety,
global agreement or finality. Process termination is not a power cut. Local
durable admission retains the OS/platform qualifications of ADR 0020.

Use the measured occupancy curve and I/O costs to choose the next optimization;
do not assume a journal alone removes signature-verification costs. Broader
read/metadata and directory-entry fault diversity, longer workloads, maximum
sustainable signing, operational recovery and independent review remain open.
Private logs, credentials, transport keys, input/output homes and deployment
details remain private; only reviewed measurements are published here.
