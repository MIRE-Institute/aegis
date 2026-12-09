# Validation summary

This is a sanitized summary of development evidence recorded December 6–9,
2026. Private laboratory reports are retained locally under the ignored
`research/` directory. Public summaries omit machine names, internal addresses,
operator usernames, local deployment paths and credential values.

## Regression evidence

On Windows x86-64 MSVC, rustc 1.100.1, LLVM 23.1.5, the release workspace suite
for the code committed as `b72ef92` (originally `ce4a73a`, before historical
sanitization) passed **71 tests, with zero failures and zero
ignored tests**. The exact command was:

```sh
cargo test --release --workspace --offline --no-fail-fast
```

Formatting and strict workspace Clippy also passed. The wallet crate has zero
unit tests. An earlier sandboxed run failed storage setup with Windows error
650; the repeat outside that filesystem sandbox passed without changing storage
code or suppressing errors. These observations do not prove power-loss durability.

The release suite includes:

- Independent production-library rejection of an invalid ML-DSA or SLH-DSA
  signature while the other family's signature is valid, and a valid-transfer
  positive control.
- Test-only single-family compromise scenarios for spending, spend-policy
  replacement and recovery, with dual-family compromise positive controls.
- A header-request deadline regression that checks that live pongs do not
  extend the deadline.
- Automatic partition reconnection without restarting either node.
- Synchronization from genesis through 2,000 blocks without peer violations.
- Five-process synchronization, competing-chain reorganization, conflicting
  transaction reconciliation, restart persistence and fresh-node synchronization.
- Crash-image and abrupt-process-termination storage recovery checks.

The network regressions use temporary ledgers and loopback peers. Earlier
physical LAN observations recorded cross-platform synchronization and competing
block reconciliation, but also failures of automatic partition recovery and
unexplained synchronization violations in older builds. Those historical failures
motivated the newer regressions; the local passes do not replace physical-network
revalidation. Linux validation of the current commit was reported as running by
the operator; a completed result has not been recorded in this summary.

## Preliminary cryptographic measurements

Release medians from December 7, 2026:

| Operation | Intel Core i5-9400F | Raspberry Pi 4 |
|---|---:|---:|
| ML-DSA-65 sign | 0.941 ms | 3.542 ms |
| ML-DSA-65 verify | 0.195 ms | 0.556 ms |
| SLH-DSA-SHAKE-192s sign | 3,872.463 ms | 8,312.485 ms |
| SLH-DSA-SHAKE-192s verify | 3.089 ms | 6.810 ms |

There were eleven ML-DSA samples and three SLH-DSA samples per operation.
The ARM64 machine was running other services. These small samples are
preliminary observations, not sustained throughput measurements. The ARM64
benchmark binary was recorded at `4397b35`; the original Windows record did not
establish an equally precise benchmark commit. No consensus algorithm was changed.

## Peer-serving budgets: 2026-12-07

Implementation commit: `f0e8731`, based on `91273af`. On Windows x86-64 MSVC,
rustc 1.100.1, the complete release workspace suite exited 0 with **74 passed,
zero failed and zero ignored**:

```sh
cargo test --release --workspace --offline --no-fail-fast
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings
```

Formatting and strict Clippy passed. Three new deterministic tests cover shared
request credits across message types, sustained/idle byte budgets, and paced
framed I/O with unchanged payloads. The full suite also passed the 2,000-block
genesis synchronization test without peer violations, automatic partition
reconnection, five-process sync/reorg/restart, and real-signature recovery.
The wallet crate still has zero unit tests.

The new serving limits pace valid requests instead of recording false protocol
violations. See [ADR 0014](adr/0014-peer-serving-budgets.md) for rates, burst
capacities and scope. These are per-session controls. No authenticated adversarial
TLS throughput campaign, aggregate-node stress measurement, Linux rerun or live
node deployment was performed for this milestone. Virtual-clock tests establish
scheduling behavior, not measured network throughput.

## Handshake admission: 2026-12-07

Implementation `fa2ead4`, based on `5ee66ea`, passed the complete Windows release
workspace suite: **81 tests passed, zero failed, zero ignored**. Formatting and
strict workspace Clippy passed. The new admission regression bounds one silent
source to eight pending connections while a pinned honest peer from another
source connects and reconnects. Reservations release after authentication,
failure, timeout and cancellation. A single deadline bounds async TCP/TLS/Hello
setup waits. Source/capacity refusal counters and a pending gauge are exposed.

See the [public report](research/HANDSHAKE_ADMISSION_VALIDATION.md) and
[ADR 0015](adr/0015-handshake-admission.md) for test details and limitations.
This is a mitigation of the reproduced single-source failure, not general
denial-of-service resistance. No live infrastructure was changed.

## Targeted recovery fault matrix: 2026-12-07

Implementation `2bd26e4`, based on `1295f25`, passed the complete Windows release
workspace suite: **83 tests passed, zero failed, zero ignored**. Formatting,
shared-fixture formatting and strict Clippy passed. The new tests individually
target every required witness in recovery-policy rotation, spend-policy
replacement, cancellation and finalization: 16 isolated single-family
rejections, 16 dual-family positive controls on the exact rejected bytes, and
16 ordinary-library rejections with all other witnesses valid. All-valid
transactions succeed, and rejected operations preserve the complete encoded
state and its commitment.

See the [public report](research/RECOVERY_FAULT_MATRIX_VALIDATION.md) for the
model, production-path checks and limitations. Production rules are unchanged.
CI now uses the complete locked release suite to accommodate real SLH-DSA
signing; no tests were filtered or ignored. That milestone recorded no Linux
result; subsequent ARM64 revalidation is below.

## Signed workload and ARM64 revalidation: 2026-12-07

Implementation `70e4c4fbe031add506f85eeddce0f7f1fbc07b83` passed the complete
locked release workspace suite on Windows x86-64 and Linux ARM64: **85 Rust tests
on each platform, zero failed, ignored or filtered**. Both platforms passed the
two stdlib Python workload-driver checks. Windows workspace/shared-fixture
formatting and strict all-target Clippy passed.

The signed workload uses ordinary dual-family signatures, disposable loopback
nodes and explicit quota/rejection/catch-up assertions. The
[public report](research/SIGNED_NETWORK_WORKLOAD_VALIDATION.md) records exact
source/artifact provenance, timings, resource observations, validation-discovered
gossip and process-harness repairs, and limitations. Periodic bounded inventory
now repairs missed pending-transaction announcements after catch-up; see
[ADR 0016](adr/0016-mempool-inventory-refresh.md).

Both platforms passed a 40-transfer workload, including the 32-transaction
per-account queue/quota probe, eight paced transfers, rejection cases and two
catch-up paths. These bounded trials are not maximum-capacity or long-soak
measurements. The live laboratory Pi was then upgraded with a consistent backup,
identical old/new read-only checkpoint, unchanged identity/configuration hashes,
peer reconnection and observed progress beyond the stopped checkpoint. Its
previous image and private backups remain available for rollback.

## Four-account soak and persistence boundaries: started 2026-12-07

Implementation `1b7f834f91d6440abf078ce9fafe5476b9c784ea` passed the complete
locked release suite on Windows x86-64 and Linux ARM64: **86 Rust tests each,
zero failed, ignored or filtered**. Both platforms passed all four Python checks;
Windows formatting, shared-fixture formatting and strict all-target Clippy passed.
The storage matrix includes nine abrupt child terminations (three per commit
boundary) and two blocked payload/backup destinations per full-suite run. Exact
recovered state encodings and tip metadata are checked. Production storage code
is unchanged; these cases do not simulate physical power loss or every I/O fault.

The [public report](research/MULTI_ACCOUNT_SOAK_AND_PERSISTENCE.md) records the
four-account, 96-transfer workload, 64-transaction aggregate queue, ten-minute
paced window, partition/rejoin and genesis-only catch-up, with explicit resource
stop budgets and scope limitations. The Pi's live miner continues on the prior
verified production build; separate binaries/homes perform ARM64 validation.
Both platforms completed all 96 transfers and the ten-minute paced phase, with
matching state/balances/nonces and empty final pools, zero observed invalid blocks
or peer violations, and no resource stop or reported sampling error.

## Persistence I/O faults and protected retries: 2026-12-08

Implementation `52a3a2d2cfac366c6fb3ae5ba4744aa0759cdc59` passed the complete
locked release suite on Windows x86-64 and Linux ARM64: **90 Rust tests each,
zero failed, ignored or filtered**. Both platforms passed four Python checks.
Windows formatting, shared-fixture formatting and strict all-target Clippy passed.

The private syscall boundary tests 112 injected cases on Windows and 144 on
Linux, including before/after errors and partial writes. It reproduced a loss of
recovered temporary state on a failed retry. Commits now protect the selected
fallback through separate repair staging before reusing recovery files; exact
state/tip recovery and clean retries pass. Initialization refuses existing recovery
candidates. Format and consensus rules are unchanged, and `open` remains read-only.
See [ADR 0017](adr/0017-persistence-fault-boundary.md) and the
[public report](research/PERSISTENCE_IO_FAULT_VALIDATION.md) for provenance,
the original failure, platform case counts and model limitations. Chain-level
uncertain-result and transaction-retry behavior remains a separate validation gate.

The Pi was upgraded to the tested artifact after both suites passed. A consistent
private backup and rollback image were retained; old/new read-only checkpoint
status matched, identity/configuration hashes were unchanged, and the restarted
node reconnected and advanced beyond the stopped checkpoint with zero observed
invalid blocks or peer violations. No faults were injected into its live home.

## Uncertain chain commits and original-byte retries: 2026-12-08

Implementation `f5f8018ab79827a3dc5f329b9cef47fbcf903012` passed the complete
locked release suite on Windows x86-64 and Linux ARM64: **94 Rust tests each,
zero failed, ignored or filtered**. Both platforms passed four Python checks;
Windows formatting, shared-fixture formatting and strict all-target Clippy passed.

Failed saves now restore cached tip/work/state together and quarantine further
chain mutation. The node stops mining/peer activity and returns HTTP 503 for
valid health, ledger-read, transaction, mining and resume requests while faulted.
Status/metrics expose storage readiness and identify cached checkpoint data.
Restart validates the selected disk checkpoint and revalidates the pending pool.
Explicit refetch/re-ingestion handles complete uncommitted records without
automatically adopting them on open. A focused restart stall was reproduced and
fixed without extending its deadline; local storage failure does not count as an
invalid block or peer violation.

Genuine signed original-byte retries are checked before/after tip publication,
with balances/nonces and canonical contents unchanged by repeated spent retries.
HTTP admission remains pending admission; nonce advancement or 422 alone is not
a confirmation receipt. See [ADR 0018](adr/0018-uncertain-chain-commits.md) and the
[public report](research/UNCERTAIN_COMMIT_RETRY_VALIDATION.md) for exact cases,
the composition boundary and remaining receipt/durable-queue work.

The Pi was updated to the verified artifact with a consistent private backup and
rollback image retained. Old/new read-only checkpoint output matched; identity
and configuration hashes remained unchanged. The new node reported storage ready,
reconnected and advanced beyond the stopped checkpoint with zero observed invalid
blocks or peer violations. No faults were injected into its live home.

## Canonical transaction receipts and nonce conflicts: 2026-12-08

Implementation `babcef1780ae0a22e751d9fb6eb4e4a5a3429beb` passed the complete
locked release workspace suite on Windows x86-64 and Linux ARM64: **98 Rust tests
each, zero failed, ignored or filtered**. Four Python checks passed per platform;
Windows formatting, shared-fixture formatting and strict all-target Clippy passed.

`GET /tx/<id>` and `GET /account/<subject>/nonce/<nonce>` expose exact canonical
inclusion, local pending membership and competing canonical spenders at one
returned checkpoint. Same-intent alternate witnesses differ from different
intents using the same nonce. Stored side observations are capped at eight with
total/truncation metadata; confirmations remain subject to reorganization and
finality is explicitly unestablished. Derived indexes switch after successful
save and rebuild from the selected checkpoint. Uncertain storage gates both
endpoints with 503; corrupted canonical bodies fail closed on reopen.

Genuine signed tests exercise pending/reload/mining, more than eight competing
observations, empty-branch removal, same/different-intent conflicts, return to
the original transfer, restart, bounded inputs and checkpoint consistency.
Separate chain tests check speculative receipt rollback after an uncertain
reorganization and body-root corruption. See [ADR 0019](adr/0019-canonical-transaction-receipts.md)
and the [public report](research/CANONICAL_RECEIPT_VALIDATION.md) for provenance,
artifact hashes and the controlled laboratory rollout. Durable pool admission,
proof APIs, large-history index resources and power-loss durability remain open.

The Pi's old/new read-only checkpoint output matched at height 8,475. Its verified
replacement preserved identity/configuration hashes, reported storage ready and
synced with one peer, and advanced to 8,495; an independent check observed 8,496.
Both new lookup routes passed read-only smoke checks. The consistent private
backup and rollback image remain retained; no live faults or data rollback occurred.

## Durable pending admission: 2026-12-08

Implementation `36874fb0622cebcb76157ab614cee548b5b26d74` passed the complete
locked release workspace suite on Windows x86-64 and Linux ARM64: **106 Rust tests
each, zero failed, ignored or filtered**. Four Python checks passed per platform;
Windows formatting, shared-fixture formatting and strict all-target Clippy passed.

Successful RPC/peer admission now follows atomic OS-flushed queue publication.
Write errors remove the tentative admission from active memory, halt activity
and report uncertain storage without blaming peers. Restart revalidates and
republishes the queue before listening. A block can already be canonical when
queue cleanup fails; receipt lookup after verified reopen resolves that result.
Offline pending CLI admission shares validation/quotas and the snapshot writer;
the node must be stopped before another process mutates its home.

A signed regression reproduced acceptance of an unreplayable cross-account
dependency. Full ordered-queue validation now rejects it before persistence.
Tests also retain both reversed legacy nonce frames, check pre/post-publication
errors and corrupt-read latching, and compose real RPC/peer I/O failures with
restart. The new snapshot matrix covers 26 Windows/34 Unix error cases; three
children are killed after acknowledged snapshot writes. These do not prove
physical power-loss durability or Windows directory-entry persistence.

The versioned queue envelope has explicit legacy-erasure and old-binary rollback
limits. See [ADR 0020](adr/0020-durable-pending-admission.md) and the
[public report](research/DURABLE_PENDING_ADMISSION_VALIDATION.md) for the exact
contract, artifact hashes, reproduction and controlled rollout. Large-queue
latency/resources, broader read/metadata faults and journal/group-commit designs
remain open; no consensus or monetary rule changed.

The Pi's old/new read-only checkpoint output matched at height 8,781. The verified
replacement preserved identity/configuration hashes and reached height 8,802,
storage ready and synced with one peer and zero invalid-block/peer-violation
counters. An independent reader verified the migrated empty queue envelope and
checksum; receipt routes passed smoke checks. The consistent backup and previous
image remain private, with a guard against unsafe nonempty-queue downgrade.

## Larger queues and read/metadata failures: 2026-12-08

Rust source `4de821a4e9e1329dd2185c1e9b377207ba149f13` passes **115 Rust tests
on each platform**, zero failed, ignored or filtered. The final measurement
harness at `5f4916b` passes seven Python checks each. Formatting and strict
Windows all-target Clippy pass. The private read boundary adds 119 error cases
per platform; returned I/O errors no longer select older checkpoints or silently
truncate blob inventories. Corrupt-but-readable checkpoint recovery remains.

Block selection respects the existing byte limit, retaining the remainder;
reload/revalidation applies each sorted candidate once. The identical genuine
320-transfer profile on Windows and ARM64 survives abrupt restart with 256
queued entries, drains 208 then 48, and checks 960 exact canonical receipts.
Live admission verification and full-snapshot rewrite costs still grow with
occupancy. See [ADR 0021](adr/0021-storage-read-failures-and-bounded-queue-drain.md)
and the [public measurements](research/QUEUE_LOAD_AND_READ_METADATA_VALIDATION.md)
for timings, baseline failures, artifact hashes and limits.

The Pi replacement preserves the stopped checkpoint at height
9,677, identity/configuration hashes, consistent private backup and
previous image/source. It advances to 9,703, storage ready and synced with
zero invalid-block/peer-violation counters. Independent read-only checks pass.
No live failure injection or ledger rollback occurs. Further work targets
admission verification reuse/batching and snapshot write amplification while
preserving durable acknowledgement and quarantine rules.

## Exact-state append admission: 2026-12-09

Rust source `40aa5bb90c1cda27516664619471f632989f67f4` passes **117 Rust tests
per platform**, zero failed, ignored or filtered. The final driver at `07f2f19`
passes eight Python checks per platform. Windows formatting, shared-fixture
formatting and strict all-target Clippy pass.

One process-local validated prefix can be reused for a strict subject/nonce
append at exactly the same complete ledger state. The new transaction still
receives ordinary dual-family authorization and ledger checks. Earlier insertion
or a different state executes complete replay. Removal and pending storage faults
clear reuse; restart/revalidation derive it from ordinary applications. Genuine invalid
ML-DSA and SLH-DSA candidates are tested independently against full replay, along
with changed state, dependencies and existing persistence quarantine checks.

Six owned-process profiles pass 5,760 exact receipt checks using one unchanged
signed input set: a ten-minute rotated workload and shorter new/previous-node
account-order diagnostics on each architecture. All retain 256 entries across
abrupt restart and drain 208 then 48. See
[ADR 0022](adr/0022-exact-state-append-admission.md) and the
[public measurements](research/APPEND_ADMISSION_VALIDATION.md) for timings,
request pacing, memory costs and single-run comparison limits. Full-snapshot
write amplification remains; larger-ledger cache resources need validation.

The controlled Pi upgrade preserves the stopped checkpoint at height
11,088, identity/configuration hashes and consistent private backup/previous
image/source. It advances locally to 11,089, storage ready with zero
invalid-block/peer-violation counters. The replacement remains isolated with zero
peers and `synced=false`. Live peer synchronization is unverified.
The old node was already isolated; peer/mining configuration is preserved.
Read-only storage health, receipt/nonce routes and the empty queue checksum pass.
History-scan timing sets a bounded readiness
allowance. No live fault injection or ledger rollback occurs.

## Remaining work

Distributed-source/shared-NAT admission fairness, aggregate and reconnect resource
budgets, broader adversarial inputs and state-machine fuzzing, additional physical-network
revalidation, multi-hour/near-capacity multi-account workloads and power-loss durability
remain open. The active protocol uses
two required signature families with no single-family fallback. Family
independence remains an assumption. Timer-paced maximum-target mining does not
establish hashpower security or transaction finality. These tests are engineering
evidence, not an independent security audit.

Private reports have been removed from the local branch history. Sanitized
public editions and the original-to-rewritten commit mappings are in
[`docs/research/`](research/README.md). This local cleanup does not remove old
copies held by a remote server, another clone or a previously published artifact.
