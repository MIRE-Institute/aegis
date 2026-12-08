# Canonical transaction receipt and nonce-conflict validation

Started 2026-12-08, America/New_York. Self-run laboratory evidence using
disposable homes; this is not an independent audit or power-loss experiment.

## Behavior and implementation

Implementation `babcef1780ae0a22e751d9fb6eb4e4a5a3429beb`, based on `e4e0291`,
adds checkpoint-scoped exact signed-transaction and subject/nonce lookups.
`GET /tx/<id>` separates canonical inclusion, canonical nonce conflict, local
pending membership, noncanonical stored observation and unknown ID. A different
valid witness for the same intent is distinguished from a different intent.
`GET /account/<subject>/nonce/<nonce>` exposes the canonical spender and pending
candidate for comparison with the caller's original exact/intent IDs.

Each response carries network/genesis, height/tip, work and state root captured
with chain and pool locks held in the established order. Confirmations belong
to that checkpoint and include the containing block. They are zero for a
noncanonical observation. All responses explicitly leave finality unestablished.
At most eight stored observations are returned, with total/truncation metadata.
See [ADR 0019](../adr/0019-canonical-transaction-receipts.md) for the full contract.

Derived in-memory indexes update only after a successful save and rebuild from
the selected checkpoint on reopen. Pool indexes follow admission, removal,
revalidation and reload. No storage schema or transaction format changes.
Public queries use indexed metadata and a cached checkpoint root, without
decoding block bodies or hashing the complete ledger state per request.

Startup now checks each indexed body's transaction-root commitment and canonical
transaction decoding. A bad canonical body makes open fail closed; a bad side
body is skipped. Impossible body transaction counts are rejected before vector
reservation. Reopen still uses trusted local snapshots rather than replaying all
signatures or authenticating an operator-controlled disk.

## Focused cases

The new API regression uses real ML-DSA-65 and SLH-DSA-SHAKE-192s signatures and
the ordinary node run loop. Structural genesis fixtures isolate lifecycle tests;
there is no signature-family bypass for transfers.

- Unknown ID, pending admission, pending reload after restart, mining, exact
  canonical inclusion, zero-based user position and removal of pending metadata.
- One signed transaction observed in more than eight competing blocks; bounded
  output with complete count and truncation, independent of canonical selection.
- Reorganization onto an empty branch: prior observations remain visible with
  zero confirmations and `not_canonical` status, while the nonce slot is empty.
- Reorganizations onto a separately signed witness of the same intent, a
  different transfer at the same nonce, then the original transfer again.
  Chain lookups are checked immediately after ingestion and HTTP views after
  restart; exact/intent identities, conflicts and checkpoint confirmations match.
- Unknown subject and maximum u64 nonce; malformed ID, negative nonce, leading
  zeros and overflow produce the specified input behavior.
- Actual failed temporary-tip creation in a disposable node home makes both new
  endpoints return 503, extending the existing uncertain-commit HTTP regression.

Existing four-boundary signed retry tests now check receipt/slot readiness gates,
cached state-root rollback, selected canonical inclusion on reopen, and explicit
adoption of complete uncommitted records. A separate new signed reorganization
test deliberately chooses a losing equal-work fork before injecting a return
error after the heavier fork's real save. Active indexes retain the old
acknowledged inclusion while reads are gated; reopen selects the completed new
fork and removes that canonical inclusion/slot.

A body-corruption regression keeps the header and snapshot intact while changing
a signed-body byte. A damaged side observation disappears on rebuild without
affecting the selected chain; damaging a canonical body then prevents open.
An independent decoder regression rejects an impossible u32 transaction count.
The focused chain suite passed 14 tests and the new API case passed on Windows.

## Provenance and reproduction

Sources were committed before complete release validation. Subsequent edits are
documentation only. Reproduce using Rust 1.100.1 and locked dependencies:

```sh
cargo fmt --all --check
rustfmt --check --edition 2021 crates/aegis-network/tests/support/retry_fixture.rs
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --locked -p aegis-chain
cargo test --release --locked -p aegis-network --test cluster canonical_receipts_follow_reorgs_conflicts_and_restart
cargo test --release --workspace --locked --no-fail-fast
python -m unittest discover -s scripts -p 'test_network*.py'
```

Windows targets x86-64 MSVC on an Intel Core i5-9400F with six cores and
approximately 32 GiB RAM. Linux targets ARM64 GNU on a Raspberry Pi 4 Model B
Rev 1.5 with four cores and approximately 8 GB RAM. Linux compilation/tests use
`rust:1.100.1-bookworm`, one job/CPU and warm named caches. A private supervisor
stops only the builder if host available memory falls below 1 GiB; Docker kernel
memory-limit enforcement is not claimed. Windows checks run outside the
filesystem/socket sandbox. Both hosts retain ordinary background work.

Normal binaries are copied and checksummed before test-feature builds on each
platform. The Linux runtime image wraps the normal binary using the canonical
Debian Bookworm runtime stage and verifies its in-image checksum. Revision
metadata is operator supplied, not cryptographic attestation or a claim of
bit-reproducible builds. Raw homes, commands and credentials remain private.

Normal artifact SHA-256:

| Target | Artifact | SHA-256 |
|---|---|---|
| Windows x86-64 | Node | `fcf16af147865f59123d0ec88261770a681ed09380bad7e9927005f1429cddec` |
| Windows x86-64 | Fixture helper | `9aa009b59df7752a5d17fde6c8f3af0989b1527ec6cdd46942815e0f1c8e8c5a` |
| Linux ARM64 | Node | `fd66487de38fa00060b6b6fafb90060778ae3339b8706bfc57067fb096f32447` |
| Linux ARM64 | Fixture helper | `87c6e96ed28abb335cf50023edeb49563a4c55b45cd0309b93ea5ff9d0a18e79` |

## Complete release results and deployment

Both Windows x86-64 and Linux ARM64 passed the complete locked release workspace
suite: **98 Rust tests per platform, zero failed, ignored or filtered**. All four
Python workload-driver checks passed on each platform. Windows workspace and
shared-fixture formatting and strict workspace/all-target Clippy passed.

The full runs include the new receipt cases, existing 112 Windows/144 Linux
filesystem fault cases, 2,000-block synchronization, live peer reconnect/reorg,
five-process synchronization/reorganization/restart, and signature/recovery
regressions. No new fault-selection control is available in ordinary builds.

After both complete suites passed, the laboratory Pi was upgraded from verified
`f5f8018` to the normal `babcef1` artifact. The previous image, source/configuration
and a checksummed consistent archive of the stopped home remain private for
rollback. Only the intended node restarted; no genesis reset, identity rotation,
data rollback or live fault injection occurred.

Old and new binaries opened the stopped home read-only and produced identical
chain-status output at height **8,475**. The deployment preserved its existing
home and UID override. Compose bytes and hashes of genesis, transport identity,
RPC token, seeds, pins and vault material matched after replacement. The new node
reported the expected full revision, `storage_ready=true`, one peer, `synced=true`,
height **8,495**, zero invalid blocks and zero peer violations. Independent
status/health checks subsequently observed height **8,496**, still ready/synced.
Counters describe the replacement process, not a proof about all history.

Read-only live smoke checks exercised unknown exact-transaction and unknown
subject/maximum-u64 nonce lookups, including checkpoint shape and explicit
unestablished finality. Positive canonical/conflict histories ran only in
disposable tests. No test transaction was submitted to the live chain.

Runtime image ID:
`sha256:6b0c83c9c5d0f4069e13146eba235cee4d5bee2ebe4218d24fe272576c528be2`.
Its in-image binary checksum matches the normal Linux artifact above. The rollout
would leave the node stopped upon observing unavailable storage; that condition
did not occur. Rollback was prepared and not needed. Sync and block progress do
not establish global agreement or finality.

## Limits and next work

These are checkpoint-scoped observations from a trusted local node, not Merkle
proofs, finality or globally complete knowledge. Side observation does not imply
prior canonical inclusion. Unknown does not prove rejection; nonce advancement
alone does not identify a transaction. Compare checkpoint tips when combining
requests, and preserve the original signed bytes after uncertain responses.

Index memory/startup work grows with retained transaction observations. These
finite regressions do not measure large-history index costs, every possible
reorganization, hostile-disk/concurrent-writer behavior or power-loss durability.
Reorganizations are ingested through the ordinary chain API; the new API case
reads the resulting node views after restart, rather than injecting reorgs through
HTTP. Existing network/process regressions separately exercise live peer reorgs.

Next work should review durable pool admission: accepted submission currently
means local pending admission, and pool-store errors are not an acknowledgement
of durable persistence. Durable admission, transactional pool updates, broader
read/metadata faults, pruning/proof APIs and resource limits need separate work.
