# Durable pending admission validation

Started 2026-12-08, America/New_York. Self-run laboratory evidence using disposable
homes. This is not an independent audit or a power-loss experiment.

## Problem and resulting behavior

Implementation `36874fb0622cebcb76157ab614cee548b5b26d74`, based on `582cfb5`,
repairs admission that previously mutated memory, ignored a direct queue write's
error and could acknowledge/gossip before persistence succeeded. It also replaces
partial-frame salvage and hash-order reload that could drop a valid contiguous
nonce sequence. Offline pending CLI admission now shares pool validation/quotas
and the same durable writer; offline mining uses the shared snapshot format.

Review also found an admission/replay mismatch for cross-account dependencies.
A genuine signed regression returned HTTP 200 in the earlier implementation
where replay-safe admission requires 422: an unfunded receiver sorted before
its queued funder. The corrected path validates every entry of the candidate
queue in the order used by restart/mining, without skipping failed predecessors.
That candidate is rejected before persistence; earlier acknowledged bytes remain.
The repaired focused test passed. The complete results below refer to the final
revision above, including this repair; raw failure evidence remains private.

Successful RPC/peer admission now follows a flushed atomic snapshot. Tentative
membership and indexes remain behind the pool lock. Failed publication removes
the candidate from active memory, latches queue unavailability and stops node
activity without gossiping or blaming the peer. Disk can already contain the
candidate: the error is uncertain, requiring reopen and receipt lookup with the
original signed bytes. Administrative resume cannot clear the latch.

Pool cleanup can fail after a canonical block committed. The chain is retained,
the node returns 503 and pauses, and restart validates the chain and republishes
the revalidated queue before listening. Stale spent entries cannot cause a second
application. Queue and chain files are separate commits; orphan re-admission is
still best effort. Unchanged queues skip rewrites. Changed queues are fully
encoded, checksummed and flushed synchronously under the lock.

See [ADR 0020](../adr/0020-durable-pending-admission.md) for exact acknowledgement,
migration, format, single-writer, rollback and platform contracts. `storage_ready`
now reflects both chain and queue health; status remains diagnostic while faulted.
No consensus or monetary rule changes.

## Filesystem and crash cases

The new snapshot contains a version marker, complete payload length, frames and
SHA-384 checksum. The framed payload is bounded to 128 MiB and 16,384 entries;
per-transaction bounds and the 32-per-account quota remain. The independent
checksum is local corruption detection, not a consensus commitment or proof.

The existing private filesystem boundary runs the real snapshot publication
sequence with errors before and after every operation, including partial payload
writes, for both an existing acknowledged primary and first-file creation.
There are **26 Windows / 34 Unix returned-error cases**. Reopen sees the old or
new complete primary, preserving every earlier acknowledged entry; staging alone
fails closed. Valid-primary retries retain acknowledged contents. There is no
production runtime fault-selection flag or alternate backend.

Codec tests mutate every byte of one envelope, try every nonempty truncated
prefix, reject truncated legacy frames and enforce the entry-count bound before
unbounded list growth. Read-only selection tests retain primary/staging bytes,
prefer a valid primary and refuse corrupt primary despite complete staging.
Three disposable children are killed after successful snapshot publication;
every reopened queue contains the exact acknowledged payloads. The ready marker
synchronizes the kill; it is not an instrumented drive-cache acknowledgement.

Legacy migration is deliberately qualified: legacy files lack an authenticated
length/checksum, so a complete prefix or empty legacy file cannot prove that
later entries once existed. Complete erasure/deletion can resemble empty/new
legacy storage. The new writer does not truncate the primary in place, but this
does not claim arbitrary disk-loss detection, hostile-disk security or physical
power-loss durability. Windows lacks the Unix directory-sync guarantee.

## Signed admission, node and peer cases

All transfer witnesses use real ML-DSA-65 and SLH-DSA-SHAKE-192s signatures and
ordinary verification. Trusted structural genesis isolates lifecycle behavior;
there is no single-family bypass for the transfers.

- A private pool callback returns an error before publication or after the real
  save. Active exact membership, byte/account counts and identity/nonce indexes
  retain only the previous acknowledged transaction. Store/reload/admission stay
  unavailable on that object. Fresh reopen selects the complete old/new snapshot,
  and original-byte admission completes the contiguous queue when needed.
  Reversed legacy nonce frames migrate with both entries retained. Corrupt reload
  also preserves active contents and refuses a later overwrite.
- The RPC test accepts one transfer, obstructs staging for the next, checks 503,
  rollback of candidate membership, readiness/pause/receipt gates and persistence
  of the first acknowledgement. Removing the obstruction does not clear the
  latch. Restart recovers the first, then admits the second and survives another
  restart with both in nonce order.
- Mining then commits both transfers but cannot publish queue cleanup. The
  response is 503 while diagnostic height advances and invalid-block count stays
  zero. Restart discards the spent stale queue, exposes both exact canonical
  receipts with user positions 0/1 and rejects repeated submissions. Sender nonce
  is 2 and recipient balance is 2; neither transaction applies twice.
- An honest peer triggers a receiving node's obstructed queue admission, then
  after repair/restart triggers a queue-cleanup failure through a valid block.
  Both local faults pause the receiver without invalid-block or peer-violation
  counts. Reconnect/periodic inventory recovers pending bytes after the first
  repair; the second restart discards spent queue bytes and catches up normally.

The focused Windows storage suite passed 14 tests; the signed unit case and
three matching integration cases passed. Complete release runs below validate
the final committed source, including the subsequent parser cap and read latch.

## Provenance and reproduction

Sources were committed before complete release validation; subsequent changes
are documentation only. Rust 1.100.1 and locked dependencies are used:

```sh
cargo fmt --all --check
rustfmt --check --edition 2021 crates/aegis-network/tests/support/retry_fixture.rs
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --release --locked -p aegis-storage -- --nocapture
cargo test --release --locked -p aegis-network pending -- --nocapture
cargo test --release --workspace --locked --no-fail-fast
python -m unittest discover -s scripts -p 'test_network*.py'
```

Windows targets x86-64 MSVC on an Intel Core i5-9400F, six cores, approximately
32 GiB RAM. Linux targets ARM64 GNU on a Raspberry Pi 4 Model B Rev 1.5, four cores,
approximately 8 GB RAM. Linux builds/tests use `rust:1.100.1-bookworm`, one job/CPU
and warm named caches. A private supervisor stops only that builder below 1 GiB
host available memory; kernel-enforced Docker memory limits are not claimed.
Windows checks run outside the filesystem/socket sandbox. Both hosts retain
ordinary background work. Normal binaries are copied before test-feature builds.
Raw homes, credentials, host details and commands remain private.

Normal artifact SHA-256:

| Target | Artifact | SHA-256 |
|---|---|---|
| Windows x86-64 | Node | `3c85e97802c87baa8f3e01471d59c05feeb2e1a74171813b965e1eb9d996a5d7` |
| Windows x86-64 | Fixture helper | `56e321f60d8677036344b36b6103307540d2cdecefc080b915e2e3b6b2472468` |
| Linux ARM64 | Node | `65628d216100e60fd8e8ad2df69b17d90cbe65c09d52148f7b65885033935be2` |
| Linux ARM64 | Fixture helper | `0dd0ea325dfaa4affbc1f0445f5d408aca539d10ab3ea0d5d4fa739d8f7e9cf7` |

The staged Linux image uses the canonical Debian Bookworm runtime stage around
the normal artifact, with a matching in-image checksum. Revision metadata is
operator supplied, not cryptographic attestation or bit-reproducible-build proof.

## Complete release results and deployment

Windows x86-64 and Linux ARM64 each passed the complete locked release workspace
suite at the final source revision: **106 Rust tests, zero failed, ignored or
filtered**. Both platforms passed four Python workload-driver checks. Windows
workspace/shared-fixture formatting and strict workspace/all-target Clippy passed.

Both full runs include the ordering repair and genuine signed regression,
pre/post-publication admission errors, corrupt-read latch, reversed legacy frames,
RPC/peer queue faults, 26/34 new snapshot fault cases and three acknowledged-queue
child terminations. Existing chain fault matrices, 2,000-block sync, live peer
reconnect/reorg, five-process sync/reorg/restart and recovery/signature cases also
passed. Complete raw results and the earlier focused failure stay private.

After both complete suites passed, the laboratory Pi was upgraded from verified
`babcef1` to the final `36874fb` artifact. A checksummed consistent archive of the
stopped home, previous source/configuration and previous image remain private.
Only the live blockchain service restarted. No genesis reset, identity rotation,
ledger rollback, live fault injection or live test transaction was performed.

Old and new binaries opened the stopped home read-only and produced identical
chain-status output at height **8,781**. The replacement preserved its home and
UID override. Compose bytes and hashes of genesis, transport identity, RPC token,
seeds, pins and vault material matched after replacement. It reported the
expected full revision, `storage_ready=true`, one peer, `synced=true`, height
**8,802**, zero invalid blocks and zero peer violations. Independent status/health
checks confirmed the same ready, synchronized checkpoint; counters belong to the
replacement process, not a proof about all history.

Read-only receipt/nonce route probes passed. An independent Python reader
verified the migrated queue marker, little-endian length and SHA-384 checksum;
the payload was empty. Real admission/fault transactions stayed in disposable
test homes. The queue migration changed its file format, not ledger or identity
material.

Runtime image ID:
`sha256:0bf204468ace6e9a392b607bf6385aa44b47d671477cae379ff52b327c859416`.
Its binary checksum matches the normal Linux artifact above. The rollout guard
leaves the node stopped on storage fault or unsafe old-queue compatibility,
rather than discarding new acknowledgements by downgrading a nonempty envelope.
The compatibility function was checked with empty legacy, valid empty versioned,
nonempty versioned, truncated and nonempty legacy inputs. Rollback was prepared
but not needed; no older data was restored. Sync/progress do not establish finality.

## Limits and next work

Acknowledgement means local OS-flushed pending admission at that moment.
Canonical inclusion, conflict, expiry and state changes can remove pending
entries. It establishes no indefinite retention, finality, mining date or peer
replication. Receipt lookup after an uncertain response remains necessary.

These finite fault/restart cases do not establish physical power-loss durability,
every read/metadata error, concurrent-writer safety or rollback compatibility
with old binaries. Full-snapshot admission has no large-queue throughput claim.
Next work should measure queue latency/resources under larger sustained loads
and broaden read/metadata fault coverage before considering journal/group-commit
designs or authorized disposable device-level power-cut experiments.
