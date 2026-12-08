# Uncertain chain commits and original-transaction retry validation

Started 2026-12-08, America/New_York. Self-run laboratory evidence using
disposable homes. This is not an independent audit or power-loss experiment.

## Problem and resulting behavior

Implementation `f5f8018ab79827a3dc5f329b9cef47fbcf903012`, based on `85225f0`,
addresses chain/node handling after a failed save. Code inspection found that
ingestion advanced cached canonical state before persistence completed and that
peer ingestion counted local storage errors as invalid blocks.

A failed save now restores cached canonical IDs, work and complete ledger state
together and latches storage unavailable. The candidate cache record is removed
or restored. The error includes the candidate block ID and reports an uncertain
outcome: disk can select an older or newer checkpoint. Further mining/ingestion
is refused until a new chain object reopens and validates disk. Cached library
getters describe the last acknowledged in-memory checkpoint while faulted.

The node stops mining and pauses peer activity. Valid requests to health,
account/block reads, transaction submission, mining and administrative resume get
HTTP 503 while storage is unavailable. Status/metrics remain available with
`storage_ready=false`, `synced=false`, `sync_state=storage_fault` and sync code 3.
The cached checkpoint and pending count are diagnostic views, not confirmation
or an authoritative statement of the possibly newer on-disk result.

## Restart stall reproduced

The focused honest-peer regression initially failed after restart: the node had
one peer, height 0, `storage_ready=true`, and `sync_state=catching_up`, but did not
request a complete block/snapshot left by the earlier failed tip save. The old
sync path treated its known body as sufficient and skipped it. The 30-second
deadline was retained, not increased; raw failure evidence remains private.

Sync now explicitly fetches a known candidate that could improve the selected
tip. Ingestion executes and checks that block again before adoption. Opening
storage still never automatically selects a heavier side record. Canonical and
lighter known records remain cheap duplicates; mere presence is not trusted as
adoption. The repaired focused peer regression passed.

See [ADR 0018](../adr/0018-uncertain-chain-commits.md) for the contract. The earlier
[filesystem matrix](PERSISTENCE_IO_FAULT_VALIDATION.md) remains the underlying
operation-boundary evidence; this milestone adds lifecycle/composition tests.

## Chain tests

One genuine ML-DSA-65 plus SLH-DSA-SHAKE-192s transfer is reused unchanged across
four isolated save-boundary cases:

| Injected return error | Selected checkpoint on reopen |
|---|---|
| Before block/snapshot writes | Previous checkpoint |
| After block file publication only | Previous checkpoint |
| After block and snapshot publication, before tip save | Previous checkpoint |
| After real tip save completes | New checkpoint |

Each case compares complete cached state encoding, cached tip/work, absence
of the unacknowledged candidate from the active cache, and refusal of further
ingest/mining. A fresh open validates the selected disk state. Before tip
publication, explicit re-ingestion applies the original transfer once; after tip
publication it is already present. Subsequent original-byte transaction and
block retries are rejected without changing state or faulting healthy storage.
Balances, sender nonce, exact canonical transaction bytes, and another reopen
are checked. A separate uncertain-reorganization case verifies cached IDs,
work and state roll back together while reopen selects the completed new fork.

The callback seam is private. Production always calls the real save sequence;
error callbacks are confined to unit tests, with no runtime flag/environment
control or public selectable backend. The post-save callback reports an injected
error after real persistence succeeds, modeling a lost acknowledgement rather
than claiming an OS flush was observed failing in that case.

## Node and HTTP composition tests

The ordinary run loop receives genuine signed transfers in a disposable home.
A directory blocks temporary-tip creation after block/snapshot writes. Mining
must return 503 with an uncertain-result error; cached height/state/tip remain
the previous checkpoint. Health, account/block reads, transaction submission,
mining and resume all exercise their unavailable response. Metrics report zero
storage readiness. Removing the obstruction does not clear the latch.

After stopping and reopening the node, the pending copy remains queued. Posting
the identical bytes returns the existing duplicate 422; mining explicitly
revalidates the complete uncommitted block and applies that copy once. A second
pending transaction is then committed through the ordinary chain API while the
node is stopped, deliberately leaving its pool file stale to model a completed
block whose acknowledgement was not received. Restart drops the now-spent
pending copy. Both original transfers are rejected on repeated submission; a
further empty block leaves sender balance 998/nonce 2 and recipient balance 2.

This node test composes a real pre-tip filesystem failure and a completed-block
acknowledgement-loss fixture; it does not inject a post-tip syscall error inside
the HTTP process. The chain test covers that post-tip error boundary separately.
Trusted structural genesis fixtures isolate lifecycle behavior; all transfer
witnesses use real keys and ordinary verification, with no family bypass.

A separate two-node regression blocks the receiving node's tip write. The honest
sender is not blamed: invalid-block and peer-violation counters stay zero while
the receiver reports storage fault and isolates. Repair/restart then refetches,
revalidates and adopts the stored but uncommitted block from the same pinned peer.

## Provenance and reproduction

```sh
cargo test --release --locked -p aegis-chain
cargo test --release --locked -p aegis-network --test cluster
cargo test --release --workspace --locked --no-fail-fast
```

Sources were committed before release validation; subsequent edits are
documentation only. Builds use Rust 1.100.1 (`20ddd0171`, LLVM 23.1.5), locked
dependencies and optimized release profiles. Windows targets x86-64 MSVC on an
Intel Core i5-9400F, six cores and approximately 32 GiB RAM. Linux targets ARM64
GNU on a Raspberry Pi 4 Model B Rev 1.5, four cores and approximately 8 GB RAM.
The hosts retain ordinary desktop/laboratory background work.

Windows checks run outside the filesystem/socket sandbox. Linux builds/tests use
`rust:1.100.1-bookworm`, one compiler job/CPU and warm named caches. A private
supervisor stops only the builder below 1 GiB host available memory; no Docker
memory enforcement is claimed. Normal Linux binaries are copied before
test-feature builds; Windows normal binaries are rebuilt after tests. Raw
commands, identities, homes and logs stay private.

## Recorded release results

Windows passed the complete **94-test** locked release workspace suite, with zero
failed, ignored or filtered tests. All four Python checks, workspace/shared-fixture
formatting and strict workspace/all-target Clippy passed. The focused chain
target passed 11 tests. The focused HTTP retry case passed; the repaired peer
restart case passed without increasing the original deadline. The earlier
failed restart attempt is retained above and in private diagnostics.

Linux also passed the complete **94-test** locked release workspace suite with
zero failed, ignored or filtered tests, and all four Python checks passed on the
host. Both full runs include the new chain and node lifecycle cases, existing
112/144 platform-specific storage fault matrices, 2,000-block synchronization,
five-process reconnect/reorganization/restart and signature/recovery regressions.

Normal artifact SHA-256:

| Target | Artifact | SHA-256 |
|---|---|---|
| Windows x86-64 | Node | `96589483a843838ce7f31dba541c19f382131ef8e316c7520bf7bf2592888900` |
| Windows x86-64 | Fixture helper | `9228b75c10800d98f752af547e1129d6c2a8c607837b56dc4dea79bb2fb28219` |
| Linux ARM64 | Node | `adbc65ae4ab3b805685cf31ca778c8080db050ad2e95e3378bb5ca64cf0d44c5` |
| Linux ARM64 | Fixture helper | `5e10884f0e6e7c3d28a3c17574fb927177696324f08ee583a20be423459ed315` |

The staged Pi runtime image uses the canonical Debian Bookworm runtime stage
around the checksummed normal Linux binary. The in-image checksum matches that
artifact. Revision metadata is operator supplied, not cryptographic attestation
or a claim of bit-reproducible builds.

## Controlled live-node upgrade

After both complete suites passed, the laboratory Pi was upgraded from the
verified `52a3a2d` image to the tested `f5f8018` artifact. The previous image,
old source/configuration and a checksummed consistent archive of the stopped
home remain available privately for rollback. Only the intended node restarted.
No genesis reset, identity rotation or ledger rollback was performed.

The old and new binaries opened the stopped home read-only and produced identical
chain-status output at height **6,783**. The replacement used the same home and
UID 1000 override. Compose bytes and hashes of genesis, transport identity,
RPC token, seeds, pins and vault material matched. Post-start verification
observed the expected full revision, `storage_ready=true`, one peer,
`synced=true`, height **6,795**, zero invalid blocks and zero peer violations.
An independent subsequent status check observed height **6,797**, still synced
with zero peer/protocol violations. Counters belong to the new process.

Runtime image ID:
`sha256:085824e07641b2314df53d0db27a2c44dabce3d103edd2c82430a2974fcab743`.
Its in-image binary checksum matches the normal Linux artifact above. The rollout
would leave the node stopped if it observed unavailable storage, rather than
masking the new quarantine behavior by automatically restarting an older image.
That condition did not occur; rollback was prepared but not needed. Fault tests
ran only on disposable homes, and no power cut was performed on the live chain.
Peer sync/progress do not establish global agreement or finality.

## Scope and next work

HTTP 200 transaction admission remains pending admission, not confirmation or a
durable-queue guarantee. Duplicate and spent-nonce HTTP 422 responses remain;
neither 422 nor nonce advancement alone proves that this particular transaction
confirmed. Header availability also is not proof of canonical inclusion. Keep
the original signed bytes after an uncertain result; do not advance the nonce
and create a replacement transfer merely to force acceptance.

These finite tests establish the selected restart/retry cases, not automatic
recovery, a transaction-receipt API, all competing-nonce/reorganization histories,
every pool/filesystem failure, hostile-disk security, concurrent writers, or
physical power-loss durability. Next work should add canonical transaction
receipt/conflict lookup across reorgs, and separately review durable pool
admission and broader read/metadata fault coverage.
