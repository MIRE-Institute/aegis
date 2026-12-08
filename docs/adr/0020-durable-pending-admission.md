# ADR 0020 — Durable pending admission and uncertain queue commits

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-08

## Decision

An HTTP 200 `accepted <transaction-id>` now follows validation **and** flushed,
atomic publication of the updated local queue. Peer admission follows the same
path before inventory gossip. Offline CLI pending admission shares validation,
quotas and persistence. The home has one writer: stop the node before using a
CLI command that mutates its home. Concurrent processes/writers are unsupported.

Admission holds the established chain-then-pool lock order through validation,
snapshot publication and index updates. Other requests/inventory cannot observe
the tentative candidate. On a save error, the candidate is removed from active
memory, including byte/account counts and identity/nonce indexes. The queue is
quarantined; the result is **uncertain**, because a publication may already have
completed before the error. The candidate is not acknowledged or gossiped.

Admission replays the entire candidate queue in the same subject/nonce order
used by restart and mining, without skipping failed predecessors. A dependency
that cannot execute in that order is rejected before persistence. For example,
an unfunded receiver sorting before its pending funder must wait for canonical
funding before queuing an outgoing transfer. Existing acknowledgements cannot
be displaced by accepting a candidate that makes the queue unreplayable at the
same checkpoint. This does not implement a topological dependency scheduler.

The node stops mining and peer activity, reports `storage_ready=false` and
`sync_state=storage_fault`, and returns 503 for valid storage-dependent requests.
Status/metrics remain diagnostic. Administrative resume or removing an obstruction
does not clear the latch. Local pool failures do not increment invalid-transaction,
invalid-block or peer-violation counters. The chain library can remain healthy
when only queue persistence failed; node readiness covers both stores.

After successful chain publication, queue reconciliation may also fail. Keep the
new canonical chain and the reconciled active queue, quarantine and return 503;
do not roll back the chain or reinterpret the block as invalid. Restart validates
the selected chain, discards now-spent/invalid pending entries and republishes the
reconciled queue before binding listeners. This handles stale queue files without
applying a transaction twice. A queue snapshot is not a transaction with the
chain-tip file, and orphan re-admission remains best effort.

## Snapshot format and publication

`pool.bin` uses `AEGISPOOL001`, a little-endian u64 payload length, complete
length-prefixed transaction frames and a SHA-384 checksum of header plus payload.
This checksum detects corruption; it is not a consensus ID, signature or proof.
The payload is at most 128 MiB, including four-byte frame prefixes, and at most
16,384 entries. Each transaction remains within the protocol's size bound. The
pool retains its 32-per-account quota and does not allow replace-by-fee.

`pool.bin.tmp` is flushed before replacing the primary. The existing platform
filesystem boundary then flushes the published file and, on Unix, the parent
directory around publication. There is no interval in which a normal update
truncates or removes the acknowledged primary. Unchanged reconciled queues skip
rewrites; a new admission always changes the snapshot. Staging is never adopted
as an independent queue: a valid primary wins, corrupt primary fails closed, and
staging without primary requires inspection. Open itself is read-only.

Windows uses write-through payload creation and file flushes. Its directory
flush and write-through rename are not promised. All claims stop at successful
OS calls; neither these tests nor process termination establish power-loss
durability or a drive-cache guarantee. See the existing storage contract.

## Migration and restart

Legacy unchecksummed frame files are read completely; a malformed/truncated
frame fails the load rather than accepting a prefix. Entries are sorted by
subject/nonce before ordinary ledger revalidation, so hash order cannot discard
a valid contiguous sequence. Startup publishes the normalized versioned snapshot
before listening. Load errors preserve active memory, latch queue unavailability,
and cannot be ignored to overwrite the source through the pool API.

Legacy compatibility has limits: a complete legacy prefix has no length/checksum
to prove that later frames once existed. Empty/missing files can also represent
a never-created or empty legacy queue; complete deletion/erasure cannot be
distinguished from those cases. This is not hostile-disk or arbitrary metadata-loss
detection. The new writer never deliberately truncates the primary in place.

Older binaries cannot read the new envelope. Preserve the consistent home and
use a queue-aware binary for recovery. Never automatically downgrade a nonempty
versioned queue or restore an older queue snapshot after new acknowledgements;
doing so could discard accepted transactions. The deployment rollback guard
must leave the node stopped when safe queue compatibility is not established.

## Client contract and costs

Keep original signed bytes after connection loss or 503. Repair the cause, reopen
and verify readiness, then query exact receipt and subject/nonce at a checkpoint.
An unacknowledged candidate can appear pending after restart. Duplicate/spent
422 responses retain their meaning; neither proves canonical inclusion alone.
Acceptance promises local OS-flushed admission at that moment, not indefinite
retention: canonical inclusion, conflicts, expiry and later state changes can
remove pending entries. It promises no finality, peer replication or mining date.

Every changed queue is fully re-encoded, checksummed and flushed under the pool
lock. This favors reviewable failure semantics over large-pool throughput.
Persistent journals, asynchronous group commits, large-queue latency/resources,
read/metadata fault expansion and physical power-loss experiments remain future
work. No protocol fees, issuance or consensus authorization rules change.
