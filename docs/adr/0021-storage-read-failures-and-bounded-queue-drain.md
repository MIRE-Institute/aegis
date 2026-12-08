# ADR 0021 — Storage read failures and bounded queue draining

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-08

## Problem

Some checkpoint reads treated any I/O failure as a missing or unusable candidate
and continued to an older file. Recovery repair also discarded read errors, and
existence predicates could hide metadata errors. An unavailable newer checkpoint
must not silently become an older usable checkpoint or an empty blob inventory.

The queue can hold more bytes than one block. Selecting its entire contents can
produce an oversized block instead of making mining progress. Reload and
revalidation also repeatedly verified the growing prefix while rebuilding it.

## Read and metadata decision

Extend the private filesystem boundary to open-for-read, regular-file metadata,
reading, path existence and directory enumeration. Production always uses real
OS operations; there is no runtime switch or public selectable fault backend.
Only a confirmed NotFound means absence. All other returned I/O errors propagate.
Partial bytes followed by an error are not a complete candidate.

Checkpoint fallback remains allowed for confirmed missing files or successfully
read but undecodable/torn candidates. A returned open/metadata/read error stops
selection immediately; it cannot select an older backup. Recovery protection
applies the same rule before staging repair or reusing temporary state. Metadata
errors after payload flush also abort before rotating the primary, preserving
the prior selected checkpoint. Creation checks must propagate metadata errors
before overwriting genesis/state material.

Optional blob reads distinguish confirmed absence from I/O failure. Enumeration
errors propagate, as does disappearance of a listed file before it is read;
neither becomes a successful empty or incomplete inventory. Pending snapshots
retain their bounded reads, primary preference, strict envelope/checksum and
staging refusal. Read/metadata errors still latch pool unavailability in its
caller. Existing chain-save quarantine and restart requirements apply unchanged.

These are operation-level returned-error guarantees. Directory enumeration
aggregates its internal entry/type calls; the finite matrix does not inject
every internal kernel call, simulate lying NotFound results, authenticate disk,
cover concurrent writers or prove power-loss durability. Read-only open preserves
file contents and names, not filesystem access timestamps. Initialization may
create its empty directories before detecting an existing recovery candidate.

## Block and queue decision

Derive the user-transaction budget from the exact current header, coinbase frame
and count encoding. Node and offline CLI selection account for every transaction's
four-byte length prefix. Entries that cannot fit are retained, not applied to the
selection cursor or evicted. Later entries still undergo ordinary nonce and
signature checks. Subsequent blocks can drain the remaining valid suffix.
An explicit CLI extra transaction that cannot fit must be retried after draining
pending work; no oversized block is accepted and no protocol byte limit changes.

Restart/revalidation sort once and apply each candidate once to the verified
prefix state. This is equivalent to repeated full-prefix admission when input is
sorted: the prefix is already valid at the same checkpoint, and each next entry
is appended after it. Invalid witnesses, duplicates, conflicts, stale nonces,
quotas and byte bounds still reject entries through ordinary checks. Metadata
is inserted only after successful ledger application. Admission of a new live
candidate still validates the entire ordered queue before its durable snapshot.
No signature cache or verification bypass is introduced.

## Measurement contract

The owned-process queue workload uses eight independently funded accounts,
256 simultaneously queued transfers, an abrupt restart after acknowledgement,
multi-block drain, 64 further transfers paced over ten minutes and fresh-node
catch-up. It verifies all 320 exact canonical receipts on all three final nodes.
One pre-generated real-signed input set can be shared between architectures;
record generator provenance and hashes separately from the measured node build.

Report admission samples by prior occupancy, restart/drain latency, CPU/RSS,
logical file lengths, process-reported I/O and peer bytes. Process I/O counters
include non-queue traffic and differ between operating systems; they are not
physical device writes, durability proof or wear measurements. Marker status
and file samples are separate observations; only quiescent checks assert equality.
Signing is outside timed admission. Predefined wall/CPU/RSS/disk-space budgets
stop only owned measurement processes; checks are polled, not kernel enforcement.

This is a bounded laboratory profile, far below the global 128-MiB queue limit.
It does not establish near-capacity throughput, multi-hour stability or WAN
fairness. Consider journal/group-commit designs from measurements, while retaining
the acknowledgement and uncertainty contract in ADR 0020.
