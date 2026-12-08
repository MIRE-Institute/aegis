# ADR 0018 — Uncertain chain commits and original-transaction retries

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-08

## Problem

Chain ingestion changed the canonical in-memory state before saving block,
snapshot and tip files. A failed save could therefore expose an unacknowledged
tip while disk selected an older checkpoint. Peer ingestion also treated a local
storage error as an invalid block. After restart, synchronization skipped complete
block/snapshot files left by a failed tip save because the body was already known.
A regression reproduced that restart stall without increasing its deadline.

## Decision

Any failed chain save restores the previous in-memory tip IDs, work and complete
state together, removes/restores the candidate record, and latches storage
unavailable. The error identifies the block and says the persistence outcome is
uncertain. Disk may have an older or newer checkpoint. Further mining/ingestion
is refused; a new `Chain::open` must validate the selected disk checkpoint.
Cached getters on a faulted chain describe the previous acknowledged in-memory
checkpoint and must not be used as an authoritative view of disk.

The node stops mining, pauses dialing and sessions, and reports local storage
failure without penalizing the peer. `/health`, `/account/...`, `/block/...`,
`/tx`, `/admin/mine` and `/admin/resume` return HTTP 503 for valid requests while
storage is unavailable. Authentication, input validation and rate limits still
apply. `/status` stays available with `storage_ready=false`, `synced=false` and
`sync_state=storage_fault`; its cached checkpoint fields are explicitly stale.
Metrics add `aegis_storage_ready` and sync-state code 3. Removing an obstruction
or clearing administrative pause does not clear the fault; fix the cause and
restart the node to reopen/validate storage and reconcile the pending pool.

Opening disk never automatically adopts a heavier uncommitted side record. A
known record that could improve the selected tip is eligible for explicit
refetch/re-ingestion, with ordinary block/transaction execution and commitment
checks before adoption. Canonical and lighter known records remain cheap
duplicates. This permits retry of a complete block left before a failed tip save
without trusting its mere presence on disk.

## Transaction retry contract

Update: [ADR 0020](0020-durable-pending-admission.md) subsequently adds flushed
pending admission. The original paragraph below describes this milestone's
earlier contract; original-byte retry and receipt requirements still apply.

An accepted `/tx` response is pending admission, not confirmation or a promise of
durable queue storage. Preserve the original intent and signed bytes after an
uncertain mining result. After a verified restart, an uncommitted pending copy
can be mined once; a copy already in the selected canonical chain is discarded
from the stale pool and rejected by nonce on resubmission. Existing duplicate
and spent-nonce HTTP 422 behavior is retained. Do not interpret 422 alone as a
receipt, or nonce advancement alone as proof that this particular transaction
confirmed. Do not advance the nonce and create a replacement transfer merely
to force acceptance after an uncertain response.

## Evidence and limits

Private chain tests model failure before blobs, after block publication, after
snapshot publication and after tip publication, plus an uncertain reorganization.
They use genuine dual-family transfer signatures and compare complete state,
canonical IDs, work, exact transaction bytes, balances and nonce after restart
and repeated original-byte retries. The save callback seam is private; normal
builds always use real persistence, with no fault-selection flag or environment.

HTTP regressions force actual failed file creation in disposable homes, exercise
503/readiness/pause gates and original-byte mining after restart, and reconcile
a deliberately stale pool after an unacknowledged completed block. A separate
peer regression checks no invalid-block/peer-violation count and successful
refetch after repair/restart. These composition tests do not inject every syscall
through HTTP, promise automatic recovery, establish a receipt API, cover every
competing-transaction/reorganization history, or prove power-loss durability.
