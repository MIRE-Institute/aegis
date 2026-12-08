# ADR 0017 — Persistence syscall boundary and recovery-safe retries

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-08

## Problem

The store reopens the first decodable candidate in primary, temporary, backup
order. Previously, reopening a temporary candidate did not protect it before a
retry truncated that same file. An injected partial retry write reproduced a
rollback to an older backup. A corrupt primary could also replace a valid backup
during a later failed attempt.

## Decision

A private filesystem interface covers payload creation, writes, file sync,
publication-handle opening, rename and Unix directory sync. Normal builds always
select the real OS implementation. Fault implementations are confined to unit
tests; there are no runtime flags, environment controls or public backend API.
Windows write-through creation, writable flush handles, and explicit unsupported
directory-sync behavior remain intact. Unix directory barriers remain intact.

Before reusing the normal temporary name, a commit checks the primary candidate.
If primary is invalid or missing, it copies the candidate that `open` would select
through `state.bin.repair`, flushes it, and publishes it under the primary name.
The original temporary/backup candidate remains intact throughout repair. Only
after repair succeeds may the normal commit truncate temporary storage or rotate
primary into backup. A retry therefore preserves the recovered state as a
fallback if the new operation fails.

`open` remains read-only and candidate precedence is unchanged. Repair staging is
never a recovery candidate. Existing candidate files with no decodable state
cause commits to refuse recovery; initialization refuses existing primary,
temporary or backup candidates before replacing genesis. The serialized format
and consensus rules are unchanged. The normal healthy path adds a primary
read/decode before the existing write/flush/rename sequence.

## Failure contract and evidence

Each fallible operation propagates its error without executing subsequent
operations. An error is not a promise that publication did not occur: tests also
perform an operation and then report an injected error. After backup rotation,
the fully encoded temporary state may already be chosen on reopen. Callers must
reopen and inspect the selected state before deciding how to retry a higher-level
operation; a retry of the same encoded state is tested separately from replaying
a transaction against a changed ledger.

The matrix covers healthy primary, temporary fallback, backup fallback with
corrupt primary, and backup fallback with missing primary. Every traced syscall
gets before/after failures; each payload write also gets a partial-prefix failure.
Tests check complete recovered state bytes and tip metadata, exact stopping
position, a clean retry, another commit, and its backup. Atomic blob publication
uses the same boundary and gets its own old/new byte and retry checks.

This is a single-writer, userspace fault model using real disposable files.
It does not emulate device caches, torn sectors, all possible read/metadata
failures, concurrent writers, hostile disk contents or actual power loss.
Chain-level handling of uncertain commit results requires separate validation.
