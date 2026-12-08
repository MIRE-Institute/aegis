# ADR 0019 — Canonical transaction receipts and nonce conflicts

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-08

## Decision

Add public, rate-limited `GET /tx/{id}` and
`GET /account/{subject}/nonce/{nonce}` to both RPC routers. IDs use the existing
192-character hexadecimal HashPair representation. Nonces are unsigned u64
decimal without signs or leading zeros, except `0`. Malformed inputs return 400;
valid lookups return 200 even when unknown. Unavailable storage returns 503.

The transaction ID commits the complete canonical signed transaction bytes in
the WITNESS domain. The intent ID commits its canonical intent bytes in the
INTENT domain. This distinguishes a byte-identical retry, another valid witness
for the same intent, and a different intent competing for the same subject/nonce.
Coinbase is excluded from transaction receipts and nonce-slot lookup.

Every response contains one checkpoint: network ID, genesis commitment, height,
tip, cumulative work and state root. Chain and pool are read under the existing
chain-then-pool lock order. An inclusion contains exact transaction identity,
block ID, block height, zero-based **user** transaction position, canonical flag
and confirmations at that checkpoint. Confirmations count the containing block;
noncanonical observations have zero confirmations. These are local observations,
not Merkle proofs. Every response explicitly says `finality: not_established`.

Transaction status has this precedence:

| Status | Meaning at the returned checkpoint |
|---|---|
| `canonical` | This exact signed transaction is in the selected chain. |
| `conflicted` | Another exact transaction occupies its canonical subject/nonce slot. |
| `pending` | This exact transaction is currently in the local pool. |
| `not_canonical` | Seen in a stored block, currently outside the selected chain. |
| `unknown` | Neither a stored observation nor a pending entry is available. |

`identity` is null for unknown IDs. `canonical` is the exact canonical inclusion
or null. `conflict` identifies the canonical spender and distinguishes
`same_intent_different_witness` from `different_intent`. The separate `pending`
boolean describes exact local pool membership. `observed` contains at most eight
stored inclusions ordered by descending (height, block ID), with `observed_total`
and `observed_truncated`; it need not contain the separately returned canonical
inclusion. A stored observation does not mean that block was ever canonical.

Nonce-slot responses return subject, nonce, account existence, canonical spender
or null, and pending candidate or null. This also lets callers compare exact and
intent IDs when their original witness ID is unknown locally. Absence does not
prove rejection or that the slot is safe to reuse. Account nonce advancement
alone still does not identify a particular transaction.

## Index lifecycle

Indexes are derived in memory from bounded block bodies and admitted pool
entries; there is no storage-format change. Each loaded block body must decode
and reproduce the header's transaction root before indexing. An unusable
canonical record makes open fail closed; unusable side records are skipped.
The existing local-snapshot trust model remains: reopen does not replay every
signature or establish authentication against an operator who can rewrite disk.

Canonical receipt/nonce indexes switch only after a successful chain save, using
the removed/added suffix. A failed save preserves the previous indexes and cached
checkpoint and gates reads until reopen validates the selected disk checkpoint.
Complete uncommitted records can be observed without being canonical. Startup
rebuilds canonical indexes from the selected tip, never from maximum block height.
Pool identity/slot indexes follow admission, removal, revalidation and reload.

Lookups use ordered maps plus at most eight observations; no request scans block
bodies or hashes the whole ledger state. Index memory and startup work grow with
retained blocks and transaction observations. Pruning, persistent indexes,
large-history resource measurements and proof APIs remain separate work.

## Client contract and limits

Update: [ADR 0020](0020-durable-pending-admission.md) subsequently adds flushed
pending admission. The lookup itself is still a current local observation, and
does not prove that a particular client previously received an acknowledgement.
The paragraph below records the contract at this receipt milestone.

Keep original signed bytes after an uncertain response. Reopen/verify storage,
query exact ID and subject/nonce at a checkpoint, and handle reorganizations.
Compare checkpoint tips before combining separate requests. These endpoints
do not promise finality, globally complete knowledge, durable pool admission,
automatic rebroadcast or a safe replacement policy. HTTP 422 alone remains
insufficient evidence of confirmation. Current easy-target testnet confirmations
do not establish economic settlement security.
