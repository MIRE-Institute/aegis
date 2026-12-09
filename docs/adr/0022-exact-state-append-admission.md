# ADR 0022: Exact-state reuse for appending pending transactions

Status: Accepted for bounded laboratory validation, 2026-12-09.

## Problem

The [queue measurements](../research/QUEUE_LOAD_AND_READ_METADATA_VALIDATION.md)
show that repeated complete-queue verification makes new admission increasingly
expensive. Flushed full snapshots also amplify writes. These are separate costs;
this decision addresses verification reuse without changing persistence.

## Decision

Keep one process-local validated prefix: a complete base `LedgerState`, the
result of advancing that base one block and ordinarily applying the sorted
pending queue, and its final `(subject, nonce)` key. Reuse the result only when
the supplied base is exactly equal in every field and the candidate's key is
strictly greater than that final key. Apply the new candidate through the
ordinary ledger authorization boundary, including both required signature
families, expiry, policy, nonce, balance and effect checks. Quotas, duplicates
and pending indexes retain their existing checks.

An earlier insertion or any unequal base executes the original complete
candidate replay. Equality includes network, genesis, height, account balances,
nonces, policies, recovery state, fees, immature credits and block bookkeeping.
It is not a height-only, pointer, transaction-ID or probabilistic hash key.
Equal complete ledger values can share a result even if their histories differ:
transaction application depends on that ledger value, not a hidden chain tip.

Only successful complete validation installs a new prefix. Private insertion
and removal invalidate the old prefix; reload/revalidation construct a fresh
one from ordinary applications. Returned read/write failures clear it and keep
the existing restart-only storage quarantine. Rejected candidates cannot replace
the current prefix. No cursor or verification result is persisted or accepted
from a peer. Consensus, mining selection and block validation still perform
their ordinary authorization checks.

This retains two ledger snapshots, not one state per transaction. Equality and
cloning still scale with ledger size, so the optimization is not constant cost
for large account histories. It benefits strict appends; interleaved accounts
usually need complete replay. Resource measurements must include those limits.

## Durability and measurement

Acknowledgement and gossip still follow the existing flushed complete pending
snapshot. Save failures remove the tentative in-memory entry, invalidate reuse
and quarantine storage. There is no journal, group acknowledgement or changed
queue/ledger format, and the previous binary can read the resulting queue.

Differential tests force complete replay in a reference pool and compare
results, membership and indexes against reuse. Genuine witnesses independently
exercise invalid ML-DSA and SLH-DSA candidates on the append path. Tests cover
same-height changed balances/nonces, changed height, earlier dependent insertion,
removal, reload/revalidation and uncertain persistence. This finite evidence is
not independent review or a proof over every ledger transition.

The existing real-signed queue driver keeps rotated admission as its default.
An explicit account-order profile submits by subject then nonce to exercise
strict appends. Report the order and paced duration: a zero-duration diagnostic
must not be described as a ten-minute soak or compared as the same workload as
rotated traffic. Retain source/artifact provenance and polled resource budgets.
Reducing snapshot write amplification and validating larger ledger resources
remain separate work.
