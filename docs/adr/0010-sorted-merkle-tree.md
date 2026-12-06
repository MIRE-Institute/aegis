# ADR 0010 — Sorted Merkle tree

**Status:** provisional, implemented  
**Date:** 2026-12-05

## Context

Account ids are 96-byte dual hashes. A sparse tree indexed by a truncated id would fight the rule that identifiers are not truncated, and a 768-deep path is unnecessary for the account counts this ledger stores. The tree has to commit to an ordered set, prove inclusion, and prove that a payload is absent by showing its neighbors.

## Decision

Leaves are hashed in the order the caller supplies. The leaf preimage is the index plus a length-prefixed payload, under domain `MERKLE_LEAF`. An odd trailing node is promoted unchanged. It is not duplicated. An internal node is `H(MERKLE_INTERNAL, left || right)`. The empty tree is `H(MERKLE_EMPTY, empty)`.

Inclusion proofs use that raw root. A second commitment, domain `MERKLE_COUNT`, binds the leaf count to the raw root. Transaction roots and the account root stored in the state body use the counted commitment. An absence proof is the left and/or right neighbor plus that neighbor's inclusion proof. The right edge requires `left.index + 1 == count`. The left edge requires `right.index == 0`. An empty tree is absent for every needle when the count is 0 and the raw root is the empty root.

The empty-root vector locked by the tree test is the real `empty_root()` output, not a chosen constant.

## Consequences

- Callers must pass payloads in the order they want committed. The account map uses `BTreeMap` order.
- A counted root is a different length and domain from an internal node, so it cannot be confused with a sibling.
- Proofs authenticate a root the verifier already has. They do not authenticate a disk the operator can rewrite.

## Blockers

- No light-client network serves these proofs.
- The tree is not a claim that the local database is authentic.
