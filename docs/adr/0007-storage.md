# ADR 0007 — Storage interface

**Status:** provisional for local files; RocksDB not selected  
**Date:** 2026-12-05

## Context

M1 needs a restartable account map. The spec's candidate database is RocksDB, behind an interface that can later store headers, bodies, and an authenticated tree. Pulling RocksDB in before blocks exist would not make the ledger more deterministic.

## Decision

`aegis-storage` stores `genesis.bin` and the tip file `state.bin`. The tip file is the magic `AEGISTIP0001`, the cumulative work, the canonical block ids, and the post-state. A commit writes `state.bin.tmp`, syncs it, renames the previous `state.bin` to `state.bin.bak`, and renames the temporary file into place. Load tries the primary file, then the temporary file, then the backup. If none decode, open fails. Block bodies and snapshots live under `blocks/` and `snapshots/`. A heavier block file is not adopted unless the tip commit names it.

The state encoding ends with `H(state, body)`. A truncated or bit-flipped file fails that check. The genesis file ends with `H(genesis, body)`. Opening a chain checks that the state's genesis commitment, network id, timelock, and fee schedule match the genesis file.

This detects torn writes and accidental corruption. It does not prove that the balances were produced by the genesis transactions if the operator rewrites both files.

## Consequences

- The account map inside the state body carries a counted Merkle root. That root is covered by the state commitment. It does not by itself prove the file came from an honest miner.
- Snapshot bootstrap from a peer is not implemented and would not be consensus authority if it were.

## Blockers

- Inclusion proofs exist for the tree. Open does not re-execute transactions, so it does not re-verify SLH-DSA signatures.
- No crash injection inside `write`/`fsync` itself; tests corrupt files between commits.
- Backup, multi-volume, and pruning policies are not implemented.
