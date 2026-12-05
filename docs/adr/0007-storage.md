# ADR 0007 — Storage interface

**Status:** provisional for M1 files; RocksDB not selected  
**Date:** 2026-12-05

## Context

M1 needs a restartable account map. The spec's candidate database is RocksDB, behind an interface that can later store headers, bodies, and an authenticated tree. Pulling RocksDB in before blocks exist would not make the ledger more deterministic.

## Decision

`aegis-storage` stores `genesis.bin` and `state.bin`. A commit writes `state.bin.tmp`, syncs it, renames the previous `state.bin` to `state.bin.bak`, and renames the temporary file into place. Load tries the primary file, then the temporary file, then the backup. If none decode, open fails.

The state encoding ends with `H(state, body)`. A truncated or bit-flipped file fails that check. The genesis file ends with `H(genesis, body)`. Opening a chain checks that the state's genesis commitment, network id, timelock, and fee schedule match the genesis file.

This detects torn writes and accidental corruption. It does not prove that the balances were produced by the genesis transactions if the operator rewrites both files.

## Consequences

- M2 can replace the file body with a tree plus block store without changing the transaction rules.
- Snapshot bootstrap is not implemented and would not be consensus authority if it were.

## Blockers

- No authenticated inclusion or non-inclusion proofs.
- No crash injection inside `write`/`fsync` itself; tests corrupt files between commits.
- Backup, multi-volume, and pruning policies are not implemented.
