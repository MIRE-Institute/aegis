# ADR 0006 — Consensus path

**Status:** recorded, not implemented  
**Date:** 2026-12-05

## Context

The public-network path in the spec is Nakamoto proof of work, chosen to avoid a quantum-vulnerable validator PKI and an initial staking committee. M1 stops before blocks.

## Decision

M2, when it is started, will use greatest cumulative work with a deterministic block-id tie break. The candidate proof-of-work predicate is a domain-separated SHA3-384 of the canonical header, interpreted as an unsigned big-endian integer and compared to the target. Work is `floor(2^384 / (target + 1))` with checked wide arithmetic. This proof of work depends on SHA3 even though block ids are dual commitments. That limitation is accepted only as a candidate and is a mainnet blocker.

M1 does not implement headers, targets, retargeting, coinbase, forks, or reorgs. The height harness must not be described as those things. Devnet and a future public network share the transaction rules; they do not share a claim of consensus.

## Consequences

- There is no fork-choice test in this milestone.
- A local operator can advance height without doing work. That cannot be used as evidence of agreement with any other machine.

## Blockers

- Exact retarget algorithm, median time, and genesis target are unspecified and will not be improvised.
- No ASIC-resistance claim is made.
- Post-quantum authenticated transport is not selected. M1 has no network.
