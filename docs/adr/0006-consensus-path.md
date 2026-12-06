# ADR 0006 — Consensus path

**Status:** provisional, implemented for the local devnet  
**Date:** 2026-12-05

## Context

The public-network path in the spec is Nakamoto proof of work, chosen to avoid a quantum-vulnerable validator PKI and an initial staking committee. M1 stops before blocks.

## Decision

The local devnet uses greatest cumulative work, with the smaller block id breaking a tie. The proof-of-work predicate is a domain-separated SHA3-384 of the canonical header, interpreted as an unsigned big-endian integer and compared to the target. Work is `floor(2^384 / (target + 1))`. This proof depends on SHA3 even though block ids are dual commitments. That is a mainnet blocker. ADR 0011 records the header, coinbase, and reorg rules. ADR 0012 records aserti3-2d and the devnet target.

Devnet and a future public network share the transaction rules. They do not share a claim of consensus. The devnet target is the maximum, so a mined block is not evidence of agreement with any other machine and is not finality.

## Consequences

- Competing-chain tests cover a heavier chain and an equal-work tie. They run on one machine.
- A local operator can still rewrite the disk. The easy target does not stop that.

## Blockers

- Mainnet retarget bounds and genesis target are still unspecified. Devnet uses the values in ADR 0012.
- No ASIC-resistance claim is made.
- Devnet peer transport is selected in ADR 0013. It is not a mainnet deployment, and the devnet target is still not hashpower security.
