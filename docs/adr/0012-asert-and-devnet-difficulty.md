# ADR 0012 — ASERT and the devnet target

**Status:** provisional, implemented for devnet  
**Date:** 2026-12-05

## Context

The retarget has to be a reviewed integer algorithm. A new formula, a floating-point adjustment, or "keep the previous target" would be an unreviewed consensus rule. Devnet also has to be mineable on one machine without pretending that the easy target is security.

## Decision

The next target is Bitcoin Cash `aserti3-2d` (`CalculateASERT`), with the same cubic coefficients, widened to a 384-bit target in a 512-bit container. The anchor is the genesis manifest: height 0, `genesis_time`, and `genesis_target`. `time_diff` is the parent timestamp minus the anchor time. `height_diff` is the parent height minus the anchor height. The block's own timestamp is not an input to its own target.

The exponent uses truncating division toward zero:

`((time_diff - ideal * (height_diff + 1)) * 65536) / half_life`

The cubic factor and the subsequent shift are the published integer steps. A result of 0 becomes 1. A result above `pow_limit` clamps to `pow_limit`. The ideal interval is the genesis field, 60 seconds on devnet. The half-life is the Bitcoin Cash constant 172800 seconds, also stored in genesis rather than tuned here.

Devnet `pow_limit` and `genesis_target` are both 48 bytes of `0xff`. On the 60-second schedule the exponent is -22, so the target sits slightly below the maximum and does not clamp upward. A nonce usually works. The miner still checks the predicate and loops. This is not hashpower security, and the CLI prints that. A local operator can rewrite the disk because the easy target does not authenticate it.

`genesis_time` for devnet is the constant `1_700_000_000`, not the wall clock. Mined timestamps are the parent time plus the ideal interval, and they must be greater than the median time.

## Consequences

- The same coefficients can be checked against the Bitcoin Cash integer algorithm. The chain tests cover on-schedule, one half-life late, one half-life early, and the clamp.
- A devnet chain that stays on the 60-second schedule keeps that same -22 exponent. The target does not drift while blocks are on time.
- Changing the devnet target later is a new genesis, not a silent retune.

## Blockers

- Mainnet `pow_limit`, anchor, and subsidy are not chosen.
- SHA3-384 proof of work remains the mainnet blocker recorded in ADR 0011.
- No claim is made that this difficulty provides economic security.
