# ADR 0001 — Algorithm registry

**Status:** provisional, accepted for devnet implementation  
**Date:** 2026-12-05

## Context

Aegis needs two signature families so that compromising one family is not enough to authorize a spend or a recovery. The design spec names ML-DSA-65 and SLH-DSA-SHAKE-192s as the initial active pair, and reserves ML-DSA-87 and SLH-DSA-SHA2-192s without enabling them.

## Decision

Protocol version 1 registers four immutable ids:

| Id | Algorithm | Family | Status |
|---|---|---|---|
| `0x0001` | ML-DSA-65 (FIPS 204) | lattice | Active |
| `0x0002` | SLH-DSA-SHAKE-192s (FIPS 205) | hash | Active |
| `0x0003` | ML-DSA-87 | lattice | Disabled |
| `0x0004` | SLH-DSA-SHA2-192s | hash | Disabled |

Ids are never recycled. Unknown ids and disabled ids fail closed. The canonical registry encoding is hashed into genesis and into every state snapshot. A binary whose table does not match the stored commitment refuses the state.

Pure signatures use the fixed context `AEGIS-V1`. Callers cannot select the empty context. ML-DSA signing is hedged (`fips204` `try_sign`). SLH-DSA signing is hedged (`hedged = true`). The wallet stores an ML-DSA 32-byte seed and a 96-byte SLH-DSA secret key.

## Consequences

- Category-5 parameter sets are recorded and not active. Benchmarking them is a mainnet blocker, not a silent switch.
- SHA2-192s is the same hash family as SHAKE-192s. It cannot cast a second hash vote.
- ML-DSA-87 is the same lattice family as ML-DSA-65.

## Blockers

- Neither `fips204` 0.5.0 nor `fips205` 0.5.0 has an independent audit. RustCrypto `ml-dsa` 0.1.2 states the same.
- `oqs` 0.11.0 bundles liboqs 0.13.0, whose AVX2 ML-DSA verifier accepts invalid signatures. It is not a consensus dependency.
- Hedged signing depends on the library CSPRNG. Deterministic signing exists for differential vectors only.
- Library secret-key types do not document wiping every internal copy.
