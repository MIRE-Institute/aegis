# ADR 0008 — Dependency selection

**Status:** provisional  
**Date:** 2026-12-05

## Context

Consensus cryptography has to come from a standards implementation. Inventing a signature scheme is out of scope. The published Rust binding for liboqs is not safe to verify ML-DSA on x86-64.

## Decision

Consensus adapters, pinned in `Cargo.lock` when the first successful build produces it:

| Crate | Version | Role |
|---|---|---|
| `fips204` | 0.5.0 | ML-DSA-65 sign and verify. No `unsafe` in that crate. Explicit context. Seed API. |
| `fips205` | 0.5.0 | SLH-DSA-SHAKE-192s sign and verify. Same author as `fips204`, so it is not an independent implementation of the other algorithm. |
| `ml-dsa` | 0.1.2 | Dev-only differential check. RustCrypto. Not linked into the `aegis` binary except through the crypto crate's tests. |
| `slh-dsa` | 0.2.0-rc.5 | Dev-only differential check. RustCrypto release candidate. Not a consensus dependency. |
| `sha2` / `sha3` | 0.10 | SHA-384 and SHA3-384. |
| `argon2` | 0.5 | Argon2id vault KDF. |
| `chacha20poly1305` | 0.10 | XChaCha20-Poly1305 vault encryption. |
| `getrandom` | 0.2 | Seeds and vault nonces. |

`oqs` 0.11.0 is rejected for verification. Features on the FIPS crates are limited to ML-DSA-65, SLH-DSA-SHAKE-192s, and the default RNG. First-party crates forbid `unsafe`.

Devnet peer transport, recorded in ADR 0013, adds rustls 0.23.48, aws-lc-rs 1.19.0 (pulled in by rustls and rcgen), rcgen 0.14, tokio, and axum. Those crates are not consensus verifiers. aws-lc-rs contains unsafe code in its own crate. The ledger still verifies spend and recovery with fips204 and fips205.

The initial license proposal was `MIT OR Apache-2.0`. On 2026-12-07, the owner
approved Apache-2.0 alone. The workspace metadata and root `LICENSE` now use
Apache-2.0. Dependencies remain subject to their respective licenses; this
decision does not replace their license or attribution requirements.

## Consequences

- A bug in `fips204` is not caught by `fips205`. The RustCrypto crates are the second implementations, and they run only in tests.
- `slh-dsa` 0.2.0-rc.5 cross-verifies a hedged fips205 signature and matches a deterministic signature for SHAKE-192s with context `AEGIS-V1`. It remains a release candidate, so that check is not a consensus dependency. If a future crate version stops cross-verifying, the gap is reported instead of replaced with a stub.

## Blockers

- No audited build.
- No SBOM or reproducible-release pipeline in this milestone.
- Mainnet KDF parameters are not benchmarked. Devnet vaults use m=8192 KiB, t=2, p=1 and reject anything weaker.
