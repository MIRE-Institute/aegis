# ADR 0003 — Canonical codec and domain framing

**Status:** provisional, accepted for the M1 wire format  
**Date:** 2026-12-05

## Context

Consensus objects must have one byte encoding. JSON is a presentation format. Generic serializer defaults are not a wire format.

## Decision

The codec in `aegis-codec` writes unsigned integers in fixed-width little-endian and byte strings as `u32` length plus bytes. Decoders reject truncation, trailing bytes, lengths above a caller cap, unknown tags, and non-canonical key or witness order. Length caps are checked before the slice is returned; a `u32::MAX` length does not allocate that many bytes.

Domain separation for every consensus hash is `u16 domain || u32 length || payload`, then the dual hash of that frame. Domain tags:

| Tag | Use |
|---|---|
| 1 | account id |
| 2 | single-policy id |
| 3 | transaction intent id |
| 4 | witness id (full signed transaction) |
| 5 | Merkle leaf (defined, unused until M2) |
| 6 | Merkle internal node (defined, unused until M2) |
| 7 | empty Merkle tree (defined, unused until M2) |
| 8 | block id (defined, unused until M2) |
| 9 | state commitment |
| 10 | key id |
| 11 | spend/recovery policy bind |
| 12 | algorithm registry |
| 13 | genesis manifest |

The signed message is not a hash domain. It is `u16 role || canonical intent bytes` (or the genesis descriptor for enrollment proofs), signed under context `AEGIS-V1`. The role is outside the intent so every witness can sign the same intent bytes while a spend signature cannot be replayed as a recovery signature.

Intent field order: protocol version, network id, operation, subject, nonce, policy version, policy bind, expiry height, fee, payload, sponsor tag. The sponsor tag must be `0`. A non-zero tag is rejected. Sponsorship is not implemented.

## Consequences

- Cross-language verifiers can reimplement this document without sharing Rust types.
- Merkle and block domains are reserved so later commits do not reuse tags.
- The M1 encoding is allowed to change before a public testnet, and such a change requires a protocol version bump.

## Blockers

- No second-language decoder has been written yet. The Rust decoder is tested against hand-checked layouts and negative cases.
- The exact public testnet bytes are not frozen.
