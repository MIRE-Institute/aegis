# ADR 0005 — Hash commitments and addresses

**Status:** provisional  
**Date:** 2026-12-05

## Context

The spec asks for a 96-byte commitment `SHA-384(frame) || SHA3-384(frame)`, full-length consensus identifiers, and a checksummed address. A 96-byte id does not fit the BIP-350 90-character Bech32m limit.

## Decision

`aegis_crypto::commit` computes the dual hash over the domain frame from ADR 0003. Consensus equality compares all 96 bytes. No consensus id is a truncation or an XOR.

Account text uses the Bech32 character set and the Bech32m polymod constant `0x2bc830a3`, with the 90-character limit explicitly removed. The devnet human-readable part is `aegisdev`. The address is a display encoding of the 96-byte id. Wallets must show the entire string. The implementation is tested against the BIP-350 vector `bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0` and against a 96-byte round trip.

The network id is the 32-byte constant `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!`. It is an input to genesis, not a digest of the genesis file, so the derivation is not circular. It is not a mainnet id.

## Consequences

- Long addresses have a weaker error-detection claim than BIP-350 states for short strings. The checksum is still checked.
- Dual concatenation is not claimed to prove every combined-security property of the two hash functions.

## Blockers

- The Merkle tree and the SHA3-384 proof of work are specified in ADR 0010 and ADR 0011. The proof of work is not a dual hash, and that remains a mainnet blocker.
- Mainnet human-readable parts and network ids are not chosen.
