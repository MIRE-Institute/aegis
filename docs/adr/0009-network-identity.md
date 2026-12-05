# ADR 0009 — Network identity

**Status:** provisional for devnet only  
**Date:** 2026-12-05

## Context

The network id is inside every signed intent. If it were a hash of the genesis file, and the genesis file contained the network id, the definition would be circular.

## Decision

`DEVNET_NETWORK_ID` is the explicit 32-byte ASCII value `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!`. Genesis hashes include it as an input. Testnet and mainnet constants are not allocated. Wallet prefixes: devnet `aegisdev`. There is no mainnet prefix in this tree.

Cross-network intents fail before signature verification.

## Consequences

Reusing this constant for a public network would merge replay domains with every devnet operator. Do not do that.

## Blockers

Mainnet and public-testnet identifiers, human-readable parts, and genesis allocations require owner approval. This milestone does not choose them.
