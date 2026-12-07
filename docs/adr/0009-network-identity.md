# ADR 0009 — Network identity

**Status:** provisional for devnet only  
**Date:** 2026-12-05

## Context

The network id is inside every signed intent. If it were a hash of the genesis file, and the genesis file contained the network id, the definition would be circular.

## Decision

`DEVNET_NETWORK_ID` is the explicit 32-byte ASCII value `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!`. `TESTNET_NETWORK_ID` is `AEGIS-TESTNET-NETWORK-ID-V1!!!!!`. Genesis hashes include the id as an input. A transaction signed for one id is rejected by the other before signature verification. Wallet prefixes: devnet `aegisdev`, private testnet `aegistest`. There is no mainnet prefix in this tree. The testnet id is for a private deployment. It is not a public launch and not a mainnet id.

Cross-network intents fail before signature verification.

## Consequences

Reusing this constant for a public network would merge replay domains with every devnet operator. Do not do that.

## Blockers

Mainnet and public-testnet identifiers, human-readable parts, and genesis allocations require owner approval. This milestone does not choose them.
