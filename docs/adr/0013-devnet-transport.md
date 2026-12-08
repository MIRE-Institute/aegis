# ADR 0013 — Devnet transport

**Status:** provisional, implemented for the local devnet  
**Date:** 2026-12-06

## Context

Peers have to move blocks between processes without a homemade handshake and without treating a classical tunnel as post-quantum. The devnet proof-of-work target is still the maximum. Seeds must not become a second ledger authority.

## Decision

`aegis-network` speaks TLS 1.3 through rustls 0.23.48 and its aws-lc-rs 1.19.0 provider.

- The only key-exchange group offered is `X25519MLKEM768` (draft-ietf-tls-ecdhe-mlkem, X25519 combined with ML-KEM-768). A negotiated classical group closes the connection.
- The only handshake signature scheme accepted is ML-DSA-65. Each process generates an aws-lc ML-DSA-65 certificate for the TLS handshake. That key is not an account key.
- After the handshake, the process signs the TLS exporter (`RFC 5705`, label `aegis-devnet-peer-v1`, context equal to its own certificate) with a separate fips204 ML-DSA-65 key. The peer id is `H(PEER, public key)`, domain tag 16. The dialer checks that id and the exact certificate bytes against its pin. Inbound peers must already be pinned. An empty pin set accepts nobody.
- Cipher suites are TLS 1.3 AES-256-GCM and ChaCha20-Poly1305. TLS 1.2 is not offered.
- Frames are `u32` length plus payload. A length above 4 MiB plus 64 KiB is rejected before the body is allocated. Sync is headers, then block bodies, then `Chain::ingest`. A node is synced when at least one peer is connected and no connected peer advertises a better tip. Serving requests and outbound application bytes are paced under [ADR 0014](0014-peer-serving-budgets.md).
- The mempool is 128 MiB total and 32 transactions per account. Nonce gaps relative to the staged pool state are rejected; contiguous queued nonces are accepted up to the quota. The same nonce cannot replace a pooled transaction. Admission calls `aegis_ledger::apply`.
- RPC binds to loopback unless `--rpc-public` is set. Public routes are rate-limited. `mine`, `pause`, `resume`, `partition`, and adding a pin require the bearer token in `rpc.token`. The RPC body is a transaction, a pin, or a miner parameter. It is not a private key.
- `POST /admin/partition` limits which pinned peers stay connected. An empty body clears it. Mining continues. Dropped sockets are not a consensus bypass.
- A reorg returns user transactions from blocks that left the canonical chain to the mempool. Admission still calls `apply`. A spent nonce is not put back.
- Header sync of a preferred tip at the same height, or a shorter heavier tip, starts far enough back to include the fork.

aws-lc-rs contains unsafe code inside that crate. First-party crates still forbid unsafe. Consensus signatures remain fips204 and fips205. The TLS certificate and the exporter signature are two ML-DSA implementations, not two algorithm families.

## Consequences

- Five local processes can sync, partition, and rejoin onto the heavier chain. Docker Compose in `deploy/devnet` is the same binary on one Docker network.
- A recorded classical key exchange cannot complete a handshake with this node.
- Confidentiality of the session depends on the hybrid key exchange and on the certificate pin. The exporter signature does not hide plaintext from a peer who already completed TLS with a certificate this node accepted.
- Devnet proof of work is unchanged. Several honest peers at the maximum target are not hashpower security and not finality. A local operator can still rewrite a disk.

## Blockers

- This is not a public-testnet deployment and not a mainnet parameter choice.
- rustls, aws-lc-rs, and rcgen are not a substitute for an audit. ML-DSA certificates are a private PKI; they are not in the public web PKI.
- The symmetric AEAD is AES-256-GCM or ChaCha20-Poly1305. That is the TLS 1.3 record protection those suites specify.
- `slh-dsa` remains a release candidate and is still not on this path.
