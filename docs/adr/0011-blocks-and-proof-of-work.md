# ADR 0011 — Blocks, work, and reorgs

**Status:** provisional, implemented for a local devnet  
**Date:** 2026-12-05

## Context

Height has to come from blocks. A counter that jumps forward is not a chain, and it must not be described as finality. The spec's fork choice is cumulative proof of work, with reorgs at any depth and no checkpoints.

## Decision

A header is 402 bytes: version `1`, network id, height, previous block id, counted transaction root, state root, timestamp, 48-byte target, nonce, and a reserved `u64` that must be 0. The block id is the dual commitment of those bytes under domain `BLOCK`. The proof-of-work hash is a separate SHA3-384 of domain `POW` over the same header, read as a 384-bit big-endian integer. It meets the target when `hash <= target`. Work is `floor(2^384 / (target + 1))`. The all-`0xff` target has work 1. A zero target is rejected. Cumulative work is 512 bits, little-endian, and overflow rejects the block.

Fork choice keeps the chain with the greater cumulative work. Equal work keeps the lexicographically smaller block id, comparing the SHA-384 half first. Genesis is not a proof-of-work block. Its cumulative work is 0. The parent of block 1 is the genesis commitment, and height 0 is the allocation state.

The canonical tip is one file: magic, cumulative work, the block ids, and the post-state. The rename of that file switches the chain and the accounts together. Block bodies and post-state snapshots are stored beside it. Open does not adopt a heavier block file whose tip commit did not finish. Open checks header linkage, the stored proof of work, and that the tip snapshot matches the tip header's state root. It does not re-execute transactions, so it does not re-verify SLH-DSA signatures. A torn block body is ignored. A torn tip falls back to the backup. If the primary, temporary, and backup files all fail to decode, open stops.

A block's timestamp must be strictly greater than the median of up to 11 previous timestamps, including genesis time when the window reaches it. A timestamp more than two hours ahead of the local clock is an admission failure. That block is not stored and is not permanently invalid.

The body is a coinbase followed by ordered user transactions. The coinbase id is `H(WITNESS, coinbase bytes)`. The coinbase does not create accounts. Its subsidy and collected fees become an immature credit that unlocks at `coinbase_height + maturity`. The credit is spendable at the start of a block whose height is at least that unlock, before that block's transactions. Fees are not new issuance. A zero subsidy and zero fees still commit to a coinbase and create no immature entry. Inside a block, fees are debited from the payer into escrow and then sealed into the coinbase. Outside a block, `apply` still credits the fee sink, which is how the existing ledger tests stay valid. A persisted state has escrow 0.

Invalid transaction bytes cannot be sealed into a block. A received block whose transaction fails `apply` is invalid. The devnet block size cap is 4 MiB.

`chain mine` extends the local tip. A reorg deeper than 100 blocks prints a warning and does not change the fork rule. There is no finality.

## Consequences

- The proof-of-work hash is SHA3-384 only. It is weaker than the dual commitment used for block ids. That is a mainnet blocker.
- Devnet mining at the maximum target is not hashpower security. An operator can still rewrite the disk.
- No BFT or finality claim follows from this fork choice.
- Old `genesis.bin` and `state.bin` files from before the consensus fields and the tip wrapper do not decode. No public chain was using them. The transaction protocol version stays 1.

## Blockers

- No peer transport, so this fork choice has not been exercised between two machines.
- Mainnet subsidy, cap, and ticker are not chosen. The devnet subsidy is the explicit genesis field 0.
- ASIC resistance is not claimed.
