# ADR 0004 — Accounts, fees, and recovery

**Status:** provisional, accepted for M1  
**Date:** 2026-12-05

## Context

Account ids must not be chosen by the creator, authorization must be replaceable, and recovery must not let a compromised spend policy erase the recovery keys. The recovery delay is a block height, not a clock and not finality.

## Decision

An account id is `H(account, network_id || salt || spend_policy || recovery_policy)`. The salt is 32 bytes supplied at creation. Genesis enrollment signatures are proofs of possession over that descriptor, with roles `PopSpend` and `PopRecovery`. Transaction enrollment uses the same roles over the intent, which contains the descriptor, so the proof is bound to the funding account, nonce, and network.

Successful operations increment the subject nonce by one. Nonce overflow is rejected. Policy version increments on spend rotation, recovery rotation, recovery initiation, finalization, and cancellation, including when initiation does not yet replace keys. Intents bind both the version and the policy-bind hash. Application reports a policy-version or policy-bind mismatch before a nonce mismatch, so a signature bound to a replaced policy is not classified as a replay. A failed transaction changes nothing and pays no fee.

M1 fee payment comes from the subject account. There is no sponsor. The devnet genesis fee schedule is all zeros and the fee sink is the genesis treasury. A non-zero schedule is enforced by the same code; the base-fee test covers it. If a later non-zero schedule exceeds the balance, recovery cannot be paid from the account. There is no admin rescue.

Recovery timelock is the genesis field `timelock`, set to 1440 by the devnet CLI. Finalization requires `height >= unlock_height`. While frozen, transfers and rotations are rejected. Cancellation clears the pending spend policy and unfreezes. Finalization installs that exact policy.

Block execution calls `advance_for_block`, which matures eligible coinbase credits and then increases height by exactly one. The node does not expose a jump-by-N height command. `chain mine` builds blocks. An empty loop of `advance_for_block` in a unit test is a height walk, not a mined chain. The signature scenario uses that walk; the chain tests mine real blocks.

## Consequences

- Zero devnet fees make the walkthrough balances exact. They are not a mainnet fee policy.
- The Rust `effect_*` methods mutate state without checking signatures. The node calls `aegis_ledger::apply`, which verifies witnesses first. The library is not a capability boundary.
- Rewriting the local tip and its blocks forges history on that machine when the devnet target is the maximum. The tip commitment detects a torn write. It does not authenticate the disk.

## Blockers

- Mainnet fee schedule, fee destination, and supply policy are unresolved.
- Sponsorship, including the sponsor nonce, is not specified far enough to implement.
- Insufficient-balance lockout is real once fees are non-zero, and M1 does not add a recovery subsidy.
