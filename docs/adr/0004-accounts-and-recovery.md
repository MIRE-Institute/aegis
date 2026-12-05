# ADR 0004 — Accounts, fees, and recovery

**Status:** provisional, accepted for M1  
**Date:** 2026-12-05

## Context

Account ids must not be chosen by the creator, authorization must be replaceable, and recovery must not let a compromised spend policy erase the recovery keys. M1 has no blocks, so the recovery delay needs an explicit height input that is not pretended to be proof of work.

## Decision

An account id is `H(account, network_id || salt || spend_policy || recovery_policy)`. The salt is 32 bytes supplied at creation. Genesis enrollment signatures are proofs of possession over that descriptor, with roles `PopSpend` and `PopRecovery`. Transaction enrollment uses the same roles over the intent, which contains the descriptor, so the proof is bound to the funding account, nonce, and network.

Successful operations increment the subject nonce by one. Nonce overflow is rejected. Policy version increments on spend rotation, recovery rotation, recovery initiation, finalization, and cancellation, including when initiation does not yet replace keys. Intents bind both the version and the policy-bind hash. Application reports a policy-version or policy-bind mismatch before a nonce mismatch, so a signature bound to a replaced policy is not classified as a replay. A failed transaction changes nothing and pays no fee.

M1 fee payment comes from the subject account. There is no sponsor. The devnet genesis fee schedule is all zeros and the fee sink is the genesis treasury. A non-zero schedule is enforced by the same code; the base-fee test covers it. If a later non-zero schedule exceeds the balance, recovery cannot be paid from the account. There is no admin rescue.

Recovery timelock is the genesis field `timelock`, set to 1440 by the devnet CLI. Finalization requires `height >= unlock_height`. While frozen, transfers and rotations are rejected. Cancellation clears the pending spend policy and unfreezes. Finalization installs that exact policy.

`LedgerState::harness_advance_height` moves the local height counter. It is not a block and not proof of work. The CLI prints that on every advance. M2 replaces the harness with block height.

## Consequences

- Zero devnet fees make the walkthrough balances exact. They are not a mainnet fee policy.
- The Rust `effect_*` methods mutate state without checking signatures. The node calls `aegis_ledger::apply`, which verifies witnesses first. The library is not a capability boundary.
- Rewriting a local `state.bin` and recomputing its commitment forges balances on that machine. M1 has no authenticated history.

## Blockers

- Mainnet fee schedule, fee destination, and supply policy are unresolved.
- Sponsorship, including the sponsor nonce, is not specified far enough to implement.
- Insufficient-balance lockout is real once fees are non-zero, and M1 does not add a recovery subsidy.
