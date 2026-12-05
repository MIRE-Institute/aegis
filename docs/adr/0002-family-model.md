# ADR 0002 — Family model and the 2-of-2 floor

**Status:** provisional, accepted for protocol version 1  
**Date:** 2026-12-05

## Context

A threshold over keys is not a threshold over assumptions. Two ML-DSA keys are one family. The spec's launch limitation is that only two mature families are selected, so the default policy is 2-of-2. That survives forgery of one family and does not survive that family's absence. A 1-of-2 fallback would abandon the fault-tolerance claim.

## Decision

A version-1 policy is exactly two keys, threshold 2, one active lattice algorithm and one active hash algorithm. Duplicate keys, duplicate families, disabled algorithms, and any other threshold are rejected at decode time. Spend and recovery policies on the same account must use disjoint key ids.

Every ordinary spend, policy rotation, and recovery step requires the full threshold of the relevant policy. Recovery additionally requires proof of possession of the replacement spend keys at finalization. Compromising the spend policy does not authorize a change to the recovery policy: rotation of recovery keys requires both current policies.

An abstract 2-of-3 model is tested in `aegis-testkit` and is not accepted by the decoder. Activating a third family requires a new protocol version, not a configuration flag.

## Consequences

- One unavailable family locks the funds that need it. The software reports the failure and does not drop to a single family.
- Recovery timelock does not help if both families on the spend policy are already compromised before recovery is initiated.
- Proof of possession is not proof that the keys live on separate devices.

## Blockers

- No independently reviewed third family is selected.
- Family independence of lattice ML-DSA and hash SLH-DSA is an assumption, not a theorem.
- Correlation through a shared host, RNG, or passphrase remains outside the family threshold.
