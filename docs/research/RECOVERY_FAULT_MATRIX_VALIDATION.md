# Recovery authorization fault matrix

Recorded 2026-12-07 on Windows x86-64 MSVC, rustc 1.100.1, LLVM 23.1.5.
Implementation commit: `2bd26e4`, based on `1295f25`. This milestone changes tests,
CI and documentation. Production authorization and transaction/state encodings
are unchanged. No live node was accessed, upgraded or restarted.

## Objective and model

Test whether each required recovery authorization or replacement-key proof can
be bypassed when one signature family is compromised. The
isolated ledger unit-test harness forces all verifications in one active family
to accept, subject to the existing active-algorithm and key/signature length
checks. The other family's verifier remains real. Both families can be forced
to accept only as a positive control in that private test harness.

The earlier all-invalid-witness matrix is retained. The new matrix targets one
witness at a time with full-length zero bytes. All signatures from the modeled
compromised family are also zeroed; all other witnesses are valid signatures over
the same role-framed intent. This lets verification reach later roles instead
of always failing at an earlier authorization. The target signature is directly
checked with the real primitive verifier and must fail with `BadSignature`.

## Covered transitions and results

Each role below requires both ML-DSA-65 and SLH-DSA-SHAKE-192s. Each witness is
targeted independently. Counts are individual attempts within the two new Rust
tests, not additional test functions reported by Cargo.

| Transition | Roles targeted | Single-family rejections | Ordinary-library rejections |
|---|---|---:|---:|
| Recovery-policy rotation | Current Spend, current Recovery, new PopRecovery | 6 | 6 |
| Spend-policy replacement | Current Spend, new PopSpend | 4 | 4 |
| Recovery cancellation | Current Recovery | 2 | 2 |
| Recovery finalization | Current Recovery, new PopSpend | 4 | 4 |
| Total | Every required witness in these four transitions | 16 | 16 |

All 16 isolated single-family attempts returned `LedgerError::Signature`.
For each exact rejected transaction, the dual-family-compromise control applied
successfully and produced the same complete encoded state as the corresponding
all-valid transaction: **16 dual-compromise controls passed**. These controls
establish that these bytes are structurally admissible in the fixture; they do
not represent a production fallback or a recovery feature.

The ordinary-library integration test uses no injected verifier. It replaces
one signature while keeping every other signature valid and requires rejection
for each of the same 16 witnesses. `AEGIS_FAULT_INJECTION=both` and
`AEGIS_ACCEPT_ALL=1` remain set throughout that test process, and the linked
crypto library reports fault injection unavailable. All-valid ordinary-library
controls succeed for all four transitions, including when those variables are
set. The ledger injection module itself remains inside `cfg(test)` and has no
runtime activation interface.

## State and positive controls

After every rejection, the full encoded ledger state and its commitment match
the pre-attempt values. This covers balances, nonces, policy versions/binds,
both policies, account status, pending replacement policy and unlock height,
ledger height and fee state. Positive controls independently check the installed
policy, cancellation/finalization status and cleared pending recovery, as well
as nonce and policy-version increments.

Keys are genuinely generated, signatures use the existing adapters, and recovery
initiation is authorized with real signatures before cancellation/finalization
tests. The initial account is a structural genesis fixture, not a genesis proof
of possession experiment. Finalization matures the existing timelock using a unit
state-height walk; it does not mine a chain or establish finality. Fees are zero
in these fixtures. Different transitions use independent clones of the fixture
state rather than one claimed on-chain sequence.

## Reproduction and complete regression

```sh
cargo fmt --all -- --check
rustfmt --edition 2021 --check crates/aegis-ledger/tests/support/recovery_cases.rs
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --release --workspace --offline --no-fail-fast
```

The full release workspace suite exited 0: **83 passed, zero failed, zero
ignored**. Formatting, explicit shared-fixture formatting and strict Clippy
passed. Locked metadata checks passed and dependency manifests/lockfile did not
change. The suite also retained the networking, handshake-load, 2,000-block
synchronization, process reorg/restart and real-signature recovery regressions.
The wallet crate still has zero unit tests.

CI now runs the complete locked release-profile suite instead of a debug sweep
followed by a duplicate testkit run. Real SLH-DSA signing is exceptionally slow in
debug builds. No test filter or ignored test was introduced. This report records
the local Windows run, not an unobserved Linux CI result.

Source references:

- [Isolated unit harness](../../crates/aegis-ledger/src/transition.rs), test
  `each_recovery_role_requires_the_uncompromised_family`.
- [Ordinary-library test](../../crates/aegis-ledger/tests/production_recovery.rs),
  `production_recovery_checks_each_authorization_and_possession_witness`.
- [Shared fixtures](../../crates/aegis-ledger/tests/support/recovery_cases.rs).

## Limitations

This finite matrix models signature-verifier compromise, not simultaneous
compromise of commitments, key generation, the RNG or the wallet host. It does
not establish independence of the two families or a formal proof of the research
proposition. Inputs use one deterministic invalid-signature pattern with freshly
generated keys; broader malformed/adversarial input diversity, state-machine
fuzzing, Linux reproduction and independent review remain outstanding.
