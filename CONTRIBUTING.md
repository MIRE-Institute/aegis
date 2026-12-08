# Contributing

Protocol changes are versioned. Do not weaken the 2-of-2 floor, recycle an algorithm id, or truncate a 96-byte id to make a test pass.

Consensus crates must stay free of `unsafe`, wall-clock reads, and ambient randomness inside the transition function. Key generation and hedged signing happen outside `apply`.

Run `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
and `cargo test --release --workspace --locked --no-fail-fast` before sending a
change. Real SLH-DSA signing makes debug-profile regressions exceptionally slow;
CI runs the full release-profile suite, including `aegis-testkit`.
The shared recovery fixture is included by both test harnesses; format it with
`rustfmt --edition 2021 crates/aegis-ledger/tests/support/recovery_cases.rs` and
check it with the same command plus `--check`.
Do not commit vault files or walkthrough home directories.

Aegis is licensed under Apache-2.0. Unless explicitly stated otherwise, contributions
intentionally submitted for inclusion are provided under Apache-2.0, as described
in Section 5 of [LICENSE](LICENSE). Only submit material you have the right to
contribute, and retain applicable copyright and attribution notices.
