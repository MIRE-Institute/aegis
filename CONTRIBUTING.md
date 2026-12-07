# Contributing

Protocol changes are versioned. Do not weaken the 2-of-2 floor, recycle an algorithm id, or truncate a 96-byte id to make a test pass.

Consensus crates must stay free of `unsafe`, wall-clock reads, and ambient randomness inside the transition function. Key generation and hedged signing happen outside `apply`.

Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` before sending a change. Do not commit vault files or walkthrough home directories.

Aegis is licensed under Apache-2.0. Unless explicitly stated otherwise, contributions
intentionally submitted for inclusion are provided under Apache-2.0, as described
in Section 5 of [LICENSE](LICENSE). Only submit material you have the right to
contribute, and retain applicable copyright and attribution notices.
