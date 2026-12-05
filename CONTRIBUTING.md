# Contributing

Protocol changes are versioned. Do not weaken the 2-of-2 floor, recycle an algorithm id, or truncate a 96-byte id to make a test pass.

Consensus crates must stay free of `unsafe`, wall-clock reads, and ambient randomness inside the transition function. Key generation and hedged signing happen outside `apply`.

Run `cargo fmt`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` before sending a change. Do not commit vault files or walkthrough home directories.

The license header is a candidate `MIT OR Apache-2.0` and is not permission to publish the project.
