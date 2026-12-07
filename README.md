# Aegis

Aegis is an early, local implementation of a Layer 1 ledger whose spend and recovery rules require two signature families: ML-DSA-65 (FIPS 204) and SLH-DSA-SHAKE-192s (FIPS 205). Compromising one family is not enough to move funds or to replace the other policy. Losing one family locks the funds that need it. There is no 1-of-2 fallback.

This tree is a local devnet ledger: canonical encoding, the algorithm registry, accounts, transfers, policy rotation, recovery, an encrypted vault, a sorted Merkle tree, blocks, proof of work, and a peer process. It is not a public network. It does not issue anything of value. Devnet balances are test units. The devnet proof-of-work target is the maximum, which is not hashpower security and not finality.

`aegis net run` syncs pinned peers over TLS 1.3 with X25519MLKEM768 and ML-DSA-65. A private testnet genesis and install procedure are in `docs/TESTNET_DEPLOYMENT.md`. That procedure has not been run across separate physical networks from this tree. A public network and any mainnet are not implemented. See `docs/adr/` for the choices and the blockers.

## Assumptions that are not proofs

- Lattice ML-DSA and hash-based SLH-DSA fail independently. That is a review assumption.
- `fips204` 0.5.0 and `fips205` 0.5.0 match FIPS 204/205 and have not been independently audited. Tests cross-check them with RustCrypto `ml-dsa` 0.1.2 and `slh-dsa` 0.2.0-rc.5. The SLH crate is a release candidate and is not a consensus dependency. `oqs` 0.11.0 is not used: its bundled liboqs 0.13.0 has a non-conforming AVX2 ML-DSA verifier.
- A dual hash `SHA-384 || SHA3-384` is the commitment format. Concatenation is not a proof of every combined property.
- The local state file detects torn writes. It does not stop an operator from rewriting their own database.

## Build

Development test evidence and its limitations are recorded in
[`docs/VALIDATION_SUMMARY.md`](docs/VALIDATION_SUMMARY.md). Raw laboratory reports
and generated node credentials are private local files excluded from tracking.
Reviewed public reports and the publication workflow are in
[`docs/research/`](docs/research/README.md).
Current engineering priorities and acceptance criteria are in the
[`roadmap`](docs/ROADMAP.md).

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo test -p aegis-testkit
```

SLH-DSA-SHAKE-192s signatures are large and slow. The scenario test and the CLI walkthrough sign real ones. They do not use a fake verifier.

## Local walkthrough

`scripts/m1-walkthrough.sh` creates a temporary home directory, generates separate family keys, initializes a valueless devnet ledger, creates a second account, transfers 100 atomic units, rejects a replay, rejects an ML-DSA signature that lacks the SLH-DSA witness, rotates spend keys, rejects the old policy, mines through the 1440-block recovery timelock, and reads the state back in a new process. It prints each command's exit code. Secrets stay in the temporary directory. The mined blocks use the devnet maximum target.

Command spelling is in `docs/protocol/m1-cli.md`.

## Layout

`aegis-primitives`, `aegis-codec`, `aegis-crypto`, `aegis-policy`, `aegis-state`, `aegis-tree`, `aegis-ledger`, `aegis-storage`, `aegis-chain`, `aegis-network`, `aegis-wallet`, `aegis-node`, and `aegis-testkit`. Five-process Docker Compose is in `deploy/devnet`.

## License

Copyright 2026 Aegis contributors. Published by MIRE with the project owner's
authorization. Aegis is licensed under the [Apache License, Version 2.0](LICENSE).
See [NOTICE](NOTICE) for attribution. Third-party dependencies retain their own
licenses. The license permits commercial use and proprietary derivatives; it
does not require every derivative to publish its source code, and it does not
grant rights to MIRE's or Aegis's trademarks beyond the license's stated exceptions.
