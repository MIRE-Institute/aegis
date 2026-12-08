# Threat model (devnet scope)

This file restates the design spec's assumptions for the code that exists. It is not an audit.

## What version 1 aims to enforce

For a 2-of-2 policy, an authorization is valid only when both the lattice witness and the hash witness verify over the same intent bytes, the same role, the same network, the current nonce, and the current policy version and policy bind. A valid ML-DSA signature with a missing or invalid SLH-DSA signature is rejected. The same rule applies to recovery. A compromised spend policy cannot replace the recovery policy by itself.

The abstract model in `aegis-testkit` also checks the unpublished 2-of-3 predicate: one compromised or unavailable family neither steals funds nor stops an honest quorum. Protocol version 1 does not accept 2-of-3 policies.

## What this milestone does not enforce

- Hashpower security or finality. Local devnet proof of work uses the maximum target. Peers can sync that chain. Agreement among those peers is still not a claim about an open network.
- Availability after one family is lost. 2-of-2 fails closed.
- Safety against an adversary who can sign for every required family, or who controls the wallet host.
- Safety against a rewritten local database. The state file's hash detects accidents, not a malicious disk.
- Confidential amounts.
- Economic security. Devnet balances are valueless test units.
- Independence of the two families. That remains a review assumption.
- A public-web PKI. Peer authentication is a pinned ML-DSA certificate plus an fips204 signature over the TLS exporter. ADR 0013 records which parts rustls and aws-lc-rs provide.

## Keys

Keys for different families are generated with separate CSPRNG draws and stored in separate vault files. They are not derived from one mnemonic. Reusing a passphrase across vaults is still a correlation. Vault encryption is Argon2id plus XChaCha20-Poly1305 with the devnet KDF floor. That floor is not a mainnet parameter.

Private keys are not accepted on the RPC. The public RPC bind is loopback unless `--rpc-public` is set. Admin routes and `/metrics` are served only on a loopback socket. A public RPC socket does not mount them. Admin routes still require the token in `rpc.token`. Debug formatting of key types omits the secret. The transport seed in `peer.seed` is a peer identity, not an account vault. The binary does not read `AEGIS_ACCEPT_ALL`.

## Verification boundary

`aegis_ledger::apply` verifies signatures. `effect_*` does not. The `aegis` binary only applies transactions through `apply`. The environment variable `AEGIS_ACCEPT_ALL` is not read. Fault injection is not compiled into the binary.

The recovery fault matrix targets each authorization and replacement-key proof
witness with valid other witnesses, modeling each signature-family compromise
separately. Its dual-compromise controls exist only in the isolated unit-test
harness. The ordinary-library `production_recovery` integration test rejects
each invalid witness with attempted bypass environment variables set. These
finite tests do not prove family independence or resilience to a simultaneous
failure of commitments, key generation, or the wallet host.
