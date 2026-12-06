# Threat model (M1 scope)

This file restates the design spec's assumptions for the code that exists. It is not an audit.

## What version 1 aims to enforce

For a 2-of-2 policy, an authorization is valid only when both the lattice witness and the hash witness verify over the same intent bytes, the same role, the same network, the current nonce, and the current policy version and policy bind. A valid ML-DSA signature with a missing or invalid SLH-DSA signature is rejected. The same rule applies to recovery. A compromised spend policy cannot replace the recovery policy by itself.

The abstract model in `aegis-testkit` also checks the unpublished 2-of-3 predicate: one compromised or unavailable family neither steals funds nor stops an honest quorum. Protocol version 1 does not accept 2-of-3 policies.

## What this milestone does not enforce

- Agreement between two machines. There is no network. Local devnet proof of work uses the maximum target, so it is not hashpower security and not finality.
- Availability after one family is lost. 2-of-2 fails closed.
- Safety against an adversary who can sign for every required family, or who controls the wallet host.
- Safety against a rewritten local database. The state file's hash detects accidents, not a malicious disk.
- Post-quantum transport, confidential amounts, or finality.
- Economic security. Devnet balances are valueless test units.
- Independence of the two families. That remains a review assumption.

## Keys

Keys for different families are generated with separate CSPRNG draws and stored in separate vault files. They are not derived from one mnemonic. Reusing a passphrase across vaults is still a correlation. Vault encryption is Argon2id plus XChaCha20-Poly1305 with the devnet KDF floor. That floor is not a mainnet parameter.

Private keys are not accepted on a network API. M1 has no RPC. Debug formatting of key types omits the secret.

## Verification boundary

`aegis_ledger::apply` verifies signatures. `effect_*` does not. The `aegis` binary only applies transactions through `apply`. The environment variable `AEGIS_ACCEPT_ALL` is not read. Fault injection is not compiled into the binary.
