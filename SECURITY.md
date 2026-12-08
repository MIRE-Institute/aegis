# Security

Aegis is not audited and not safe for assets. The M1 threat model is `docs/security/threat-model.md`.

Do not send vulnerability reports that include mainnet keys: there is no mainnet. Until the owner publishes a contact, reports belong in a private channel they choose. This file does not invent an address.

## Out of scope for the current tree

- Unapproved attacks on running nodes or third-party infrastructure. Resource
  exhaustion experiments require an explicitly authorized, bounded laboratory
  environment; the repository's loopback tests use disposable nodes.
- Economic attacks. The devnet has no value.
- A claim that two signatures imply device separation.

## In scope

- Peer authentication, connection lifecycle, and bounded unauthenticated
  resources. ADRs 0014 and 0015 describe current per-session and admission limits
  and their remaining availability limitations.

- Authorization that accepts one signature family as sufficient.
- Replay across networks, accounts, nonces, or policy versions.
- Supply creation outside the genesis allocation.
- A release flag or environment variable that disables verification. The binary does not have one.
