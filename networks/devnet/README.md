# Devnet parameters

These values are compiled into protocol version 1 and written into `genesis.bin` by `aegis devnet init`. They are not mainnet parameters.

| Parameter | Value |
|---|---|
| Network id | `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!` (32 bytes) |
| Address prefix | `aegisdev` |
| Protocol version | 1 |
| Active algorithms | ML-DSA-65 (`0x0001`), SLH-DSA-SHAKE-192s (`0x0002`) |
| Policy floor | 2-of-2, one lattice key and one hash key |
| Recovery timelock | 1440 blocks |
| Expiry window | 1440 |
| Fee schedule | all zeros |
| Fee sink | genesis treasury |
| Block subsidy | 0 |
| Coinbase maturity | 100 blocks |
| Supply | the allocation passed to `devnet init` |
| Target block interval | 60 seconds, a target rather than a promise |
| ASERT half-life | 172800 seconds |
| Proof-of-work limit and genesis target | 48 bytes of `0xff` |
| Genesis time | `1700000000` |

`aegis chain mine` extends the local tip. `aegis net run` gossips that tip to pinned peers. The devnet target is the maximum, so this is not hashpower security and not finality. A local operator can rewrite the disk. Subsidy 0 is an explicit genesis field, not a monetary-policy decision. Mainnet parameters are not these values. Peer transport is ADR 0013.
