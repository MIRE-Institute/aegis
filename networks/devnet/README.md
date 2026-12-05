# Devnet parameters

These values are compiled into protocol version 1 and written into `genesis.bin` by `aegis devnet init`. They are not mainnet parameters.

| Parameter | Value |
|---|---|
| Network id | `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!` (32 bytes) |
| Address prefix | `aegisdev` |
| Protocol version | 1 |
| Active algorithms | ML-DSA-65 (`0x0001`), SLH-DSA-SHAKE-192s (`0x0002`) |
| Policy floor | 2-of-2, one lattice key and one hash key |
| Recovery timelock | 1440 height units |
| Expiry window | 1440 |
| Fee schedule | all zeros |
| Fee sink | genesis treasury |
| Supply | the allocation passed to `devnet init` |
| Target block interval | not implemented (no blocks) |

Height advances only through `aegis chain advance-height`. That command is a local harness.
