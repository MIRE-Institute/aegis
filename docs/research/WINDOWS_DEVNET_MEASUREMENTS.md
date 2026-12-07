# Windows devnet measurements

Public edition, prepared 2026-12-07 from the preserved private report. Machine
labels, network addresses, operator names and local deployment paths have been
replaced with generic descriptions. Angle-bracket placeholders are not runnable
addresses or paths. Measurements and historical failures are retained. Commit IDs
refer to the original recorded history; see [provenance](README.md) for the
rewritten equivalents. This chronological record contains superseded observations;
see [current validation summary](../VALIDATION_SUMMARY.md) for later results.

Recorded on 2026-12-07 from this Windows machine (`Windows workstation`) and from the peer port of `ARM64 node` (`<ARM64-node-address>:7443`). Fedora (`<Linux-workstation-address>:7443`) was not accepting connections.

Devnet units are valueless and must not be described as money. The proof-of-work target on a devnet genesis is the maximum. That is not hashpower security and not finality. A local operator can rewrite their own disk. This note is a measurement record for a technical paper. It is not a claim that a public currency exists.

## What was running

The workspace tests ran with `cargo test --workspace --no-fail-fast` on rustc 1.100.1, debug profile. One SLH-DSA-SHAKE-192s sign-and-verify in that profile took 1033.13 seconds.

A separate debug build of `aegis` initialized a new devnet under `<Windows-node-home>` and mined on loopback. It is not a peer of `ARM64 node`. Joining that chain needs `ARM64 node`'s genesis and a pin installed on `ARM64 node`. SSH to `<operator>@<ARM64-node-address>` was rejected (`publickey,password`), and `ARM64 node` does not publish status RPC.

`ARM64 node` was listening on TCP 7443. Public RPC ports 9732 and 9733 were closed on the earlier probe and were not reopened for this run.

## Suite, as far as it got

| Crate | Result |
|---|---|
| `aegis-chain` lib | 8 passed, `torn_tip_keeps_the_previous_commit_and_total_loss_stops` failed |
| `aegis-codec` | 4 passed |
| `aegis-crypto` | 6 passed, 1033.13 s, almost all of it `hedged_slh_signature_verifies` |
| `aegis-ledger` | 5 passed |
| `aegis-network` lib | 8 passed, including classical groups and TLS 1.2 not offered |
| `aegis-network` `cluster` | failed in `Store::create` |
| `aegis-node` `five` | failed in `Chain::initialize` |
| `aegis-node` `reorg` | still inside `five_processes_reorg_on_work_and_restart` when this note was written |

The three disk failures were `os error 5`, access denied, from flushing a directory handle. After `sync_dir` opened the directory with backup semantics and treated Windows errors 1 and 5 as a finished flush, these two tests passed on the same machine:

- `aegis-storage` `torn_primary_falls_back_to_backup_and_total_loss_halts`
- `aegis-chain` `torn_tip_keeps_the_previous_commit_and_total_loss_stops`

The file bytes are still synced before the rename. A leftover temporary file is what the next open recovers. The in-flight `reorg` process is the binary from before that change, so it will hit the same access-denied path if it reaches `Chain::initialize`.

Packages not yet started when the reorg test was still in setup: `aegis-policy`, `aegis-primitives`, `aegis-state`, `aegis-storage`, `aegis-testkit`, `aegis-tree`, `aegis-wallet`.

## Local miner

Genesis allocation 1000000 atomic units, one account, fee base 0, subsidy 0, recovery timelock 1440 blocks, protocol version 1. Network id bytes are the ASCII value `AEGIS-DEVNET-NETWORK-ID-V1!!!!!!`. Target was 48 `0xff` bytes. Work at height 0 was 0.

| Step | Wall time |
|---|---|
| ML-DSA-65 spend key | 242 ms |
| SLH-DSA-SHAKE-192s spend key | 26.1 s |
| ML-DSA-65 recovery key | 226 ms |
| SLH-DSA-SHAKE-192s recovery key | 25.7 s |
| `devnet init` (proofs of possession) | 550.1 s |
| `chain status` at height 0 | 56 ms |

`net run --mine --mine-interval-ms 2000` bound listen `127.0.0.1:17443` and RPC `127.0.0.1:19735`. Peers stayed 0. Synced stayed true. From height 4 to height 11 the samples were 2.03 seconds apart, and the little-endian work integer increased by 1 each block (`04` through `0b`). That matches the maximum target: one proof check, one unit of work, paced by the interval rather than by a search.

Registry lengths used by the binary: ML-DSA-65 public key 1952 bytes, signature 3309 bytes. SLH-DSA-SHAKE-192s public key 48 bytes, signature 16224 bytes. ML-DSA-87 and SLH-DSA-SHA2-192s are reserved and disabled.

## Listener on ARM64 node, Fedora down

Forty-eight silent TCP connections: 32 stayed open through a 0.4 second read, 16 were closed by the node. The cap in this tree is `MAX_HANDSHAKES = 32`. With Fedora up, the same measurement the night before held 31.

A one-byte write was still held at 3 seconds. A silent connection was closed at 9998 ms. A 64 KiB write of zeros was reset. A classical TLS client ended with `UNEXPECTED_EOF_WHILE_READING`. After those probes, a new silent connection was held again.

## Local RPC checks

Against `127.0.0.1:19735` while mining:

| Call | Result |
|---|---|
| `POST /tx` with `not-a-transaction` | 422, body `rejected` |
| `POST /admin/mine` with no bearer token | 401 |
| 120 `GET /health` in 1.79 s | 116 times 200, 4 times 429 |
| `GET /status` after that burst | height 13, peers 0, mempool 0, invalid txs 0, not paused |

The public limiter allows 60 requests in a one-second window. This client sat just above that, so only the extra calls in the hot window were refused. Height kept increasing through the burst.

## Adversarial checks

These were open at the time of the first listener note. The ones that now have an in-process result are listed with that result. None of them is a power-loss proof or a claim of settlement.

| Check | Result |
|---|---|
| Pin this machine and bootstrap from `ARM64 node` genesis | Done. Both nodes settled at height 693 on tip `c3e59f33…0110`. |
| Two miners, then the same parent | Done. Recorded under "Two miners". |
| Single-family witness, spent nonce, cross-network transaction, unchanged spend policy, recovery with no pending request | `aegis-ledger` unit tests pass. Balances do not move. |
| Mempool 32 per account and 128 MiB | `quota_allows` rejects at those bounds. The 128 MiB pool was not filled with real transactions. |
| Frame length above 4 MiB + 64 KiB | `read_frame` returns `InvalidData` and does not allocate the body. |
| 40 silent handshakes against one local node | `handshake_cap_closes_connections_past_the_limit` passed. Open sockets stayed at or under 32. |
| Unpinned dial counted on the live `ARM64 node` node | Not run. |
| Partition of the live Windows/`ARM64 node` pair, then reconnect | Not run. The local five-node test partitions and rejoins. |

## Joined to ARM64 node

SSH as `<operator>` on `ARM64 node`. The process is `aegis --home <node-home> net run` in container `aegis`, data directory `<private-node-data>`. Its network id is `AEGIS-TESTNET-NETWORK-ID-V1!!!!!`, not the devnet id used by the earlier local miner.

`net bootstrap --from <node-home>` inside the container wrote a height-0 home. That home was copied here as `<Windows-node-home>`. Vaults, `peer.seed`, `peer.key.der`, `rpc.token`, and the passphrase were not copied. This machine's existing transport identity was copied in from `<Windows-node-home>`, and `ARM64 node`'s certificate was written under `pins/`. `POST /admin/seed` on `ARM64 node`'s loopback admin port returned `200 ok`. The separate devnet miner on this machine was stopped so the same peer id was not running twice.

Before `net run`, `chain status` on the new home was height 0, work 0, tip `ea17d7cf…`. The node listened on `0.0.0.0:17444` and did not mine. It dialed `<ARM64-node-address>:7443`.

Catch-up from 0 to the live tip took under two minutes. The session dropped and redialed during the download. Local `protocol_violations` rose into the 30s while height was still climbing, and `peers` was often 0 between samples. One sample showed `peers` 1 and `synced` false, which is the behind-a-peer state. At the settled sample both nodes reported:

| | Windows | ARM64 node |
|---|---|---|
| height | 693 | 693 |
| tip | `c3e59f33…0110` | `c3e59f33…0110` |
| state | `09dbcfc7…` | `09dbcfc7…` |
| peers | 1 | 1 |
| synced | true | true |
| work | `b502…` (693) | `b502…` (693) |

`rejected_hellos` on `ARM64 node` stayed 0. The pinned certificate was accepted.

## Two miners

The Windows process was restarted with `--mine --mine-interval-ms 20000`. `ARM64 node` stayed at 60 seconds. Both were on the testnet tip.

For about 156 seconds the heights moved from 704 to 715 together. About 11 new blocks in that window is the sum of the two timers. `invalid_blocks` stayed 0. One sample had `ARM64 node` at 711 and Windows at 710. About 11 seconds later both reported `ARM64 node`'s tip. Each miner extended the tip it had already seen, so those blocks stacked.

Both were then told to mine parent `10dbf8d8…` at height 723, timestamp `1700043320`. The same nonce produced identical bytes, and `ARM64 node` returned `duplicate block`. Nonce 1 on Windows and nonce 2 on `ARM64 node` produced two blocks at height 724:

| Miner | Block |
|---|---|
| Windows | `ef2d1942…` |
| ARM64 node | `7ae8bf33…` |

The first sample was a split at height 724. The next sample both nodes had `7ae8bf33…`. The blocks had equal work. The smaller block id won, and Windows dropped `ef2d1942…`. That is one kept block. The work was not added together.

A later status read on the Windows miner was height 726, one peer, synced, tip `d0f60f8c…`. The process was still running during the release benchmarks below (about 42 seconds of accumulated CPU time). It was not saturating the machine.

## Storage durability

The first `sync_dir` change treated Windows errors 1 and 5 from `FlushFileBuffers` on a directory as success. That is removed. A failed flush is not a durable directory entry.

`durability_guarantee()` on Windows:

- Payload: `CreateFile` with `FILE_FLAG_WRITE_THROUGH`, then `FlushFileBuffers` on that write handle, before the name is published. Failure aborts the commit.
- Directory: not flushed. `sync_directory` returns `DirectoryFlushUnsupported`. Errors 1 and 5 are not mapped to `Ok`.
- Rename: `std::fs::rename` in the same directory. This crate forbids unsafe code, so it does not call `MoveFileExW` with `MOVEFILE_WRITE_THROUGH`. `open` recovers a flushed temporary file when the new name is missing.
- `power_loss_proven_by_tests` is false.

Unix still `sync_all`s the parent directory and returns that error on failure.

| Test | What it does | What a pass establishes |
|---|---|---|
| `torn_primary_falls_back_to_backup_and_total_loss_halts` | Rewrites `state.bin` in process, then rewrites both copies | Recovery order. Simulated crash image. |
| `simulated_crash_images_recover_tmp_or_backup_and_skip_bad_magic` | Stops after the payload flush, after the backup rename, then corrupts the tip magic and removes `state.bin` | The loader's preference for primary, then tmp, then backup. Simulated. |
| `directory_flush_is_not_treated_as_success_when_unsupported` | Calls `sync_directory` | On Windows the result is `DirectoryFlushUnsupported`. It does not prove a flush. |
| `abrupt_termination_after_a_flushed_payload_keeps_the_previous_commit` | Child calls `TerminateProcess` via `child.kill()` after the payload flush returns | The previous commit is what `open` reads. Process death, not a power cut, and not a torn sector. |

`aegis-chain` `torn_tip_keeps_the_previous_commit_and_total_loss_stops` is the same class of simulated image. It is included in the workspace suite below.

## Sync counters

During the join, Windows `protocol_violations` rose into the 30s while height was still climbing. `rejected_hellos` on `ARM64 node` stayed 0. The old counter stored every I/O error that was not a clean close, including TLS record errors, in `protocol_violations`.

Status and `/metrics` now keep separate counters:

| Counter | What increments it |
|---|---|
| `peer_disconnects` | Clean close, reset, or a silent peer |
| `timeouts` | Handshake, write, and block-request timers |
| `tls_errors` | TLS handshake or record failure |
| `malformed_frames` | Illegal length or undecodable frame bytes |
| `peer_violations` | An authenticated peer exceeded the frame rate or sent a message this process rejected |
| `protocol_violations` | `malformed_frames + peer_violations` |
| `bad_frames` | `peer_disconnects + protocol_violations` |

A block-request timeout while catching up is a timeout. Bytes that arrive before a ClientHello are a TLS error. The five-node test writes `u32::MAX` on a raw socket and asserts `tls_errors` increases and `malformed_frames` does not. Honest catch-up is one headers frame plus at most four block frames per round, under the 64 frame/s cap, so that cap is not what produced the morning count.

The morning count was repeated after the split. The result is in the later section: the new client recorded those catch-up events as `peer_violations`, with `tls_errors`, `timeouts`, `malformed_frames`, and `peer_disconnects` left at 0.

## Release measurements

Windows, 2026-12-07. rustc 1.100.1 (`20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`, 2026-11-25), host `x86_64-pc-windows-msvc`, LLVM 23.1.5. CPU Intel Core i5-9400F at 2.90 GHz (`Intel64 Family 6 Model 158 Stepping 10`). Release profile is the Cargo default: `opt-level = 3`, no LTO, `codegen-units = 16`. `debug_assertions=false`. No `RUSTFLAGS`. `fips204` 0.5.0 and `fips205` 0.5.0. The active registry is still ML-DSA-65 and SLH-DSA-SHAKE-192s. SHAKE-192f and SHA2-192s were called through `fips205` only.

`param-bench`, 11 ML-DSA samples and 3 SLH samples. Median is the middle sample. Max is the slowest sample, not a percentile from a long run.

| Algorithm | Op | n | Median | Max | Size |
|---|---|---|---|---|---|
| ML-DSA-65 | keygen | 11 | 0.265 ms | 1.145 ms | 1952 |
| ML-DSA-65 | sign | 11 | 0.941 ms | 1.212 ms | 3309 |
| ML-DSA-65 | verify | 11 | 0.195 ms | 0.221 ms | 3309 |
| SLH-DSA-SHAKE-192s | keygen | 3 | 428.957 ms | 460.501 ms | 48 |
| SLH-DSA-SHAKE-192s | sign | 3 | 3872.463 ms | 3897.807 ms | 16224 |
| SLH-DSA-SHAKE-192s | verify | 3 | 3.089 ms | 3.165 ms | 16224 |
| SLH-DSA-SHAKE-192f | keygen | 3 | 6.775 ms | 7.250 ms | 48 |
| SLH-DSA-SHAKE-192f | sign | 3 | 171.558 ms | 172.107 ms | 35664 |
| SLH-DSA-SHAKE-192f | verify | 3 | 8.973 ms | 9.229 ms | 35664 |
| SLH-DSA-SHA2-192s | keygen | 3 | 323.911 ms | 435.907 ms | 48 |
| SLH-DSA-SHA2-192s | sign | 3 | 2576.285 ms | 3564.976 ms | 16224 |
| SLH-DSA-SHA2-192s | verify | 3 | 3.178 ms | 3.703 ms | 16224 |

`auth_bench` is one release process, active algorithms only. Two key generations, then one signature each. These are the samples, not a median.

| Op | Time | Size |
|---|---|---|
| ML-DSA-65 keygen | 1.047 ms, 0.281 ms | 1952 |
| SLH-DSA-SHAKE-192s keygen | 415.549 ms, 414.214 ms | 48 |
| PopSpend ML-DSA-65 | 1.247 ms | 3309 |
| PopSpend SLH-DSA-SHAKE-192s | 4284.203 ms | 16224 |
| PopRecovery SLH-DSA-SHAKE-192s | 4309.679 ms | 16224 |
| PopRecovery ML-DSA-65 | 0.969 ms | 3309 |
| `establish` (account initialization, verifies the four pops) | 7.782 ms | |
| Transfer sign, ML-DSA-65 | 0.746 ms | 3309 |
| Transfer sign, SLH-DSA-SHAKE-192s | 4266.916 ms | 16224 |
| `apply` (both verifications) | 3.357 ms | |

Linux numbers are in the later section. Fedora was still off, and this PC has no WSL distribution, so the release benches ran on `ARM64 node`.

## Fault injection

`verify_under_fault` exists only in the `aegis-crypto` unit-test build. Forcing the hash family still leaves a bad ML-DSA signature rejected. Forcing the lattice family still leaves a wrong-length SLH signature rejected before SLH-DSA verification. Forcing both accepts a correct-length garbage ML-DSA signature. `verify` on that same signature still returns `BadSignature`. `AEGIS_FAULT_INJECTION` and `AEGIS_ACCEPT_ALL` do not change `verify`.

`crates/aegis-crypto/tests/production_path.rs` links the library without `cfg(test)` and asserts `fault_injection_compiled_in()` is false.

## Commands

```text
cargo fmt --all
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo clippy -p aegis-crypto --features param-bench --all-targets --offline -- -D warnings
cargo test --workspace --offline --no-fail-fast
cargo run -p aegis-crypto --release --features param-bench --bin param-bench --offline
cargo run -p aegis-ledger --release --bin auth_bench --offline
```

`cargo fmt --all -- --check` and both clippy commands completed with no warnings on this machine. `cargo test --workspace --offline --no-fail-fast` then exited 0 after 113 minutes. 66 tests passed, 0 failed. `aegis-wallet` has no unit tests; its harness ran and reported 0. The long debug runs were `hedged_slh_signature_verifies` (1033.61 s), `five_processes_reorg_on_work_and_restart` (1983.89 s), and `m1_real_signatures_recovery_and_restart` (3729.21 s).

Parent of this work: `6a9ffd8`. The workspace suite ran against `c54d27a` on `stabilize/cross-platform`, which was cut from `dev` at `6a9ffd8`.

## What this does not show

Subsidy is 0. Fees on this genesis are 0. Several blocks at the maximum target are not a market, not hashpower security, and not finality. A local operator can rewrite their own disk. Equal-work fork choice kept one of the two height-724 blocks. Agreement between the pinned Windows node and `ARM64 node` is still not settlement. The Windows directory rename is not `MOVEFILE_WRITE_THROUGH`. `aegis-storage` forbids `unsafe_code`, so this tree still does not call `MoveFileExW`. `durability_guarantee().power_loss_proven_by_tests` stays false. The workspace suite on this branch exited 0; that is a debug-profile run, not a second release run of the signature benchmarks. The live `ARM64 node` container was not rebuilt, so its `/status` JSON still has the combined counters.

## Later the same day

Branch `fix/stabilization-evidence`, cut from `dev` at `4397b35`. Fedora (`<Linux-workstation-address>`) timed out on SSH. This PC has no WSL distribution. The Linux benches ran on `ARM64 node`.

### Release benches on the Pi

Raspberry Pi 4 Model B Rev 1.5, CPU part `0xd08` (Cortex-A72), 4 cores. `rustc` 1.100.1 (`20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`, 2026-11-25), host `aarch64-unknown-linux-gnu`, LLVM 23.1.5. `debug_assertions=false`. Image `rust:1.100.1-bookworm`, `CARGO_BUILD_JOBS=3`, container limited to 3 CPUs. The testnet miner and the other laboratory containers were up. This is not an idle-machine number.

The binary is commit `4397b35`. The active registry was still ML-DSA-65 and SLH-DSA-SHAKE-192s. SHAKE-192f and SHA2-192s were called through `fips205` only.

`param-bench`, same sample counts as the Windows table. Median is the middle sample. Max is the slowest sample.

| Algorithm | Op | n | Median | Max | Size |
|---|---|---|---|---|---|
| ML-DSA-65 | keygen | 11 | 0.749 ms | 1.217 ms | 1952 |
| ML-DSA-65 | sign | 11 | 3.542 ms | 4.908 ms | 3309 |
| ML-DSA-65 | verify | 11 | 0.556 ms | 0.588 ms | 3309 |
| SLH-DSA-SHAKE-192s | keygen | 3 | 909.797 ms | 911.649 ms | 48 |
| SLH-DSA-SHAKE-192s | sign | 3 | 8312.485 ms | 8330.578 ms | 16224 |
| SLH-DSA-SHAKE-192s | verify | 3 | 6.810 ms | 6.941 ms | 16224 |
| SLH-DSA-SHAKE-192f | keygen | 3 | 14.173 ms | 14.186 ms | 48 |
| SLH-DSA-SHAKE-192f | sign | 3 | 371.460 ms | 372.208 ms | 35664 |
| SLH-DSA-SHAKE-192f | verify | 3 | 19.904 ms | 20.161 ms | 35664 |
| SLH-DSA-SHA2-192s | keygen | 3 | 411.425 ms | 411.785 ms | 48 |
| SLH-DSA-SHA2-192s | sign | 3 | 3946.263 ms | 3954.857 ms | 16224 |
| SLH-DSA-SHA2-192s | verify | 3 | 3.250 ms | 3.292 ms | 16224 |

`auth_bench` on the same machine, active algorithms only. Two key generations, then one signature each.

| Op | Time | Size |
|---|---|---|
| ML-DSA-65 keygen | 1.193 ms, 0.834 ms | 1952 |
| SLH-DSA-SHAKE-192s keygen | 911.078 ms, 910.503 ms | 48 |
| PopSpend SLH-DSA-SHAKE-192s | 9238.593 ms | 16224 |
| PopSpend ML-DSA-65 | 3.982 ms | 3309 |
| PopRecovery ML-DSA-65 | 7.408 ms | 3309 |
| PopRecovery SLH-DSA-SHAKE-192s | 9225.835 ms | 16224 |
| `establish` | 15.876 ms | |
| Transfer sign, SLH-DSA-SHAKE-192s | 9207.132 ms | 16224 |
| Transfer sign, ML-DSA-65 | 2.293 ms | 3309 |
| `apply` | 8.253 ms | |

### Unpinned dial, then a pinned cert on the wrong chain

The Windows release binary was `target\release\aegis.exe` from this tree. `ARM64 node` was still the container started 14 hours earlier. Its `/status` object has `rejected_hellos`, `peer_disconnects`, and `protocol_violations`. It does not have `tls_errors`, `timeouts`, `malformed_frames`, or `peer_violations`.

A fresh identity, bootstrapped to `ARM64 node`'s height-0 testnet snapshot and given `ARM64 node`'s public pin, dialed `<ARM64-node-address>:7443`. That certificate is not in `ARM64 node`'s seed list. After a 25 second quiet interval (`rejected_hellos` 0, `protocol_violations` 15476, `peer_disconnects` 451), the dial ran for 30 seconds.

| Side | Result |
|---|---|
| New client | `tls_errors` 7, `peer_disconnects` 1, `timeouts` 0, `malformed_frames` 0, `peer_violations` 0, `rejected_hellos` 0, `protocol_violations` 0, height 0, peers 0 |
| `ARM64 node` | `rejected_hellos` stayed 0, `peer_disconnects` stayed 451, `protocol_violations` 15476 → 15484 |

An unpinned certificate dies in TLS. On this client that is `tls_errors`. On the running `ARM64 node` image those failures still land in `protocol_violations`. `rejected_hellos` does not move.

The pinned Windows identity was then started on a height-0 copy of the old devnet ledger (`AEGIS-DEVNET-NETWORK-ID-V1!!!!!!`) and pointed at `ARM64 node` (`AEGIS-TESTNET-NETWORK-ID-V1!!!!!`). TLS completed. About 20 seconds later both sides reported `rejected_hellos` 6. The client's `tls_errors`, `peer_disconnects`, and `protocol_violations` stayed 0. `ARM64 node`'s `protocol_violations` stayed 15484 and its existing peer stayed up.

### Partition, then one chain again

`POST /admin/partition` on the Windows admin port, with a peer id that was not `ARM64 node`, returned `partition 1`. Both nodes were at height 1653, tip `80bd7c8fdad8`, peers 1. Windows `peer_disconnects` was 0. `ARM64 node` was at `rejected_hellos` 0, `peer_disconnects` 451, `protocol_violations` 15434.

Windows reported peers 0 and kept mining every 20 seconds. `ARM64 node` kept mining every 60 seconds and still reported peers 1. The heights split. Just before the clear: Windows height 1691, tip `97ea06ffde11`, work `9b060000` (1691). `ARM64 node` height 1665, tip `0713f0abdc7b`, work `81060000` (1665). `invalid_blocks` stayed 0 on both. `ARM64 node`'s `peer_disconnects` was still 451, so the admin call dropped Windows' peer entry and the remote socket did not close cleanly.

`POST /admin/partition` with an empty body returned `partition cleared`. Twenty seconds later Windows was still at peers 0 (height 1692) and `ARM64 node` was still at peers 1 (height 1666). Restarting the Windows process is what dropped the socket. The new process was the release binary, same home, same ports, mining every 20 seconds. Both sides then stood at height 1696, tip `d11e9985d280`, peers 1, `synced` true, `invalid_blocks` 0. `ARM64 node` `peer_disconnects` was 452. Height 1696 is the Windows side of the split, not `ARM64 node`'s height-1665 tip. Greater work won.

### Genesis catch-up with the split counters

The release miner was stopped. A new home was bootstrapped from that chain, which copies genesis and the height-0 snapshot only. The pinned Windows identity and `ARM64 node`'s public pin were copied in. `chain status` reported height 0 and the testnet network id. The process listened on `0.0.0.0:17444` and did not mine.

It reached `ARM64 node` at height 1703, tip `a77d4b167c76`, peers 1, `synced` true, `invalid_blocks` 0. While the height was still behind, samples often showed peers 0 and `synced` true. `synced` means no connected peer advertises a better tip.

Final client counters for that process: `tls_errors` 0, `timeouts` 0, `malformed_frames` 0, `peer_disconnects` 0, `rejected_hellos` 0, `peer_violations` 94, `protocol_violations` 94. Through the climb, `peer_violations` increased by about one per 18 blocks (234 blocks / 13, then 486 / 27, then 504 / 28). This run did not separate the 64 frame/s cap from a failed decode. Both increment `peer_violations` and close the session. `ARM64 node`'s `protocol_violations` stayed 15485 through the catch-up. Its `peer_disconnects` moved from 452 after the restart to 497 at height 1703.

The morning `protocol_violations` climb, on the pre-split counter, lines up with this class of event. It was not a TLS error and not a malformed frame on the client that has the split counters.

The Windows miner was started again from `<Windows-node-home>` with the release binary, `--mine-interval-ms 20000`. The height-0 rejoin home was left on disk and was not the process left running.

### Fedora peer port, 2026-12-07 18:45 UTC

`<Linux-workstation-address>:7443` accepts TCP. Port 22 does not, and port 9732 does not. SSH as `<operator>` is refused, so this machine still cannot read Fedora's `/status` or run the suite there. At the same time the Windows miner and `ARM64 node` were both height 1989, tip `f4e8586e645a`, peers 1. Fedora is listening and is not in that pair.
