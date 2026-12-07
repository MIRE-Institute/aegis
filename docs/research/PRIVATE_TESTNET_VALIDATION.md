# Private testnet validation

Public edition, prepared 2026-12-07 from the preserved private report. Machine
labels, network addresses, operator names and local deployment paths have been
replaced with generic descriptions. Angle-bracket placeholders are not runnable
addresses or paths. Measurements and historical failures are retained. Commit IDs
refer to the original recorded history; see [provenance](README.md) for the
rewritten equivalents. This chronological record contains superseded observations;
see [current validation summary](../VALIDATION_SUMMARY.md) for later results.

Recorded on 2026-12-06 from one Linux host. The commands below ran against the working tree that adds the private-testnet network id, the loopback admin listener, frame classification, and `deploy/testnet`. No commit of that tree is implied by this note.

Separate physical machines and separate internet connections were not used. The acceptance criterion for a geographically distributed private testnet is therefore not met by this record. `../TESTNET_DEPLOYMENT.md` is the procedure an operator would follow on those machines. This file is what was actually executed here.

## Release binary

`scripts/release-checksum.sh` printed:

```text
e1864c4014306e87ec1d215971d693cdf85775d89bdae163ac85464e15d71428  target/release/aegis
```

`sha256sum target/release/aegis` reproduced that digest. `strings` on the same file found no `AEGIS_ACCEPT_ALL`, `ACCEPT_ALL`, or `mock verifier`. The unit test `accept_all_environment_variable_does_not_weaken_verification` sets that variable and still receives `CryptoError::BadSignature` for a forged ML-DSA-65 signature. Consensus verification stays on fips204 0.5.0 and fips205 0.5.0. `aegis-testkit` is not linked into the binary.

The checksum is the artifact of this build. It is not a claim that every compiler emits identical bytes. The container image in `deploy/testnet/Dockerfile` was not built, and `deploy/testnet/compose.yaml` was not started.

## Regression

`cargo clippy --workspace --all-targets --offline -- -D warnings` passed.

A workspace `cargo test --offline` run excluded `hedged_slh_signature_verifies`, `m1_real_signatures_recovery_and_restart`, and `five_processes_reorg_on_work_and_restart`. Those three are the slow SLH-DSA paths and the five-process reorg. The filtered run reported no failures. Inside it, `aegis-network` `cluster` finished in 4.37 seconds and `aegis-node` `five` finished in 2.66 seconds. The `aegis-testkit` model tests in that sweep were the three abstract family predicates. The real-signature testkit scenario stayed filtered.

`cargo test --release -p aegis-node --test reorg -- --test-threads=1` then ran `five_processes_reorg_on_work_and_restart` to completion in 27.06 seconds. That run did not use `--nocapture`, so it did not print new tip ids. The structural results recorded in `docs/research/DISTRIBUTED_DEVNET_VALIDATION.md` are from the earlier `--nocapture` run of the same test. This later run confirms the test still passes after the testnet binary changes. It does not replace those tip ids.

`cargo test --release -p aegis-crypto -- hedged_signature_verifies_and_context_is_bound hedged_slh_signature_verifies` finished both tests in 9.78 seconds together. That figure is the pair. It is not a per-algorithm latency, and it is not a single-signature benchmark.

## Network identity

`a_devnet_transaction_cannot_apply_on_the_testnet` seals a devnet transfer and applies the same bytes to a state whose network id is `AEGIS-TESTNET-NETWORK-ID-V1!!!!!`. `apply` returns `LedgerError::Network`. The same bytes on the devnet state do not fail with `Network`. The check is inside structural precheck, before signature verification. Address prefixes are `aegisdev` and `aegistest`. Both ids are 32 explicit ASCII bytes and differ from each other.

## Disconnects and protocol violations

`bad_frames` on the status document is `peer_disconnects + protocol_violations`. Older readers that only know `bad_frames` still parse. The two counters are separate.

`classify_io` maps `UnexpectedEof`, `ConnectionReset`, `ConnectionAborted`, `BrokenPipe`, `NotConnected`, and `TimedOut` to a disconnect. Other I/O errors, including an illegal length (`InvalidData`), are violations. A handshake timeout is a disconnect. A decode failure on an established session is a violation. Pause and partition close the local session without counting. The remote reader counts a disconnect.

`read_frame` rejects a length of 0 or a length above `MAX_BLOCK_BYTES + 64 KiB` before it allocates the body. The unit test writes `u32::MAX` as a length and expects `InvalidData` classified as a violation. The cluster test opens a TCP socket, writes that length, and checks that the node stays at its tip while `bad_frames` is at least 1.

Each connection accepts at most 64 frames per second. Excess is a violation and the session drops. Public RPC is limited to 60 requests per second. Handshake, outbound, inbound, and per-address caps are 32, 8, 16, and 8. The per-address cap stays at 8 because five loopback peers share `127.0.0.1`.

The pause step in the earlier reorg capture raised the summed `bad_frames` by 4, one closed socket per peer of the paused node. `invalid_blocks` and `rejected_hellos` stayed 0. Those closes are disconnects under the current classification, not rejected blocks.

## Administrative RPC

`check_admin_bind` rejects `0.0.0.0:9733` and accepts `127.0.0.1:9733` and `[::1]:9733`. When the public RPC flag is set, or the RPC address is not loopback, `/admin/*` and `/metrics` are bound on a second loopback listener. A loopback RPC address that is the same as the admin address keeps one listener, which is what the existing process tests use when they `POST /admin/mine` to the RPC port. Health stays on the public router: `ok`, `height`, and `synced`. Metrics are Prometheus text on the admin router.

## Connectivity that this host can exercise

The five-process tests cover, on loopback, with separate home directories and no copied block files:

- A paused node holds its tip while the others mine, then rejoins.
- A partition lets two groups mine, then reconnects onto the chain with greater cumulative work.
- Processes killed and started again reopen the same tip from their own disks.
- A new process bootstrapped with genesis and the height-0 snapshot only reaches that tip through the peer protocol.

`tc qdisc add dev lo root netem delay 50ms loss 1%` returned `RTNETLINK answers: Operation not permitted` (exit 2), including when the command ran outside the sandbox. This host cannot inject delay or loss on `lo`. Packet loss, wide-area latency, and a sustained signed-transaction soak were not measured. CPU, RSS, disk, and bandwidth under that soak were not measured.

## What remains

An operator who follows `../TESTNET_DEPLOYMENT.md` on more than one machine, over more than one internet connection, and who then compares height, tip, and state commitment, is the measurement this file does not contain. Testnet units stay valueless. The published testnet schedule uses the devnet consensus parameters, including subsidy 0 and a half-life of 172800 seconds. The 30-second half-life appears only in the reorg-test genesis so one block can be worth more than one unit of work. Seeds have no ledger authority. A person who can rewrite a disk can rewrite that disk.
