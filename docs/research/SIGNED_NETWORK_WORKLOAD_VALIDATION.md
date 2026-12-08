# Signed network workload validation

Date: 2026-12-07, America/New_York. Engineering evidence for a bounded laboratory
baseline. This is a self-run experiment, not independent validation.

## Scope and reproduction

The implementation is `70e4c4fbe031add506f85eeddce0f7f1fbc07b83`.
The source tree was committed before building; subsequent changes are report and
deployment documentation only. Both platforms use Rust 1.100.1
(`20ddd0171`, LLVM 23.1.5), locked dependencies and normal optimized release
binaries. Linux targets `aarch64-unknown-linux-gnu`; Windows targets
`x86_64-pc-windows-msvc`.

Windows 11 hardware is an Intel Core i5-9400F, six physical/logical cores, with
Python 3.14.4. Linux 6.18.50+rpt-rpi-v8 hardware is a Raspberry Pi 4 Model B Rev 1.5, four cores,
approximately 8 GB RAM, with Python 3.13.5. The Pi retains its existing laboratory
services and live miner during isolated validation. These hosts are not controlled
or identical benchmark environments.

See the [deployment guide](../TESTNET_DEPLOYMENT.md#disposable-signed-workload)
for commands. Run the full workspace release suite before the measurement. Use
normal binaries copied before test builds (Linux here), or rebuild them after
tests (Windows here), to avoid test-feature unification changing the artifact.
Record `AEGIS_BUILD_COMMIT` at compilation;
the driver requires matching fixture and node revisions and records SHA-256
checksums. Revision metadata is operator supplied, not cryptographic attestation.

The stdlib Python driver is
[`scripts/network-workload.py`](../../scripts/network-workload.py). Its SHA-256 is
`b85d227d5570516ada25fd2172cb28473e409a8d371dcd0819b7951fdef762d9` on Windows
and `1e97e8faced828ab46bcaee61cb03b29d17bc2dc57dea4400c7fa227f8213f03` on Linux
(the checkout uses CRLF on Windows and the source archive uses LF).
It starts and cleans up only its own disposable loopback nodes and byte-counting
TLS proxies. Output directories must be new and remain private. No live home,
account, credential or network configuration is used by the workload.

## Method

The fixture creates four independent dual-family key pairs for sender and
recipient spend/recovery policies, establishes genesis with genuine proofs of
possession, enrolls the recipient, and signs 40 sequential one-unit transfers.
Every transfer requires both ML-DSA-65 and SLH-DSA-SHAKE-192s. Transaction signing
and direct ledger application are timed separately; setup and genesis work are
excluded from those samples. These direct application timings include decoding,
policy and signature verification and state transition, not only cryptography.
Transfers are prepared in advance, so submission throughput excludes signing.

Two nodes connect with ordinary pinned hybrid TLS. The origin submits 32 queued
transfers, checks the 33rd is refused at the per-account quota, and mines the
burst. It also probes malformed input, a full-length invalid SLH signature, nonce
gap, duplicate and spent-nonce replay. It pauses the follower, submits and mines
eight more transfers with eight-second pacing, then resumes the follower and
joins a fresh genesis-only third node. All three must agree on tip and state
commitment, expected balances/nonce, empty pools, and zero invalid blocks and peer
violations. The configured target is maximum, with zero fees and subsidy; no
proof-of-work capacity or finality claim follows.

The burst timer includes submission, quota/duplicate probes and the mining RPC;
it is a single local trial. Paced admission-to-mine measures synchronous RPC
completion on the origin, not propagation or confirmation finality. Catch-up
includes reconnection and status polling, whose interval limits resolution.
There is no warm-up discard or repeated trial. Each latency series reports its
sample count, median and nearest-rank p95 where useful.

The CPU/RSS sampling loop waits two seconds between polls for each owned process;
query overhead lengthens the effective interval, especially with PowerShell on
Windows. CPU is the last observed cumulative process time; the short exit tail
may be missed. Peak RSS
uses the OS high-water value observed before exit. Proxies and the Python driver
are not included in node resource figures. TLS totals count each proxied byte
once, including setup and catch-up, excluding HTTP, TCP/IP headers and the extra
local proxy leg. Disk measurements sum logical home-file lengths, not physical
allocation, write amplification or power-loss durability.

## Validation-discovered repairs

The initial Windows workspace run failed the existing reorganization regression:
after chain convergence, a valid orphan remained only on losing-branch nodes.
Event-only inventory had no guaranteed retry. The repair refreshes tips and
advertises at most eight rotating pending IDs per session every five seconds,
only when the peer reports the same canonical tip. Existing byte budgets and
admission checks still apply. See [ADR 0016](../adr/0016-mempool-inventory-refresh.md).
A genuine-signature late-peer regression covers pending-pool discovery after
chain catch-up, mining and state-commitment agreement; a unit test covers rotation.

A later restart attempt exposed a Windows harness stdout race: its banner reader
dropped the pipe before the child finished printing. Both process harnesses now
continue draining after startup, and the reorg harness retains stderr/status
diagnostics. Deadlines and correctness assertions were not relaxed.

Initial sandbox loopback restrictions prevented socket tests; those checks ran
outside the sandbox. An early Pi builder invocation had an incorrect shell PATH;
it was corrected. The stale pre-repair builder was deliberately stopped without
touching the live node. The final builder uses one CPU and one compiler job.
The Pi kernel does not enforce Docker memory limits, so a supervisor stops only
the owned builder if available host memory drops below 1 GiB. These preparation
failures are distinct from the final source and measurements.

## Windows results

The complete locked Windows release suite passed **85 Rust tests**, with zero
failed, ignored or filtered tests. Both Python driver unit checks, workspace and
shared-fixture formatting, and strict workspace/all-target Clippy passed.

All 40 workload transfers succeeded. The quota and five invalid-input/replay
checks passed. All three nodes ended at height 10 with identical tip/state,
sender balance 998,960 and nonce 41, recipient balance 1,040, empty pools, and zero
invalid blocks, peer/protocol violations, timeouts and TLS errors.

| Metric | Windows observation |
|---|---:|
| ML-DSA signing, n=40, median / p95 | 1.073 / 2.302 ms |
| SLH-DSA signing, n=40, median / p95 | 5,071.114 / 5,818.973 ms |
| Direct ledger apply, n=40, median / p95 | 4.071 / 5.981 ms |
| Fixture setup / complete preparation | 31.509 / 237.983 s |
| Transfer bytes, 40 total | 805,040 B |
| Burst, 32 transfers, elapsed / rate | 3.904 s / 8.196 tx/s |
| Burst admission, n=32, median / p95 | 87.564 / 225.120 ms |
| Burst mining RPC, n=1 | 551.667 ms |
| Peak queued pool | 32 tx / 644,032 B |
| Paced phase, eight transfers | 64.004 s / 0.124992 tx/s |
| Paced admission, n=8, median / p95 | 11.640 / 29.537 ms |
| Paced admission through mining RPC, n=8, median / p95 | 64.228 / 90.374 ms |
| Paused-follower reconnection and catch-up, n=1 | 1,965.138 ms |
| Genesis-only join and catch-up, n=1 | 554.584 ms |
| Total forwarded peer TLS bytes | 2,707,510 B |
| Origin / follower / late home growth | 909,816 / 904,073 / 993,990 B |

Disk baselines differ: origin/follower are sampled after enrollment at height 1;
the late node is sampled at height 0. Final home sizes were 1,060,285 / 1,054,542 /
1,054,542 B. Randomized keys/signatures and transient pool reconciliation can
change exact growth and bandwidth across runs.

| Process | Samples | Last sampled CPU seconds | Observed peak RSS bytes |
|---|---:|---:|---:|
| Fixture | 86 | 186.281 | 6,553,600 |
| Origin | 27 | 2.766 | 16,023,552 |
| Follower | 27 | 2.250 | 15,015,936 |
| Late joiner | 1 | 0.359 | 14,397,440 |

No sampling errors were recorded. The late joiner has just one sample, limiting
its resource interpretation. Node observations cover setup/catch-up as well as
the paced phase; they are not steady-state CPU utilization.

Windows artifact SHA-256:

- `aegis.exe`: `3d81523c122a2c61aa936609eb087fa42311cc7ca8472b81bf05a5782608f15d`
- `workload-fixture.exe`: `8e6f1cab8b630ccc587619b983ffe9629f48c734dffa3a24ef6627e434e44c75`

## Linux ARM64 validation

The complete locked Linux release suite passed **85 Rust tests**, with zero
failed, ignored or filtered tests. Both Python driver unit checks passed on the
host. Compilation and Rust tests ran in `rust:1.100.1-bookworm` under the
one-CPU builder described above, with a named target/cache volume. The signed
workload runs afterward directly on the host, without the builder's CPU limit.
Normal binaries were copied and checksummed before test-feature builds could
replace target outputs.

Linux artifact SHA-256:

- `aegis`: `3171ad35d5170e65e8afe97abada6070a1115131adf3c27b9be2a40094d8936f`
- `workload-fixture`: `e2af2bf9c3bd8e7364291647a88c9caa00be3660251c8580e140ba647e6f17d1`

The staged runtime image uses the canonical Debian Bookworm runtime stage,
assembled around that checksummed `aegis` binary. Its in-image binary checksum
was checked independently of the build output. This avoids recompiling an
untested replacement artifact while packaging; it is not a bit-reproducible
build claim.

The ARM64 workload passed all 40 transfers, all rejection/quota probes and both
catch-up paths. As on Windows, all three nodes ended at height 10 with the
expected account balances/nonce, identical tip and state commitment, empty pools,
and zero invalid blocks, peer/protocol violations, timeouts and TLS errors.

| Metric | Linux ARM64 observation |
|---|---:|
| ML-DSA signing, n=40, median / p95 | 3.200 / 7.913 ms |
| SLH-DSA signing, n=40, median / p95 | 9,229.019 / 9,241.500 ms |
| Direct ledger apply, n=40, median / p95 | 7.879 / 8.207 ms |
| Fixture setup / complete preparation | 49.893 / 419.577 s |
| Transfer bytes, 40 total | 805,040 B |
| Burst, 32 transfers, elapsed / rate | 5.174 s / 6.184 tx/s |
| Burst admission, n=32, median / p95 | 135.096 / 252.305 ms |
| Burst mining RPC, n=1 | 838.448 ms |
| Peak queued pool | 32 tx / 644,032 B |
| Paced phase, eight transfers | 64.001 s / 0.124998 tx/s |
| Paced admission, n=8, median / p95 | 11.138 / 28.178 ms |
| Paced admission through mining RPC, n=8, median / p95 | 73.407 / 123.941 ms |
| Paused-follower reconnection and catch-up, n=1 | 1,210.866 ms |
| Genesis-only join and catch-up, n=1 | 1,040.199 ms |
| Total forwarded peer TLS bytes | 2,805,778 B |
| Origin / follower / late home growth | 909,816 / 904,073 / 993,990 B |

The disk baselines and final sizes match the Windows run. These are logical sizes,
not evidence of equal physical I/O or durability.

| Process | Samples | Last sampled CPU seconds | Observed peak RSS bytes |
|---|---:|---:|---:|
| Fixture | 209 | 418.050 | 3,346,432 |
| Origin | 38 | 5.970 | 14,635,008 |
| Follower | 38 | 4.670 | 13,328,384 |
| Late joiner | 2 | 0.600 | 10,596,352 |

No sampling errors were recorded. The late joiner's two samples are insufficient
for a steady-state resource claim. Cross-platform RSS accounting and background
load differ. In both runs the order-of-seconds SLH signing cost is separate from
the much faster pre-signed burst, so the burst rates must not be presented as
end-to-end wallet throughput.

## Controlled laboratory node upgrade

After both complete suites and both workload runs passed, the existing Pi node
was upgraded to the tested ARM64 artifact. The previous image remains tagged for
rollback. The old source/configuration and a checksummed consistent archive of
the entire stopped home were retained privately; those backups include secrets
and are not published.

The old and new images opened the existing home read-only and produced identical
chain-status output at height **4,421**. The new image then started with the same
home and the existing deployment's UID 1000 override. Compose configuration bytes
and private hashes of genesis, transport identity, token, pins, seeds and vault
material remained unchanged. The source snapshot was updated separately from
the ledger, preserving the old source in the private backup.

After restart, `/status` reported the expected full revision, one connected peer,
`synced=true`, height **4,426**, zero invalid blocks and zero peer violations.
This demonstrates progress beyond the stopped checkpoint and catch-up to a known
peer, not global agreement or finality. Counters belong to the new process;
their zero values do not erase historical old-process observations.

Runtime image ID:
`sha256:1abf572fdaef52cb8833558d6e6e9ec8c7eae472e4a06b02bd5bc9da8e05f955`.
The image contains the Linux binary checksum listed above. Only the intended
node was restarted; unrelated laboratory services were left running. Rollback
was prepared but not needed. No crash or power-loss experiment was performed on
the live chain.

## Interpretation and next experiments

Forty transfers, including only eight paced ones over roughly one minute, are a
small baseline. The configured 0.125 transactions/second is not maximum capacity.
The single-account quota probe does not fill the 128 MiB global pool. This does
not establish long-duration stability, multi-account fairness, WAN behavior,
aggregate admission resistance, maximum sustainable signing or public deployment
readiness. Different keys and host background activity prevent strict cross-host
benchmark equivalence. Raw logs/homes stay private; this report publishes reviewed
measurements and public reproduction code.

Next work should use a longer multi-account soak with explicit resource stop
conditions, then evaluate persistence abstractions and authorized disposable
crash/power-loss experiments. Process restart checks do not prove power-loss
durability. Independent cryptographic review and the other public-testnet gates
remain open.
