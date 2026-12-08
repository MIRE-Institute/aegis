# Four-account soak and persistence boundary validation

Runs started 2026-12-07; report finalized 2026-12-08, America/New_York.
Self-run engineering evidence; no
independent validation, power cut or production durability claim.

## Source and method

Source: `1b7f834f91d6440abf078ce9fafe5476b9c784ea`, based on `5a2c74a`.
Implementation sources were committed before building. Subsequent working-tree
changes are documentation only. Both platforms use Rust 1.100.1 (`20ddd0171`,
LLVM 23.1.5), locked dependencies and optimized normal release binaries. Windows
uses x86-64 MSVC on an Intel Core i5-9400F (six cores, approximately 32 GiB RAM);
Linux uses ARM64 GNU on a
Raspberry Pi 4 Model B Rev 1.5 (four cores, approximately 8 GB RAM). The machines
retain background laboratory/desktop activity and are not controlled benchmark
hosts. Normal artifacts are rebuilt after tests on Windows and copied before
test-feature builds on Linux. This avoids measuring test-feature artifacts.

The [driver](../../scripts/network-soak.py) imports the existing
[loopback workload infrastructure](../../scripts/network-workload.py). Follow the
[reproduction instructions](../TESTNET_DEPLOYMENT.md#disposable-signed-workload).
The output directory must be new; raw homes, logs and measurements stay private.
No live identity, account or ledger is used by the soak.

The fixture establishes genesis with real proofs of possession and funds four
senders, each with independent spend/recovery keys. Every transfer requires both
ML-DSA-65 and SLH-DSA-SHAKE-192s. Each sender prepares 24 sequential one-unit
transfers back to the treasury: **96 transfers total**. Signing and direct ledger
application are timed before the network phase, with no warm-up discard.

The origin enrolls the four senders in four blocks. It then queues 16 transfers
per sender, rotating the leading sender each round, to reach **64 aggregate
pending transactions**, and mines the burst. This exceeds the single-account
queue bound in aggregate without exceeding any sender's limit. It does not fill
the 128 MiB global pool or prove multi-account fairness under contention.

Eight more rounds submit one transfer per sender, rotating order, and mine a
four-transfer block. The default cadence allocates 75 seconds per round, including
the last round's idle interval: ten minutes of deliberately paced traffic. The
follower pauses before the third round, remains behind for two rounds, then
resumes during the fifth. A fresh third node subsequently joins from genesis.
All three must agree on tip/state commitment, account balances/nonces and empty
pools, with zero invalid blocks or peer violations. Expected final height is 13;
each sender has balance 976 and nonce 24; treasury balance is 996,096 and nonce 4.
Fees/subsidy are zero, with maximum-target development mining.

The run is a single trial on each host. Submission timings exclude signing.
Synchronous mining RPC latency is not finality latency. Catch-up timing includes
connection setup/status polling. Fixed low cadence measures a longer observation
window, not maximum sustainable capacity or continuous saturation.

## Release regression results

Both complete locked release suites passed **86 Rust tests**, with zero failed,
ignored or filtered tests. Both platforms passed all four Python checks. Windows
workspace/shared-fixture formatting and strict all-target Clippy passed. The
storage target has five tests, including nine child terminations and two blocked
write/rename destinations per full-suite run. A focused Windows storage run also
passed before the complete suite. No test deadline or assertion was relaxed.

Linux compilation and Rust tests used one CPU/compiler job in
`rust:1.100.1-bookworm`, with warm named Cargo/target volumes. A private supervisor
would stop only the builder if host available memory fell below 1 GiB; no kernel
memory limit is claimed on this Pi. The soak runs directly on the host after the
builder exits, with its own resource guard and fresh disposable homes.

## Resource stop policy

The monitor polls every two seconds, with query overhead and response delay.
It kills only processes created by the driver on a stop condition. A focused
test creates two real children, exceeds the owned child's observed-RSS budget,
and checks that only that child exits while the other remains running. Independent
boundary tests cover equality and crossing each numeric budget.

| Stop condition | Threshold |
|---|---:|
| Observed peak RSS, each owned process | Above 512 MiB |
| Cumulative sampled CPU, each node | Above 120 s |
| Cumulative sampled CPU, fixture | Above 1,800 s |
| Total wall time, including preparation | Above 3,600 s |
| Logical files in the output tree | Above 128 MiB |
| Proxied peer TLS bytes | Above 64 MiB |
| Filesystem free space | Below 1 GiB |
| Linux host available memory | Below 1 GiB |

Reported sampling errors and unexpected node exit also stop the run. These are
polled limits, not kernel enforcement: a process can overshoot before detection.
Windows uses PowerShell process queries; Linux uses `/proc`. CPU is last observed
cumulative process time, with a possible missed exit tail. Peak RSS is the OS
high-water value observed before exit; cross-platform accounting differs. The
Python driver/proxies are excluded from node resource figures. TLS counters
exclude HTTP and TCP/IP headers; each forwarded TLS byte is counted once. Disk
figures are logical file lengths, not device writes or write amplification.

## Disposable persistence faults

The storage regression now kills an owned child at each returned boundary:
flushed temporary payload, backup rename, and final publication. Each boundary
is repeated three times, for **nine abrupt child terminations per suite**.
Reopening must produce the exact expected complete state encoding and tip
metadata: the prior commit after payload flush while primary exists, or the new
commit after backup rename/publication. Genesis bytes are also checked.

Two additional filesystem cases block the temporary-payload or backup destination
with a directory. Commit must return an I/O error, leave the prior primary bytes
unchanged, and reopen to its exact state/tip. Existing tests also cover corrupt
primary fallback, temporary-file recovery and refusal when no candidate decodes.

These storage fixtures isolate persistence using trusted structural state and
synthetic tip metadata. They do not claim transaction-signature validation or
chain-level fork validation; the complete suite supplies separate tests for
those properties. The tests do not force a failed flush, every filesystem call,
partial device write, disk-full condition or volatile-cache loss. A returned OS
flush and a killed process do not establish survival of actual power loss.

## Windows soak results

The run passed all assertions and cleaned up its owned processes. There were no
reported sampling errors or resource stops. All three final statuses had height
13, empty pools, zero invalid blocks, peer violations, timeouts and TLS errors.
Expected balances/nonces and tip/state-commitment agreement passed on each node.

| Metric | Windows observation |
|---|---:|
| ML-DSA signing, n=96, median / nearest-rank p95 | 1.064 / 2.756 ms |
| SLH-DSA signing, n=96, median / p95 | 4,185.660 / 5,248.229 ms |
| Direct ledger application, n=96, median / p95 | 3.571 / 4.328 ms |
| Fixture setup / complete preparation | 102.723 / 519.182 s |
| Total transfer payload | 1,932,096 B |
| Aggregate pending pool | 64 tx / 1,288,064 B |
| Burst submission and mining, n=1 | 14.515 s |
| Burst mining RPC, n=1 | 812.995 ms |
| Admission, n=96, median / p95 | 73.132 / 229.284 ms |
| Four-transfer paced mining RPC, n=8, median / p95 | 79.625 / 145.986 ms |
| Eight-round paced window | 600.027 s |
| Paused follower catch-up after resume, n=1 | 126.166 ms |
| Fresh genesis-only join/catch-up, n=1 | 819.131 ms |
| Forwarded TLS bytes | 6,609,430 B |
| Origin / follower / late logical file growth | 2,160,027 / 2,154,284 / 2,522,187 B |

Admission samples mix 64 queued and 32 paced submissions; they are not one
steady-state latency distribution. Origin/follower disk baselines are after four
enrollments; the late baseline is height 0. Final home sizes are 2,588,482 /
2,582,739 / 2,582,739 B. The burst rate is a single pre-signed local observation,
and differs in queue size and host background activity from the earlier baseline;
no cross-run speedup or regression is established.

| Process | Samples | Last sampled CPU seconds | Observed peak RSS bytes |
|---|---:|---:|---:|
| Fixture | 195 | 454.844 | 6,717,440 |
| Origin | 246 | 9.438 | 19,918,848 |
| Follower | 246 | 8.469 | 18,526,208 |
| Late joiner | 2 | 0.531 | 17,080,320 |

The late process has only two samples. Resource values cover setup, burst, idle
periods and catch-up rather than steady-state utilization. Windows was
`Windows-11-10.0.26300-SP0`, Python 3.14.4.

Artifact SHA-256:

- Windows node: `2a7ab7eff87894ead9fb16dce2e47eddd4b2caa4d4664ffe8fa9c998877f945d`
- Windows fixture: `3d11d1fd84034e23f6a4e4e20b168eb26b91be1ad864f8a72058b7ef1859fc7f`
- Soak driver: `fce26ae45ebd85f2544e6de1e4eb78a84e99d6a7d50e243ae423a88a2fd81bec`
- Shared loopback driver: `1e97e8faced828ab46bcaee61cb03b29d17bc2dc57dea4400c7fa227f8213f03`

## Linux ARM64 soak results

The Pi run also passed every assertion, completed cleanup and recorded no sampling
errors or resource stops. All three nodes finished at height 13 with matching
tip/state commitments and expected balances/nonces, empty pools, and zero invalid
blocks, peer violations, timeouts and TLS errors.

| Metric | Linux ARM64 observation |
|---|---:|
| ML-DSA signing, n=96, median / nearest-rank p95 | 2.935 / 5.820 ms |
| SLH-DSA signing, n=96, median / p95 | 9,208.054 / 9,228.009 ms |
| Direct ledger application, n=96, median / p95 | 7.911 / 8.251 ms |
| Fixture setup / complete preparation | 138.234 / 1,023.454 s |
| Total transfer payload | 1,932,096 B |
| Aggregate pending pool | 64 tx / 1,288,064 B |
| Burst submission and mining, n=1 | 19.670 s |
| Burst mining RPC, n=1 | 1,687.024 ms |
| Admission, n=96, median / p95 | 143.028 / 486.197 ms |
| Four-transfer paced mining RPC, n=8, median / p95 | 139.377 / 165.719 ms |
| Eight-round paced window | 600.001 s |
| Paused follower catch-up after resume, n=1 | 367.968 ms |
| Fresh genesis-only join/catch-up, n=1 | 1,836.052 ms |
| Forwarded TLS bytes | 6,281,934 B |
| Origin / follower / late logical file growth | 2,160,027 / 2,154,284 / 2,522,187 B |

The logical file baselines and final sizes match Windows; physical I/O was not
measured. Randomized identities and session scheduling can change TLS totals.

| Process | Samples | Last sampled CPU seconds | Observed peak RSS bytes |
|---|---:|---:|---:|
| Fixture | 511 | 1,022.160 | 3,362,816 |
| Origin | 313 | 21.780 | 23,339,008 |
| Follower | 313 | 18.410 | 18,780,160 |
| Late joiner | 2 | 1.180 | 13,590,528 |

The same sampling and small-sample limitations apply. The host reported
`Linux-6.18.50+rpt-rpi-v8-aarch64-with-glibc2.41`, Python 3.13.5.

Artifact SHA-256:

- Linux node: `37ebdce2e8750b12fcc588139aefca77a3684797e41d80034dd1414a5e2eab53`
- Linux fixture: `5a3a78228dbd2a1694d5a9cc61bd4c667ce2eb83948c402bae9a78d6727432c8`
- Linux soak driver: `ad2b6fa43fc6f7db58793d6fc5ccd72a3a98c518a0688c9df7112db795a1eb0f`
- Shared loopback driver: `1e97e8faced828ab46bcaee61cb03b29d17bc2dc57dea4400c7fa227f8213f03`

The Windows and archived Linux soak-driver fingerprints differ only in line
endings. A normalized byte comparison matched the committed source. Fingerprints
are reported as measured rather than normalized after the experiment.

## Deployment scope and next work

Production storage code is byte-equivalent to the preceding deployed milestone
after line-ending normalization; the storage changes are inside unit-test code.
The other code additions are fixture/driver tooling and CI checks. The Pi's live
miner remains on the previously verified `70e4c4f` build, with its ledger and
identity untouched. Separate ARM64 validation binaries run in disposable homes.

Next work should introduce a narrowly scoped filesystem fault-injection boundary
to exercise write/flush/rename failure ordering and retries, then validate it on
both platforms. Larger multi-account pressure, independent operators/WAN tests,
continuous churn, aggregate fairness and device-level disposable power-loss
experiments remain separate gates. Never cut power to a live ledger to test a
new persistence model.
