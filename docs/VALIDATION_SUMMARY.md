# Validation summary

This is a sanitized summary of development evidence recorded December 6–7,
2026. Private laboratory reports are retained locally under the ignored
`research/` directory. Public summaries omit machine names, internal addresses,
operator usernames, local deployment paths and credential values.

## Regression evidence

On Windows x86-64 MSVC, rustc 1.100.1, LLVM 23.1.5, the release workspace suite
for the code committed as `b72ef92` (originally `ce4a73a`, before historical
sanitization) passed **71 tests, with zero failures and zero
ignored tests**. The exact command was:

```sh
cargo test --release --workspace --offline --no-fail-fast
```

Formatting and strict workspace Clippy also passed. The wallet crate has zero
unit tests. An earlier sandboxed run failed storage setup with Windows error
650; the repeat outside that filesystem sandbox passed without changing storage
code or suppressing errors. These observations do not prove power-loss durability.

The release suite includes:

- Independent production-library rejection of an invalid ML-DSA or SLH-DSA
  signature while the other family's signature is valid, and a valid-transfer
  positive control.
- Test-only single-family compromise scenarios for spending, spend-policy
  replacement and recovery, with dual-family compromise positive controls.
- A header-request deadline regression that checks that live pongs do not
  extend the deadline.
- Automatic partition reconnection without restarting either node.
- Synchronization from genesis through 2,000 blocks without peer violations.
- Five-process synchronization, competing-chain reorganization, conflicting
  transaction reconciliation, restart persistence and fresh-node synchronization.
- Crash-image and abrupt-process-termination storage recovery checks.

The network regressions use temporary ledgers and loopback peers. Earlier
physical LAN observations recorded cross-platform synchronization and competing
block reconciliation, but also failures of automatic partition recovery and
unexplained synchronization violations in older builds. Those historical failures
motivated the newer regressions; the local passes do not replace physical-network
revalidation. Linux validation of the current commit was reported as running by
the operator; a completed result has not been recorded in this summary.

## Preliminary cryptographic measurements

Release medians from December 7, 2026:

| Operation | Intel Core i5-9400F | Raspberry Pi 4 |
|---|---:|---:|
| ML-DSA-65 sign | 0.941 ms | 3.542 ms |
| ML-DSA-65 verify | 0.195 ms | 0.556 ms |
| SLH-DSA-SHAKE-192s sign | 3,872.463 ms | 8,312.485 ms |
| SLH-DSA-SHAKE-192s verify | 3.089 ms | 6.810 ms |

There were eleven ML-DSA samples and three SLH-DSA samples per operation.
The ARM64 machine was running other services. These small samples are
preliminary observations, not sustained throughput measurements. The ARM64
benchmark binary was recorded at `4397b35`; the original Windows record did not
establish an equally precise benchmark commit. No consensus algorithm was changed.

## Remaining work

Pending-handshake fairness, bounded sync-request serving, broader recovery
authorization fault coverage, Linux and physical-network revalidation, sustained
signed workloads and power-loss durability remain open. The active protocol uses
two required signature families with no single-family fallback. Family
independence remains an assumption. Timer-paced maximum-target mining does not
establish hashpower security or transaction finality. These tests are engineering
evidence, not an independent security audit.

Private reports have been removed from the local branch history. Sanitized
public editions and the original-to-rewritten commit mappings are in
[`docs/research/`](research/README.md). This local cleanup does not remove old
copies held by a remote server, another clone or a previously published artifact.
