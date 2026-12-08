# Handshake admission validation

Recorded 2026-12-07 on Windows x86-64 MSVC, rustc 1.100.1, LLVM 23.1.5.
Implementation commit: `fa2ead4`, based on `5ee66ea`. This public report contains
generic node labels and loopback test addresses. Raw execution logs remain private.

## Objective and method

Mitigate the single-source pending-handshake exhaustion documented as AEG-NET-001
while retaining pinned-peer authentication and bounded resources. The experiment
uses disposable local nodes and at most 40 silent TCP sockets per load scenario.
It does not send adversarial traffic to a physical laboratory node or the internet.
Tests terminate their nodes and sockets after assertions; status waits have finite
deadlines. See [ADR 0015](../adr/0015-handshake-admission.md) for the design limits.

The victim listens on IPv4 loopback. Silent clients bind a second loopback source;
the honest pinned peer uses the first source. Test node identity ordering ensures
the honest connection must be accepted inbound by the victim rather than relying
on its reserved outbound slots. Authentication uses the actual TLS and exporter
signature path. Ledger fixtures are structural test genesis fixtures, not evidence
of wallet enrollment or transaction throughput.

## Results

| Check | Result |
|---|---|
| Forty silent clients from one source | Eight pending reservations; at least 32 source-limit refusals |
| Honest inbound authentication from another source during load | Connected successfully; silent reservations stayed at eight |
| Honest pause/resume and reconnect while silent clients remained pending | Reconnected without node restart; zero authenticated peer violations |
| Successful authentication | Established honest session used no pending reservation |
| Silent TLS timeout | Pending reservation released and timeout counter advanced |
| Malformed TLS input | Pending reservation released and TLS-error counter advanced |
| Pause during pending setup | Pending reservation released |
| Forty concurrent reservation attempts from one source | Unit test admitted eight and refused 32, then released all reservations |
| IPv4-mapped IPv6 source | Shared its IPv4 quota in unit tests |
| Native IPv6 source | Accounted separately in unit tests; no full IPv6 TLS campaign performed |
| Saturated inbound reservation capacity | Unit test retained eight outbound slots within the total cap of 32 |
| Dropped/cancelled reservation-owning task | Released its reservation in unit tests |
| Hello read after six seconds of simulated prior setup | In-memory framed-stream test timed out after the remaining four seconds |

The remaining-Hello-deadline test uses a virtual clock and a silent in-memory
transport. It is not an authenticated malicious-TLS-Hello experiment. The actual
network tests exercise successful pinned authentication, silent TCP/TLS peers,
TLS rejection and pause cleanup.

Status and administrative metrics expose pending reservations and separate source
and capacity refusal counters. A refusal is not classified as an authenticated
protocol violation. Existing connected-peer limits are rechecked at insertion.

## Regression and reproducibility

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --offline -- -D warnings
cargo test --release --workspace --offline --no-fail-fast
```

The complete release suite exited 0: **81 passed, zero failed, zero ignored**.
Formatting and strict Clippy passed. This includes six network cluster scenarios,
2,000-block genesis synchronization without peer violations, automatic partition
reconnection, five-process synchronization/reorg/restart and real-signature
recovery. The wallet crate still has zero unit tests. A preceding focused cluster
run passed all six tests. A sandboxed unit build failed before execution because
the Windows linker could not create a sandbox temporary file; the retry outside
the sandbox and final full suite passed without weakening checks.

Test sources are `crates/aegis-network/src/admission.rs`,
`crates/aegis-network/src/node.rs`, and `crates/aegis-network/tests/cluster.rs`.
These results are correctness regressions, not throughput benchmarks.

## Limits and next work

The reproduced single-source exhaustion case is mitigated. Multiple addresses can
still fill inbound capacity; clients sharing a NAT share a quota, and native IPv6
addresses are not grouped by prefix. Reserved outbound slots do not guarantee a
connection when remote peers are unavailable, unpinned or rejected by canonical
dial-direction rules. Reconnect rates and aggregate node resources need further
work. Linux, physical-network and authenticated adversarial-Hello validation
remain outstanding. No live node was upgraded or restarted for this milestone.
