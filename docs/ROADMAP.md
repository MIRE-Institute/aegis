# Engineering roadmap

Updated 2026-12-07. Aegis is a production-intent, pre-alpha ledger and private
testnet. Milestones require recorded evidence, not a launch date or block height.
See [validation evidence](VALIDATION_SUMMARY.md) and [public research](research/README.md).

## Current networking milestone

Automatic administrative-partition reconnection, explicit isolated sync status,
structured violation reasons, a 2,000-block synchronization regression and
header-request deadlines are implemented. Per-session request and outbound-byte
pacing is specified in [ADR 0014](adr/0014-peer-serving-budgets.md).
Windows release regressions provide local evidence. Linux validation was reported
as running by the operator; its result has not yet been recorded here. Physical
network tests must verify the resulting build without requiring a manual restart.

## Handshake admission (AEG-NET-001)

Pending reservations now have per-source limits, bounded total capacity,
reserved outbound capacity and a deadline covering TLS and Hello. Guards release
after authentication or on failure/cancellation. Bounded loopback tests exercise
honest admission and reconnection during single-source silent load; unit tests
cover IPv4, native IPv6 and IPv4-mapped IPv6 accounting. See
[ADR 0015](adr/0015-handshake-admission.md). Distributed source exhaustion,
shared-NAT fairness, IPv6 prefix policy and reconnect-rate limits remain open.

## Authorization assurance

The isolated matrix now targets each required witness independently for
recovery-policy rotation, cancellation, spend-policy replacement and recovery
finalization. It combines full-length invalid signatures, real valid earlier
witnesses and dual-compromise positive controls. Ordinary-library tests target
the same authorization and replacement-key proof roles without injection.
Complete state encodings and commitments are checked after rejection. Injection
remains private to unit-test builds. Family independence, formal analysis,
adversarial input diversity and independent review remain open; this finite
matrix is not a comprehensive proof.

## Next: persistence and sustained workloads

Measure signed-transaction throughput, signing/verification latency, CPU, memory,
disk growth, bandwidth, mempool behavior and catch-up under sustained load.
Record exact commits, hardware, compiler, configuration and sample counts.
Validate Windows and Linux builds. Evaluate safe storage abstractions and
authorized disposable crash/power-loss experiments; do not imply that process
termination tests prove power-loss durability.

## Public research and operations

Publish reviewed research reports using the [public-report workflow](research/README.md).
Keep raw evidence and credentials private. Establish reproducible artifacts,
dependency/license review, security reporting contacts and operational upgrade
procedures. Source changes require a new binary/image and a controlled node
restart; preserve existing chain data, identities and pins. Publishing source
does not automatically deploy it to laboratory nodes.

## Public testnet and production gates

Public testnet work requires permissionless discovery and peer identity,
reviewed mining/difficulty parameters, resource accounting, independent
operators, WAN validation, sustainable sync/storage, wallet and developer tools.
Mainnet additionally requires independent cryptographic and implementation
audits, consensus and economic review, governance, upgrade and operational plans.

No production monetary policy is adopted. Test units remain valueless, with zero
development subsidy and fees. MIRE funding, fee allocation, rewards and issuance
require a separate architecture/economic proposal and explicit owner approval.
Apache-2.0 licensing does not establish those protocol rules.
