# Engineering roadmap

Updated 2026-12-08. Aegis is a production-intent, pre-alpha ledger and private
testnet. Milestones require recorded evidence, not a launch date or block height.
See [validation evidence](VALIDATION_SUMMARY.md) and [public research](research/README.md).

## Current networking milestone

Automatic administrative-partition reconnection, explicit isolated sync status,
structured violation reasons, a 2,000-block synchronization regression and
header-request deadlines are implemented. Per-session request and outbound-byte
pacing is specified in [ADR 0014](adr/0014-peer-serving-budgets.md).
The complete 106-test release suite passes on Windows x86-64 and Linux ARM64 at
`36874fb`; the latter was run on a laboratory Pi. Physical network tests must
verify the resulting build without requiring a manual recovery restart.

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

## Signed workloads and persistence faults

The [signed workload driver](../scripts/network-workload.py) now separates real
dual-family signing and ledger application from queued submission, mining,
resource sampling and follower catch-up. It probes the per-account quota and
invalid inputs using disposable loopback nodes. Bounded periodic pool inventory
repairs missed announcements after chain catch-up; see
[ADR 0016](adr/0016-mempool-inventory-refresh.md). The
[measurement report](research/SIGNED_NETWORK_WORKLOAD_VALIDATION.md) records
platform evidence and the limits of this small baseline.

The [four-account soak](research/MULTI_ACCOUNT_SOAK_AND_PERSISTENCE.md) extends
this to 96 real transfers, a 64-transaction aggregate queue, ten minutes of paced
traffic, partition/rejoin, fresh-node catch-up and polled resource stop budgets.
Storage tests now kill children three times at each commit boundary and check
complete recovered state/tip metadata; blocked destinations exercise returned
I/O failures. That milestone passed 86 tests on Windows and Linux ARM64.

The private filesystem boundary now exercises 112 Windows and 144 Linux
write/flush/rename fault cases, including partial writes and clean retries. It
reproduced and repaired a retry rollback: recovered temporary state is now
protected before reuse. Read-only reopen and the storage format are unchanged.
See [ADR 0017](adr/0017-persistence-fault-boundary.md) and the
[validation report](research/PERSISTENCE_IO_FAULT_VALIDATION.md). Complete suites
passed 90 tests on each platform at that milestone.

Chain save errors now quarantine further work, restore cached checkpoint fields
together and report unavailable storage through status, health and metrics.
Original signed-byte retries are checked across restart; complete uncommitted
blocks are explicitly refetched and re-executed rather than skipped as known.
See [ADR 0018](adr/0018-uncertain-chain-commits.md) and the
[retry validation report](research/UNCERTAIN_COMMIT_RETRY_VALIDATION.md).
That milestone passed 94 tests on each platform.

Canonical receipt and subject/nonce lookup now distinguish exact signed bytes,
alternate witnesses of the same intent and different competing intents. Derived
indexes switch only after successful persistence and rebuild from the selected
checkpoint. Responses carry their checkpoint, bounded side observations and
explicitly unestablished finality. See [ADR 0019](adr/0019-canonical-transaction-receipts.md)
and the [receipt validation report](research/CANONICAL_RECEIPT_VALIDATION.md).
That milestone passed 98 tests on each platform.

Pending admission now uses flushed atomic snapshots before acknowledgement or
gossip. Save errors quarantine the queue, and restart reconciles stale entries
before listeners start. Full candidate queues must replay in subject/nonce order;
unsupported pending dependencies are rejected before acknowledgement. Legacy
queues migrate to a checksummed envelope with explicit rollback compatibility
limits. See [ADR 0020](adr/0020-durable-pending-admission.md) and the
[durable-admission report](research/DURABLE_PENDING_ADMISSION_VALIDATION.md).
Complete suites pass 106 tests on each platform.

The [larger-queue/read-metadata milestone](research/QUEUE_LOAD_AND_READ_METADATA_VALIDATION.md)
adds 119 returned-error cases per platform, fail-closed checkpoint reads,
block-byte-budget selection and one-pass pending reload/revalidation. Complete
suites pass 115 Rust tests and seven harness checks per platform. A real signed
256-transaction queue survives abrupt restart and drains across bounded blocks;
the same 320-transfer profile runs on Windows and ARM64.

Strict appends can now reuse one complete validated prefix only at an exactly
equal ledger state. Every new witness still receives ordinary verification;
earlier insertions and changed states replay the full queue. See
[ADR 0022](adr/0022-exact-state-append-admission.md) and the
[append validation](research/APPEND_ADMISSION_VALIDATION.md), including favorable
account-order diagnostics and the interleaved workload. The additional ledger
copies need larger-ledger resource validation.

Next, design a journal or batching scheme to reduce snapshot write amplification.
Preserve ordered replay, signature checks, quotas, durable acknowledgement and
quarantine on uncertain writes. Interleaved verification reuse, larger-ledger
resources and adverse-order workloads remain open.
Keep platform guarantees explicit before authorized disposable device-level
power-loss experiments.
Process termination tests do not prove power-loss durability. Multi-hour and
near-capacity loads, WAN behavior, fairness under churn and maximum sustainable
signing remain open.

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
