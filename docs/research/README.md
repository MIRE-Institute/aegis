# Public research evidence

These reports are reviewed public editions of private laboratory records.
Raw logs, operator details, node homes and credentials belong under the ignored
`research/` or `private/` directories. Do not force-add those directories.

- [Distributed devnet validation](DISTRIBUTED_DEVNET_VALIDATION.md): local
  multi-process fork selection, transaction reconciliation and persistence.
- [Private testnet validation](PRIVATE_TESTNET_VALIDATION.md): earlier Linux
  validation and explicit deployment limitations.
- [Windows measurements](WINDOWS_DEVNET_MEASUREMENTS.md): chronological Windows
  and ARM64 measurements, including historical failures and small-sample benches.
- [Current validation summary](../VALIDATION_SUMMARY.md): subsequent regression
  results and unresolved work.
- [Handshake admission validation](HANDSHAKE_ADMISSION_VALIDATION.md): bounded
  silent-source load, honest reconnect and reservation lifetime regressions.
- [Recovery fault-matrix validation](RECOVERY_FAULT_MATRIX_VALIDATION.md): targeted
  recovery authorization and replacement-key proof checks under family compromise.
- [Signed network workload validation](SIGNED_NETWORK_WORKLOAD_VALIDATION.md):
  reproducible dual-family signing, bounded queues, paced mining, resources and
  catch-up measurements, plus controlled laboratory upgrade evidence.
- [Four-account soak and persistence boundaries](MULTI_ACCOUNT_SOAK_AND_PERSISTENCE.md):
  a larger signed queue, ten-minute paced workload, resource stops and disposable
  child-termination/write-failure recovery checks.
- [Persistence I/O fault validation](PERSISTENCE_IO_FAULT_VALIDATION.md):
  deterministic write/flush/rename errors, partial writes and recovery-safe retries,
  including a reproduced temporary-state rollback and its repair.
- [Uncertain commit and retry validation](UNCERTAIN_COMMIT_RETRY_VALIDATION.md):
  chain quarantine, HTTP readiness, original signed-byte retries and refetch of
  complete but uncommitted blocks after restart.
- [Canonical receipt validation](CANONICAL_RECEIPT_VALIDATION.md): checkpoint-scoped
  exact signed-transaction inclusion, nonce conflicts, bounded side observations,
  reorganization/restart behavior and unavailable-storage gates.
- [Durable pending admission validation](DURABLE_PENDING_ADMISSION_VALIDATION.md):
  flushed atomic queue publication before acknowledgement, uncertain-write
  quarantine, restart reconciliation and versioned-queue migration limits.
- [Larger-queue and storage read/metadata validation](QUEUE_LOAD_AND_READ_METADATA_VALIDATION.md):
  signed 256-entry queue restart/drain, admission and I/O measurements,
  fail-closed read errors and bounded block selection.
- [Exact-state append admission validation](APPEND_ADMISSION_VALIDATION.md):
  strict-append prefix reuse, complete-state binding, independently invalid
  signature-family cases and interleaved/account-order measurements.

## Provenance after historical sanitization

The private reports were removed from local Git history before publication.
Commit identifiers recorded in the reports remain as originally measured. The
following rewritten commits preserve the corresponding code; comparisons of
original and rewritten branch trees showed only removal of `research/`.

| Original recorded commit | Rewritten equivalent |
|---|---|
| `6a9ffd8` | `93acef1` |
| `c54d27a` | `304ca27` |
| `4397b35` | `9d0efbfd52afcbd0bdfd8254fd3b7d8e3875c06b` |
| `16e5595` | `92491ac799b6de4bdb855492fdc055cfb7103b2f` |
| `ce4a73a` | `b72ef9290df9ca6fad0409968a8108e16d271e39` |
| `557698f` | `a6147620255edb8be94d2703c2dcf7e142b84894` |

Other earlier observations retain their original identifiers where no mapping
is listed. Sanitization does not supply a missing benchmark commit or a missing
experiment. Original reports and the pre-rewrite repository are preserved in
private local backups. Public readers do not need those backups to understand
the reported methods, results and limitations.

## Preparing a new public report

1. Record raw commands, outputs and deployment details privately. Record the exact
   tested commit, dirty-tree status, compiler, build profile, hardware, sample
   counts and test parameters at measurement time.
2. Start a public edition from [the report template](REPORT_TEMPLATE.md). Use
   stable role labels such as Node A and Node B, and documentation-only example
   addresses or explicit placeholders. Never copy tokens, seeds, vaults, operator
   usernames, private hostnames, private addresses or deployment paths.
3. Preserve numerical results, failures, uncertainty and scope. Distinguish
   observation, hypothesis and reproduced root cause. Describe omissions without
   claiming the omitted raw evidence is public or independently verified.
4. Review the staged diff and scan the public report for credentials and personal
   infrastructure details before committing. Check links and reproducibility
   instructions. A pattern scan alone does not establish absence of secrets.
5. If a previously published result changes, add a dated correction with its
   reason. Keep earlier failures identifiable rather than silently replacing
   them with a later pass.

Public reports are written deliberately; raw reports are never automatically
published. Every future history rewrite must also update this provenance index.
