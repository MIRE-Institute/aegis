# Persistence I/O fault and retry validation

Started 2026-12-08, America/New_York. Self-run engineering evidence using
disposable files. This is not independent validation or a power-loss experiment.

## Problem reproduced and repaired

Source `52a3a2d2cfac366c6fb3ae5ba4744aa0759cdc59`, based on `bb0d451`, adds a
private filesystem boundary and a recovery-safe retry sequence. Before the repair,
a regression reproduced this sequence with the original storage operation order:

1. Commit stops after backup rename, leaving primary missing, valid height-1
   temporary state, and height-0 backup.
2. Read-only reopen selects height 1 from temporary storage.
3. A retry truncates that temporary file, writes only a prefix, then returns an
   injected I/O error.
4. Reopen falls back to height 0, losing the state it had just recovered.

The fully qualified regression failed before the repair and passes afterward.
Raw failure evidence remains private. An initial exact-name invocation selected
no tests; it was corrected before recording the reproduced failure.

Before a commit reuses temporary storage or rotates the backup, it now protects
the selected fallback under the primary name through separate `state.bin.repair`
staging. The original temporary/backup candidate remains available throughout
repair. Subsequent normal commit failures can therefore recover the protected
state. `open` itself remains read-only, and primary/temporary/backup precedence
and the serialized format are unchanged. Repair staging is not a candidate.

Initialization now refuses an existing primary, temporary or backup candidate
before overwriting genesis. A commit with existing but entirely undecodable
candidates fails closed. The healthy path adds a primary read/decode before the
existing flush/rename sequence. No consensus, signature or monetary rule changes.
See [ADR 0017](../adr/0017-persistence-fault-boundary.md).

One existing corruption test initially expected recovery of the older height-0
backup after retry. It now checks complete encoding equality with the protected
height-1 state, reflecting the intentional recovery change. Test deadlines were
not increased and the expectation was strengthened rather than skipped.

## Boundary and fault model

[`filesystem.rs`](../../crates/aegis-storage/src/filesystem.rs) privately abstracts
payload creation, write, file sync, publication-handle opening, rename and Unix
directory sync. Production always uses real OS operations. The fault backend is
compiled only in unit tests, with no runtime flag, environment switch, public
backend selection or unsafe code. Windows write-through payload creation and
writable flush handles remain; unsupported Windows directory flush is still an
explicit unsupported operation. Unix parent-directory barriers remain.

The tests use actual disposable files, not an in-memory filesystem. Each traced
operation is tested with an error before execution and an error reported after
the real operation succeeds. Each write additionally gets a short-prefix write
followed by an error. Post-operation errors model uncertain completion; they do
not mean the kernel was observed returning that error in ordinary execution.

For each injected commit failure the tests check the exact last operation, error
propagation, complete recovered state encoding and tip metadata, a clean retry,
a further commit, and the latter's backup. Recovery expectations distinguish
pre-backup-rotation errors from errors after the new temporary candidate can be
selected. They do not merely accept any decodable state. Atomic blob tests check
the exact old/new bytes and retry outcome at their publication boundary.

| Starting layout | Windows fault cases | Linux fault cases |
|---|---:|---:|
| Healthy primary with older backup | 15 | 19 |
| Missing primary, valid temporary and older backup | 28 | 36 |
| Corrupt primary, valid backup | 28 | 36 |
| Missing primary, valid backup | 28 | 36 |
| Atomic blob publication | 13 | 17 |
| Total injected cases | **112** | **144** |

The platform difference comes from Unix directory-sync operations. Additional
regressions cover the reproduced partial retry, refusal with no valid candidate,
ignoring repair staging, and initialization preserving each existing candidate
and genesis. Existing tests include nine abrupt child terminations at the three
returned commit boundaries and two blocked payload/backup destinations.

## Reproduction and provenance

```sh
cargo test --release --locked -p aegis-storage -- --nocapture
cargo test --release --workspace --locked --no-fail-fast
```

The source was committed before normal release artifacts were built. Later
working-tree edits are documentation only. Both targets use Rust 1.100.1
(`20ddd0171`, LLVM 23.1.5), locked dependencies and optimized release builds:
Windows x86-64 MSVC on an Intel Core i5-9400F, six cores and approximately 32 GiB
RAM; Linux ARM64 GNU on a Raspberry Pi 4 Model B Rev 1.5, four cores and
approximately 8 GB RAM. Background laboratory/desktop services remain active.

Windows runs outside the filesystem sandbox that previously caused unrelated
storage setup errors. Linux uses `rust:1.100.1-bookworm`, one CPU/compiler job and
warm named Cargo/target volumes. A supervisor stops only its owned builder if
host available memory drops below 1 GiB; the Pi kernel does not enforce Docker
memory limits. Normal Linux artifacts are copied before test-feature builds;
Windows normal binaries are rebuilt afterward. Raw homes, logs, archive and
deployment records stay private.

## Recorded release results

Windows passed the complete **90-test** locked release workspace suite, with zero
failed, ignored or filtered tests. All four Python checks, workspace/shared-fixture
formatting and strict workspace/all-target Clippy passed. The focused storage
suite passed all nine tests and printed 99 commit/repair plus 13 atomic-blob
injection cases. This includes each of the eight partial-write cases in the table.

Linux's storage target passed all nine tests and printed 127 commit/repair plus
17 atomic-blob injection cases. The healthy path traced nine operations; each
fallback/repair layout traced 17. Windows traced seven and 13 respectively.
The additional Unix directory barriers account for the difference, rather than
filtering any cases out of the platform's matrix.

The complete Linux release workspace also passed **90 tests**, with zero failed,
ignored or filtered tests, and all four Python checks passed on the host. Both
workspace suites include the 2,000-block synchronization, five-process reconnect,
reorganization/restart, ordinary-signature rejection and recovery regressions.
No tests were suppressed to obtain these results.

Normal artifact SHA-256:

| Target | Artifact | SHA-256 |
|---|---|---|
| Windows x86-64 | Node | `af8258b26314ca51184619aeaaef0b2479acc8f7f1aa9c4c8eb793e08bef09d5` |
| Windows x86-64 | Fixture helper | `e85173fa9048272b499d7af670eb99cc54c72bd704de9c13447f9d59834d72e6` |
| Linux ARM64 | Node | `9aa1644bf92626c399bf50e7e2c957fed260da4c51693a7b1578b76d09fc15ab` |
| Linux ARM64 | Fixture helper | `3dd33530133a1ca1109c38b4e45924f0115680928093b3562ae2f1353317d1b0` |

The staged runtime image packages the checksummed normal Linux binary using the
canonical Debian Bookworm runtime stage. Its in-image checksum was verified.
Build revision fields are operator-supplied provenance, not artifact attestation
or a claim of bit-reproducible compilation.

## Controlled live-node upgrade

After both full suites passed, the existing laboratory Pi was upgraded from
`70e4c4f` to the tested `52a3a2d` artifact. A consistent archive of the stopped
home, the old source/configuration, private identity/configuration hashes and
the previous image were retained for rollback. Backups contain credentials and
remain private; no data rollback, genesis reinitialization or identity rotation
was performed.

The old and new images opened the same stopped home read-only and produced
identical chain-status output at height **6,584**. The new image started using
the original home and UID 1000 deployment override. Compose bytes and hashes of
genesis, transport keys/certificate, token, seeds, pins and vault material matched.
Health verification observed the expected full revision, one peer, `synced=true`,
height **6,597**, zero invalid blocks and zero peer violations. A subsequent
independent status check observed height **6,601**, still synchronized with zero
peer/protocol violations. New-process counters do not erase historical counters.

Runtime image ID:
`sha256:ad19ef7d6ed5bc4728bda44e1d5cc2766fdd34d0a60b8726f4cf317810e62037`.
Its binary checksum matches the Linux artifact above. Only the intended node
was restarted, and rollback was not needed. No fault injection or power cut ran
against the live home. Progress and synchronization to a known peer do not
establish global finality or power-loss durability.

## Limits and next validation

The fault model covers the selected write/flush/rename boundary under a single
writer. It does not emulate every read, metadata or allocation failure,
concurrent writers, torn sectors, volatile caches, malicious local disk changes
or actual power loss. Structural storage fixtures isolate persistence, rather
than asserting cryptographic authorization or chain validity. The complete
workspace has separate chain/authorization regressions.

An error can follow an operation that made new bytes visible. Callers must reopen
and inspect the selected state before interpreting a higher-level outcome. A
successful retry of the same encoded state is not proof that replaying a ledger
transaction after an uncertain result is safe. Next work should validate those
chain/node error and retry semantics, then expand the filesystem fault model and
authorized disposable device-level experiments. OS flush success and process
termination do not prove physical power-loss durability.
