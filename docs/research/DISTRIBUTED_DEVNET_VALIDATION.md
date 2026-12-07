# Distributed devnet validation

Public edition, prepared 2026-12-07 from the preserved private report. Machine
labels, network addresses, operator names and local deployment paths have been
replaced with generic descriptions. Angle-bracket placeholders are not runnable
addresses or paths. Measurements and historical failures are retained. Commit IDs
refer to the original recorded history; see [provenance](README.md) for the
rewritten equivalents. This chronological record contains superseded observations;
see [current validation summary](../VALIDATION_SUMMARY.md) for later results.

Recorded from `cargo test --release -p aegis-node --test reorg -- --test-threads=1 --nocapture` on 2026-12-06. The run finished in 27.06 seconds. Clippy was clean beforehand (`cargo clippy --workspace --all-targets -- -D warnings`).

The regression is `five_processes_reorg_on_work_and_restart` in `crates/aegis-node/tests/reorg.rs`. A smaller check, `a_shorter_chain_can_carry_more_work_than_a_taller_one`, lives in `aegis-chain` and does not open sockets.

## What was running

Five operating-system processes, then a sixth, all on one machine. Each process is `aegis net run` with its own home directory, its own transport key, and loopback RPC. Ports are chosen by the kernel.

Every process was created from the same genesis bytes held by the test. Nodes did not copy block files or a grown `state.bin` from each other. The sixth process used `aegis net bootstrap`, which installs the genesis manifest and the height-0 snapshot only. Before that process started, `Chain::open` reported height 0 and a tip equal to the genesis id. Later blocks arrived through the peer protocol and `Chain::ingest`.

Transactions were signed with real ML-DSA-65 and SLH-DSA-SHAKE-192s keys. The test does not install an accept-all verifier.

The genesis half-life is 30 seconds, not the devnet value of 172800 seconds. That is a genesis field the consensus code already checks. It lets a short run move the ASERT target enough for one block to be worth more than one unit of work. The fork-choice rule is unchanged: greatest cumulative work, then the smaller block id. Subsidy is 0 and fees are 0, so balances move only when a user transaction is in the canonical chain. This is still not hashpower security and not finality. The devnet target on a published devnet genesis remains the maximum.

On this genesis, an on-schedule block was worth 4 units of work. The test read that from the chain after the split (`unit=4`), not from a hand-edited work field.

## Results

| Step | Observation |
|---|---|
| Paused node | Node 4 stayed at height 0 while node 0 mined height 1. After resume, all five tips matched `f555d3e1…`. |
| Two groups, equal per-block work | Group A (nodes 0–2) mined 3 blocks, height 5, work 20. Group B (nodes 3–4) mined 2 competing blocks, height 4, work 16. Each new block added 4 work. After reconnect, every node adopted height 5, work 20. Treasury nonce stayed 1. Balances stayed 999000 and 1000. State commitments matched. |
| Conflicting transactions | The same treasury nonce was spent as 100 on A and 250 on B. A was heavier. After reconnect, every node showed treasury balance 998900, nonce 2, and the other account at 1100. The 250 transfer was not applied. The orphaned follow-up transfer of 1 (nonce 2) returned to the mempool. Mining it moved every node to treasury 998899, nonce 3, and an empty mempool. |
| Equal work, then one more block | The two branches had equal work and different ids. Reconnect selected the lexicographically smaller id, `27e1e4a3…`. A later block whose parent was the larger id, `3320ed58…`, raised the work. Every node left the smaller id and adopted that child, `ee08a1f9…`. `GET /block/<tip>` reported `previous` equal to the larger id. |
| Shorter chain, more work | The tall branch reached height 14 and work 56. The short branch, with earlier legal timestamps, reached height 13 and work 63. Every node adopted height 13. |
| Restart | All five processes were killed and started again from their own disks. They returned to tip `81cabad6…`, the same state commitment `ce926b4e…`, treasury balance 998899, and nonce 3. |
| New node from genesis | The sixth process started at height 0. It reached height 13, the same tip, the same state commitment, and the same treasury balance and nonce as the other five. |

`invalid_blocks` and `rejected_hellos` stayed 0 through the settled chain. No step marked a node synced merely because a Hello arrived. A node was treated as caught up only when its height, tip, and state matched and it was not paused.

## `bad_frames`

The counter is not a count of invalid blocks. It increments in three places in `crates/aegis-network/src/node.rs`:

1. The TLS acceptor fails. The peer closed during the handshake, or the bytes were not a TLS ClientHello. An unpinned certificate fails here too, because the handshake is rejected before a peer id is inserted.
2. The first length-prefixed frame, which must be Hello, cannot be read. The peer closed before that frame was complete.
3. A later read on an established session fails. The length prefix was illegal, or the peer closed the socket.

Pause and partition take the local session down on purpose and do not increment the local counter. The other end sees a closed socket and counts one `bad_frames`. That matches the measurement: the mesh sat at 20 after connect, and pausing the node that had four peers raised the sum to 24. The extra 4 are those four peers noticing the close. The 20 from the initial mesh are the duplicate dials and the pin races while both sides are still exchanging certificates. They are not rejected blocks. The same pattern showed up as a sum of 3 after the sixth node joined an already settled mesh.

## What this does not show

Several honest processes at this target agreeing on a tip is not hashpower security and not finality. A local operator can still rewrite a disk. Seeds still have no ledger authority. The 30-second half-life is a test genesis parameter so the height-versus-work case finishes in one run. It is not a proposal for the devnet schedule of 172800 seconds.
