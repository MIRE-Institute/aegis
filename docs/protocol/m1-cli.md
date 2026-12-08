# M1 CLI

Binary: `aegis`. Every command takes `--home <dir>`. Ledger rejections print `result: rejected` and exit 2. Amounts on the command line are atomic units. `balance_display_8dp` is informational; `balance_atomic` is authoritative. Addresses are the full `aegisdev1...` string.

Devnet init sets a zero fee schedule, a 1440-block recovery timelock, and the fixed devnet network id. It does not mine.

```sh
aegis --home "$H" keys generate --name treasury-spend-mldsa --algorithm mldsa65 --passphrase-file "$P"
aegis --home "$H" keys generate --name treasury-spend-slh --algorithm slh-shake-192s --passphrase-file "$P"
aegis --home "$H" devnet init --allocation 1000000 \
  --spend-mldsa treasury-spend-mldsa --spend-slh treasury-spend-slh \
  --recovery-mldsa treasury-recovery-mldsa --recovery-slh treasury-recovery-slh \
  --passphrase-file "$P"
aegis --home "$H" account create --funding "$TREASURY" --endowment 5000 \
  --spend-mldsa ... --spend-slh ... --recovery-mldsa ... --recovery-slh ... \
  --funding-mldsa ... --funding-slh ... --passphrase-file "$P"
aegis --home "$H" transfer --from "$B" --to "$TREASURY" --amount 100 \
  --spend-mldsa ... --spend-slh ... --passphrase-file "$P" --out tx.bin
aegis --home "$H" tx submit --file tx.bin
aegis --home "$H" transfer --from "$B" --to "$TREASURY" --amount 1 \
  --spend-mldsa ... --spend-slh ... --passphrase-file "$P" --omit-family slh
aegis --home "$H" chain mine --blocks 1440
```

Account and transfer commands mine one block after the transaction passes a precheck at the next height. `--no-mine` puts the transaction in `pool.bin` and does not mine. `--no-submit` writes a signed transaction and does neither. `tx submit` checks the transaction and pools it; it does not mine, which is why a replay of an already mined transaction is rejected and does not produce a block.

Pending CLI admission shares the network pool's validation, quotas and atomic,
OS-flushed snapshot writer. Duplicate and conflicting queued transactions are
rejected. Stop the network process before mutating its home with the CLI; there
is no cross-process writer lock. A queue-write error may follow publication:
preserve the signed bytes and reopen/inspect before retrying. Queue files now
use a versioned checksum envelope that older binaries cannot read. See
[ADR 0020](../adr/0020-durable-pending-admission.md) for migration, retry and
platform durability limits.

`--omit-family slh` builds a transaction signed only by ML-DSA. The precheck rejects it before a block is mined. `chain mine` prints that the devnet target is the maximum. That is not hashpower security and not finality. A reorg deeper than 100 blocks prints a warning and does not change fork choice.

Recovery finalization is checked against the height the command sees. After initiation is mined at height H, the unlock is H+1440. `chain mine --blocks 1439` leaves height H+1439, and finalize is rejected before it can mine. One more block reaches H+1440, and finalize then mines.

Vault names are `[A-Za-z0-9_-]{1,64}`. Files live in `<home>/vaults`. Passphrases are read from a file so they are not process arguments. A trailing newline is stripped.

`aegis net id` writes a transport identity under the home directory. That key is not an account vault. `aegis net bootstrap --from <existing>` copies genesis and the height-0 snapshot into a new home. `aegis net run` listens for pinned peers and serves loopback RPC. Pins are `seeds.txt` plus `pins/<peer-id>.cert`. The devnet target note still applies. Details are in `docs/adr/0013-devnet-transport.md` and `deploy/devnet/README.md`.

`POST /admin/mine` accepts an empty body, or lines `nonce <u64>`, `timestamp <u64>`, and `parent <block id>`. The block still passes `Chain::ingest`. `POST /admin/partition` takes one allowed peer id per line. An empty body allows every pin again. `GET /account/<id>` and `GET /block/<id>` are public reads.
