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
aegis --home "$H" chain advance-height --by 1440
```

`--omit-family slh` builds a transaction signed only by ML-DSA. Apply rejects it. `--no-submit` writes a signed transaction without applying it, which is how a later rotation test keeps an old-policy signature. `chain advance-height` prints that the movement is a local harness, not proof of work.

Vault names are `[A-Za-z0-9_-]{1,64}`. Files live in `<home>/vaults`. Passphrases are read from a file so they are not process arguments. A trailing newline is stripped.
