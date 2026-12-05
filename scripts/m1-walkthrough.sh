#!/usr/bin/env bash
# Local M1 walkthrough. Writes only under a temporary directory.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z "${AEGIS:-}" ]]; then
  candidates=()
  if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    candidates+=("$CARGO_TARGET_DIR/debug/aegis" "$CARGO_TARGET_DIR/release/aegis")
  fi
  candidates+=("$ROOT/target/debug/aegis" "$ROOT/target/release/aegis")
  for candidate in "${candidates[@]}"; do
    if [[ -x "$candidate" ]]; then
      AEGIS="$candidate"
      break
    fi
  done
fi
if [[ ! -x "${AEGIS:-}" ]]; then
  echo "missing aegis binary; build with cargo build -p aegis-node" >&2
  exit 1
fi

HOME_DIR="$(mktemp -d "${TMPDIR:-/tmp}/aegis-m1-XXXXXX")"
PASS="$HOME_DIR/passphrase"
printf 'devnet-passphrase-not-for-value\n' >"$PASS"
echo "home=$HOME_DIR"

run() {
  echo
  echo "+ $*"
  set +e
  "$@"
  local code=$?
  set -e
  echo "exit:$code"
  return "$code"
}

expect_reject() {
  echo
  echo "+ $*"
  set +e
  "$@"
  local code=$?
  set -e
  echo "exit:$code"
  if [[ "$code" -eq 0 ]]; then
    echo "expected a non-zero exit" >&2
    exit 1
  fi
}

field() {
  local label="$1"
  local file="$2"
  sed -n "s/^${label}: //p" "$file" | head -n 1
}

gen() {
  local name="$1"
  local algo="$2"
  run "$AEGIS" --home "$HOME_DIR" keys generate \
    --name "$name" --algorithm "$algo" --passphrase-file "$PASS"
}

gen treasury-spend-mldsa mldsa65
gen treasury-spend-slh slh-shake-192s
gen treasury-recovery-mldsa mldsa65
gen treasury-recovery-slh slh-shake-192s

init_out="$HOME_DIR/init.out"
run "$AEGIS" --home "$HOME_DIR" devnet init \
  --allocation 1000000 \
  --spend-mldsa treasury-spend-mldsa \
  --spend-slh treasury-spend-slh \
  --recovery-mldsa treasury-recovery-mldsa \
  --recovery-slh treasury-recovery-slh \
  --passphrase-file "$PASS" | tee "$init_out"
TREASURY="$(field treasury_address "$init_out")"
echo "parsed_treasury=$TREASURY"

gen account-spend-mldsa mldsa65
gen account-spend-slh slh-shake-192s
gen account-recovery-mldsa mldsa65
gen account-recovery-slh slh-shake-192s

run "$AEGIS" --home "$HOME_DIR" account create \
  --funding "$TREASURY" \
  --endowment 5000 \
  --spend-mldsa account-spend-mldsa \
  --spend-slh account-spend-slh \
  --recovery-mldsa account-recovery-mldsa \
  --recovery-slh account-recovery-slh \
  --funding-mldsa treasury-spend-mldsa \
  --funding-slh treasury-spend-slh \
  --passphrase-file "$PASS"

list="$HOME_DIR/list.out"
run "$AEGIS" --home "$HOME_DIR" account list | tee "$list"
ACCOUNT_B="$(grep '^address: ' "$list" | sed 's/^address: //' | grep -v -F "$TREASURY" | head -n 1)"
echo "parsed_account_b=$ACCOUNT_B"

run "$AEGIS" --home "$HOME_DIR" account show --address "$TREASURY"
run "$AEGIS" --home "$HOME_DIR" account show --address "$ACCOUNT_B"

tx="$HOME_DIR/transfer.tx"
run "$AEGIS" --home "$HOME_DIR" transfer \
  --from "$ACCOUNT_B" --to "$TREASURY" --amount 100 \
  --spend-mldsa account-spend-mldsa --spend-slh account-spend-slh \
  --passphrase-file "$PASS" --out "$tx"
run "$AEGIS" --home "$HOME_DIR" account show --address "$ACCOUNT_B"

expect_reject "$AEGIS" --home "$HOME_DIR" tx submit --file "$tx"

expect_reject "$AEGIS" --home "$HOME_DIR" transfer \
  --from "$ACCOUNT_B" --to "$TREASURY" --amount 1 \
  --spend-mldsa account-spend-mldsa --spend-slh account-spend-slh \
  --passphrase-file "$PASS" --omit-family slh

old="$HOME_DIR/old-policy.tx"
run "$AEGIS" --home "$HOME_DIR" transfer \
  --from "$ACCOUNT_B" --to "$TREASURY" --amount 10 \
  --spend-mldsa account-spend-mldsa --spend-slh account-spend-slh \
  --passphrase-file "$PASS" --out "$old" --no-submit

gen account-spend2-mldsa mldsa65
gen account-spend2-slh slh-shake-192s
run "$AEGIS" --home "$HOME_DIR" account rotate-spend \
  --subject "$ACCOUNT_B" \
  --spend-mldsa account-spend-mldsa --spend-slh account-spend-slh \
  --new-mldsa account-spend2-mldsa --new-slh account-spend2-slh \
  --passphrase-file "$PASS"
expect_reject "$AEGIS" --home "$HOME_DIR" tx submit --file "$old"

gen recovery-spend-mldsa mldsa65
gen recovery-spend-slh slh-shake-192s
run "$AEGIS" --home "$HOME_DIR" account initiate-recovery \
  --subject "$ACCOUNT_B" \
  --recovery-mldsa account-recovery-mldsa --recovery-slh account-recovery-slh \
  --new-spend-mldsa recovery-spend-mldsa --new-spend-slh recovery-spend-slh \
  --passphrase-file "$PASS"
expect_reject "$AEGIS" --home "$HOME_DIR" transfer \
  --from "$ACCOUNT_B" --to "$TREASURY" --amount 1 \
  --spend-mldsa account-spend2-mldsa --spend-slh account-spend2-slh \
  --passphrase-file "$PASS"

run "$AEGIS" --home "$HOME_DIR" chain advance-height --by 1439
expect_reject "$AEGIS" --home "$HOME_DIR" account finalize-recovery \
  --subject "$ACCOUNT_B" \
  --recovery-mldsa account-recovery-mldsa --recovery-slh account-recovery-slh \
  --new-spend-mldsa recovery-spend-mldsa --new-spend-slh recovery-spend-slh \
  --passphrase-file "$PASS"
run "$AEGIS" --home "$HOME_DIR" chain advance-height --by 1
run "$AEGIS" --home "$HOME_DIR" account finalize-recovery \
  --subject "$ACCOUNT_B" \
  --recovery-mldsa account-recovery-mldsa --recovery-slh account-recovery-slh \
  --new-spend-mldsa recovery-spend-mldsa --new-spend-slh recovery-spend-slh \
  --passphrase-file "$PASS"

before="$HOME_DIR/before-restart.out"
after="$HOME_DIR/after-restart.out"
run "$AEGIS" --home "$HOME_DIR" account show --address "$ACCOUNT_B" | tee "$before"
run "$AEGIS" --home "$HOME_DIR" account show --address "$ACCOUNT_B" | tee "$after"
if ! cmp -s "$before" "$after"; then
  echo "restart view changed" >&2
  exit 1
fi
echo
echo "walkthrough_ok home=$HOME_DIR"
