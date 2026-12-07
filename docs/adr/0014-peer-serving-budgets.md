# ADR 0014 — Per-session serving budgets

**Status:** accepted for devnet implementation

**Date:** 2026-12-07

## Context

Honest genesis synchronization previously triggered the gossip frame-rate cap.
Separating solicited responses from unsolicited traffic fixed that class of
false violation, but left GetHeaders, GetBlocks and Ping requests unpaced.
Batch-size limits bound a single response; they do not bound repeated requests.

## Decision

Each established session has two independent integer token buckets:

| Budget | Refill rate | Maximum initial/idle credit |
|---|---:|---:|
| Serving requests | 64 requests/s | 64 requests |
| Outbound framed application data | 16 MiB/s | One maximum frame plus its 4-byte length prefix |

GetHeaders, GetBlocks, GetTx and Ping share the same serving-request bucket.
The charge occurs before message handling, including for empty requests and
requests for unknown objects. All established-session writes share the byte
bucket, including solicited blocks, headers, transactions, gossip and pings.
Bytes are charged using the canonical encoded payload plus the length prefix.
TLS overhead is not counted. The initial Hello exchange precedes these budgets
and remains governed by the existing handshake admission and timeout rules.

Over an interval of duration T, the corresponding budget allows at most its
initial burst plus its refill rate times T. These are token-bucket bounds, not
fixed wall-clock-second windows. Fractional credit is retained using integer
nanosecond accounting; idle credit is capped.

Valid requests wait for credit instead of becoming protocol violations.
The existing bounded reader channel applies backpressure while handling waits.
Existing frame-length, decode, unsolicited-response, gossip-rate, batch-size,
signature and consensus checks remain enforced. No frame is dropped merely to
make a violation counter disappear.

## Compatibility and limits

This changes local resource scheduling, not wire encoding, genesis, transaction
authorization, fork choice or monetary policy. No migration or chain reset is
required. Existing peers can communicate using the same protocol. The rates are
initial devnet settings requiring workload measurements before production use.

Budgets are per session and reset on reconnection. They do not establish fair
admission, identity-wide limits across reconnects, aggregate node bandwidth
limits, CPU cost accounting, or availability against malicious known peers.
Response batches can already be assembled before their writes are paced;
existing allocation caps still matter. Pending-handshake fairness remains open.

## Validation

Deterministic tests use Tokio's test-only virtual clock to check mixed-request
bursts, sustained request pacing, idle credit caps and maximum-frame byte pacing.
A bounded in-memory stream test checks paced frame contents and a minimum send
duration. It does not replace an authenticated adversarial TLS workload test.

Acceptance also requires the existing 2,000-block genesis sync with no peer
violations, automatic partition recovery and five-process reorg/restart
regressions. The complete Windows release workspace run passed all 74 tests;
strict Clippy and formatting checks passed. Linux and physical-network validation
remain separate evidence. See the validation summary for the recorded test scope.
