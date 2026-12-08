# ADR 0015 — Pending-handshake admission and lifetime

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-07

## Context

AEG-NET-001 demonstrated that silent connections could occupy the global
handshake pool and prevent legitimate new connections. The former counter
was incremented inside spawned TLS tasks, allowing admission races, and its
guard was held for the entire authenticated session. The application-level
Hello read was not bounded by the TLS handshake timer.

## Decision

Reserve capacity atomically before spawning a TLS task. Outbound attempts reserve
after address resolution and before TCP connect. Reservations use a bounded
per-source map with IPv4-mapped IPv6 addresses normalized to the equivalent IPv4
address. Native IPv6 addresses remain distinct.

| Limit | Value |
|---|---:|
| Total unauthenticated reservations | 32 |
| Inbound reservations | 24 |
| Outbound reservations | 8 |
| Reservations per source IP, per direction | 8 |
| Deadline from reservation through TCP/TLS/Hello setup | 10 seconds |

Inbound traffic cannot occupy the eight slots reserved for outbound attempts.
Inbound and outbound source counts are separate, allowing outbound attempts even
when inbound reservations from the same address are full. DNS resolution precedes
reservation and is not covered by this deadline. Tokio deadlines cancel async
waits; they do not preempt synchronous cryptographic CPU work.

The reservation guard releases capacity on failure, timeout, duplicate-session
rejection, pause/shutdown cancellation or dropped task. An authenticated session
releases its reservation immediately after insertion in the peer table; it does
not consume a pending slot for its entire lifetime. Empty source-map entries are
removed. Established-session limits remain 16 inbound, 8 outbound and 8 per IP,
and are rechecked under the insertion lock to prevent concurrent completions
from exceeding them. At most 32 pending plus 24 established sessions are allowed
by these application-level tables; kernel listen queues are separate.

Status and administrative metrics expose `pending_handshakes`,
`handshake_rejections_source` and `handshake_rejections_capacity`. The rejection
counters describe reservation refusals; established-table refusals are not counted
as pending-capacity refusals. Refusals are not malformed frames or authenticated
protocol violations. No source addresses are published in these counters.

## Validation and remaining scope

The complete Windows release workspace suite passed 81 tests with zero failures
and zero ignored tests. Formatting and strict workspace Clippy passed. The
focused six-test network cluster run also passed before the final full sweep.

The bounded loopback reproduction uses 40 silent sockets from one loopback source
and a pinned honest peer from another. It requires at most eight silent pending
slots, honest inbound authentication, honest reconnect after pause/resume while
those slots remain occupied, zero peer violations, and no pending slot for the
established honest session. Other socket tests exercise timeout, TLS-error and
pause cleanup. Unit tests cover mapped IPv4/native IPv6 accounting, reserved
outbound capacity, concurrent admission, dropped tasks and the remaining Hello
deadline using an in-memory framed stream. They do not constitute an authenticated
malicious-Hello TLS campaign or physical-network validation.

This mitigates the reproduced single-source admission failure. Attackers with
many source addresses can still exhaust inbound capacity; users behind one NAT
share a quota. Native IPv6 addresses are not grouped by prefix. Reserved outbound
capacity does not guarantee an authenticated session: pins, remote availability
and the canonical dial-direction rule still apply. Reconnect-rate limits,
prefix-aware admission and wider resource accounting remain future work.

There is no wire-format or consensus change, no chain reset and no relaxation of
certificate pinning, hybrid key exchange, Hello authorization or transaction
verification.
