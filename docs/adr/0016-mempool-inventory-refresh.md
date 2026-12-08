# ADR 0016 — Bounded mempool inventory refresh

**Status:** accepted for private-testnet implementation

**Date:** 2026-12-07

## Context

Event-only transaction announcements can be missed during chain catch-up. A
reorganization regression exposed a valid orphan transaction retained on the
losing branch's nodes while other nodes had already reached the same canonical
tip with empty pools. No later event guaranteed another announcement.

## Decision

Each authenticated session refreshes its tip every five seconds. When the peer's
last reported tip matches the local canonical tip, the session also advertises
at most eight transaction IDs from the current pool. A per-session cursor rotates
through the sorted inventory and wraps at its end. Missed timer ticks are delayed,
not replayed in a burst. The existing outbound byte budget applies to both writes.

These messages use existing wire types. Admission, signatures, nonce ordering,
pool quotas and consensus rules remain unchanged. Unknown IDs still require
ordinary requests and validation. The tip refresh acknowledges catch-up without
echoing a tip for every received block.

## Evidence and limits

A unit regression verifies bounded rotation and empty-pool behavior. A network
regression retains a genuinely signed pending transfer before a peer connects,
then checks chain catch-up, pool discovery, mining, balances, nonce and state
agreement. The existing reorganization regression checks orphan re-admission and
subsequent conflict removal without relaxing its deadlines.

The Windows process harness also needed to drain child stdout after reading its
startup banner: dropping that pipe early could terminate the child during banner
output. Stderr and last observed statuses are now retained for diagnosis.

This is bounded anti-entropy, not a guarantee against pool starvation under
continuous churn. Large-pool rotation takes multiple intervals; repeated IDs,
peer-tip claims and shared bandwidth remain subjects for adversarial load tests.
