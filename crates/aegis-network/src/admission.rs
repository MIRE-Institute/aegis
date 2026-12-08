//! Bounded unauthenticated reservations, acquired before connection tasks spawn.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::time::Instant;

pub(crate) const MAX_PENDING: usize = 32;
pub(crate) const MAX_PENDING_PER_SOURCE: usize = 8;
const OUTBOUND_RESERVE: usize = 8;
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(ip)),
        ip => ip,
    }
}

#[derive(Default)]
struct State {
    sources: BTreeMap<(IpAddr, bool), usize>,
    total: usize,
    inbound: usize,
    outbound: usize,
    rejected_source: u64,
    rejected_capacity: u64,
}

#[derive(Clone, Default)]
pub(crate) struct Admission(Arc<Mutex<State>>);

#[derive(Clone, Copy)]
pub(crate) struct Snapshot {
    pub pending: usize,
    pub rejected_source: u64,
    pub rejected_capacity: u64,
}

pub(crate) struct Reservation {
    admission: Admission,
    source: (IpAddr, bool),
    deadline: Instant,
}

impl Admission {
    pub(crate) fn reserve(&self, ip: IpAddr, outbound: bool) -> Option<Reservation> {
        let ip = canonical_ip(ip);
        let source = (ip, outbound);
        let mut state = self.0.lock().unwrap_or_else(|err| err.into_inner());
        if state.sources.get(&source).copied().unwrap_or(0) >= MAX_PENDING_PER_SOURCE {
            state.rejected_source = state.rejected_source.saturating_add(1);
            return None;
        }
        if state.total >= MAX_PENDING
            || (!outbound && state.inbound >= MAX_PENDING - OUTBOUND_RESERVE)
            || (outbound && state.outbound >= OUTBOUND_RESERVE)
        {
            state.rejected_capacity = state.rejected_capacity.saturating_add(1);
            return None;
        }
        *state.sources.entry(source).or_default() += 1;
        state.total += 1;
        if outbound {
            state.outbound += 1;
        } else {
            state.inbound += 1;
        }
        Some(Reservation {
            admission: self.clone(),
            source,
            deadline: Instant::now() + HANDSHAKE_TIMEOUT,
        })
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        let state = self.0.lock().unwrap_or_else(|err| err.into_inner());
        Snapshot {
            pending: state.total,
            rejected_source: state.rejected_source,
            rejected_capacity: state.rejected_capacity,
        }
    }
}

impl Reservation {
    pub(crate) fn deadline(&self) -> Instant {
        self.deadline
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut state = self
            .admission
            .0
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        let count = state
            .sources
            .get_mut(&self.source)
            .expect("live reservation");
        *count -= 1;
        if *count == 0 {
            state.sources.remove(&self.source);
        }
        state.total -= 1;
        if self.source.1 {
            state.outbound -= 1;
        } else {
            state.inbound -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_limits_normalize_mapped_ipv4_and_release_entries() {
        let admission = Admission::default();
        let ip = "127.0.0.1".parse().unwrap();
        let slots: Vec<_> = (0..8)
            .map(|_| admission.reserve(ip, false).unwrap())
            .collect();
        assert!(admission
            .reserve("::ffff:127.0.0.1".parse().unwrap(), false)
            .is_none());
        let ipv6 = admission.reserve("::1".parse().unwrap(), false).unwrap();
        assert_eq!(admission.snapshot().pending, 9);
        drop(slots);
        drop(ipv6);
        assert_eq!(admission.snapshot().pending, 0);
        assert!(admission.0.lock().unwrap().sources.is_empty());
    }

    #[test]
    fn inbound_saturation_preserves_outbound_capacity() {
        let admission = Admission::default();
        let mut slots = Vec::new();
        for last in 1..=3 {
            for _ in 0..8 {
                slots.push(
                    admission
                        .reserve(IpAddr::from([127, 0, 0, last]), false)
                        .unwrap(),
                );
            }
        }
        assert!(admission
            .reserve("127.0.0.4".parse().unwrap(), false)
            .is_none());
        for _ in 0..8 {
            slots.push(
                admission
                    .reserve("127.0.0.1".parse().unwrap(), true)
                    .unwrap(),
            );
        }
        assert_eq!(admission.snapshot().pending, MAX_PENDING);
        assert!(admission.reserve("::1".parse().unwrap(), true).is_none());
        drop(slots);
        assert_eq!(admission.snapshot().pending, 0);
    }

    #[tokio::test]
    async fn cancelled_task_releases_its_reservation() {
        let admission = Admission::default();
        let owned = admission.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _slot = owned.reserve("::1".parse().unwrap(), false).unwrap();
            tx.send(()).unwrap();
            std::future::pending::<()>().await;
        });
        rx.await.unwrap();
        assert_eq!(admission.snapshot().pending, 1);
        task.abort();
        let _ = task.await;
        assert_eq!(admission.snapshot().pending, 0);
    }

    #[test]
    fn concurrent_reservations_cannot_race_past_source_cap() {
        let admission = Admission::default();
        let barrier = Arc::new(std::sync::Barrier::new(41));
        let snapshot = std::thread::scope(|scope| {
            for _ in 0..40 {
                let admission = admission.clone();
                let barrier = barrier.clone();
                scope.spawn(move || {
                    let _slot = admission.reserve("127.0.0.1".parse().unwrap(), false);
                    barrier.wait();
                    barrier.wait();
                });
            }
            barrier.wait();
            let snapshot = admission.snapshot();
            barrier.wait();
            snapshot
        });
        assert_eq!(snapshot.pending, MAX_PENDING_PER_SOURCE);
        assert_eq!(snapshot.rejected_source, 32);
        assert_eq!(admission.snapshot().pending, 0);
    }
}
