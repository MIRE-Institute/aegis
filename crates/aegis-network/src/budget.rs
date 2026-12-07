//! Per-session serving budgets. Valid requests wait instead of being penalized.

use std::time::Duration;

use tokio::time::{sleep, Instant};

use crate::frame::MAX_FRAME;
use crate::message::Message;
use crate::NetError;

const NANOS: u128 = 1_000_000_000;
pub(crate) const REQUESTS_PER_SECOND: u64 = 64;
pub(crate) const BYTES_PER_SECOND: u64 = 16 * 1024 * 1024;

pub(crate) struct ServingBudget {
    requests: Bucket,
    bytes: Bucket,
}

impl ServingBudget {
    pub(crate) fn new() -> Self {
        Self {
            requests: Bucket::new(REQUESTS_PER_SECOND, REQUESTS_PER_SECOND),
            bytes: Bucket::new(BYTES_PER_SECOND, (MAX_FRAME + 4) as u64),
        }
    }

    pub(crate) async fn request(&mut self, message: &Message) -> Result<(), NetError> {
        if matches!(
            message,
            Message::GetHeaders { .. }
                | Message::GetBlocks(_)
                | Message::GetTx(_)
                | Message::Ping(_)
        ) {
            self.requests.acquire(1).await?;
        }
        Ok(())
    }

    pub(crate) async fn frame(&mut self, payload_len: usize) -> Result<(), NetError> {
        if payload_len == 0 || payload_len > MAX_FRAME {
            return Err(NetError::Msg("outgoing frame exceeds serving budget"));
        }
        self.bytes.acquire((payload_len + 4) as u64).await
    }
}

struct Bucket {
    rate: u64,
    capacity: u128,
    // Credits are scaled by 1e9 so frequent reads retain fractional refills.
    credits: u128,
    updated: Instant,
}

impl Bucket {
    fn new(rate: u64, capacity: u64) -> Self {
        Self {
            rate,
            capacity: u128::from(capacity) * NANOS,
            credits: u128::from(capacity) * NANOS,
            updated: Instant::now(),
        }
    }

    async fn acquire(&mut self, amount: u64) -> Result<(), NetError> {
        let cost = u128::from(amount) * NANOS;
        if cost > self.capacity {
            return Err(NetError::Msg("serving cost exceeds burst capacity"));
        }
        loop {
            let now = Instant::now();
            let refill = now
                .duration_since(self.updated)
                .as_nanos()
                .saturating_mul(u128::from(self.rate));
            self.credits = self.credits.saturating_add(refill).min(self.capacity);
            self.updated = now;
            if self.credits >= cost {
                self.credits -= cost;
                return Ok(());
            }
            let nanos = (cost - self.credits).div_ceil(u128::from(self.rate));
            sleep(Duration::from_nanos(nanos as u64)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn mixed_requests_share_one_bounded_budget() {
        let mut budget = ServingBudget::new();
        let start = Instant::now();
        let requests = [
            Message::GetHeaders {
                from_height: 1,
                max: 64,
            },
            Message::GetBlocks(Vec::new()),
            Message::Ping(0),
            Message::GetTx(Vec::new()),
        ];
        for i in 0..192 {
            budget.request(&requests[i % requests.len()]).await.unwrap();
            if i == 63 {
                assert_eq!(Instant::now(), start);
            }
        }
        // Burst 64 plus 128 replenished credits requires at least two seconds.
        assert!(start.elapsed() >= Duration::from_secs(2));
        // Requested responses are not charged as new serving requests.
        let after_requests = Instant::now();
        for _ in 0..256 {
            budget.request(&Message::Block(Vec::new())).await.unwrap();
        }
        assert_eq!(Instant::now(), after_requests);
    }

    #[tokio::test(start_paused = true)]
    async fn maximum_frames_are_paced_and_idle_credit_is_capped() {
        let mut budget = ServingBudget::new();
        let start = Instant::now();
        for _ in 0..9 {
            budget.frame(MAX_FRAME).await.unwrap();
        }
        let expected =
            Duration::from_secs_f64((8 * (MAX_FRAME + 4)) as f64 / BYTES_PER_SECOND as f64);
        assert!(start.elapsed() >= expected);
        sleep(Duration::from_secs(60)).await;
        let after_idle = Instant::now();
        budget.frame(MAX_FRAME).await.unwrap();
        assert_eq!(Instant::now(), after_idle);
        budget.frame(MAX_FRAME).await.unwrap();
        assert!(after_idle.elapsed() >= Duration::from_millis(250));
        assert!(budget.frame(MAX_FRAME + 1).await.is_err());
    }
}
