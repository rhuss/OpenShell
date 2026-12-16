// SPDX-License-Identifier: Apache-2.0

//! Scheduling for ordered gateway tether connection attempts.

use std::hash::{BuildHasher, RandomState};
use std::time::{Duration, SystemTime};

use crate::{FailureKind, RouteSnapshot, routes::Routes};

const ROUND_DELAYS_SECS: [u64; 6] = [5, 10, 20, 40, 80, 120];
const MAX_DELAY_MS: u64 = 120_000;

/// How long a session must last to reset the short-session schedule.
///
/// A session that ends sooner delays the next attempt on a short schedule
/// of its own, so a peer that drops each session right after activation is
/// not redialed in a tight loop.
pub const HEALTHY_SESSION: Duration = Duration::from_secs(30);
/// The nominal wait after a short session. It doubles for each consecutive
/// short session, up to [`MAX_SHORT_SESSION_DELAY`].
pub const SHORT_SESSION_DELAY: Duration = Duration::from_millis(250);
pub const MAX_SHORT_SESSION_DELAY: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
pub enum AttemptOutcome {
    Connected,
    Failed(FailureKind),
    Disconnected,
    /// An activated session ended after `lasted`. Activation proves the
    /// route, so the connection backoff resets.
    Ended {
        lasted: Duration,
    },
}

#[derive(Clone)]
pub struct Retry {
    routes: Routes,
    index: usize,
    failed_rounds: usize,
    /// Consecutive sessions that ended before [`HEALTHY_SESSION`].
    short_sessions: u32,
    jitter: RandomState,
    snapshot: RouteSnapshot,
}

impl Retry {
    pub fn new(routes: Routes) -> Self {
        Self {
            routes,
            index: 0,
            failed_rounds: 0,
            short_sessions: 0,
            jitter: RandomState::new(),
            snapshot: RouteSnapshot {
                selected_address: None,
                last_error: None,
                next_attempt_at: None,
            },
        }
    }

    /// Record the previous outcome and return the selected address and wait.
    /// On connection, retain the successful address and clear retry state.
    pub fn next(&mut self, outcome: AttemptOutcome) -> (String, Duration) {
        let mut delay = Duration::ZERO;
        let interrupted = self
            .snapshot
            .selected_address
            .as_ref()
            .map(|_| FailureKind::Interrupted);
        self.snapshot.last_error = match outcome {
            AttemptOutcome::Connected => {
                self.failed_rounds = 0;
                None
            }
            AttemptOutcome::Disconnected => {
                self.index = 0;
                interrupted
            }
            AttemptOutcome::Ended { lasted } => {
                self.index = 0;
                self.failed_rounds = 0;
                delay = self.short_session_delay(lasted);
                interrupted
            }
            AttemptOutcome::Failed(kind) => {
                self.index += 1;
                if self.index == self.routes.addresses().len() {
                    self.index = 0;
                    let nominal_ms = ROUND_DELAYS_SECS[self.failed_rounds] * 1000;
                    let extra_ms = (nominal_ms / 5).min(MAX_DELAY_MS - nominal_ms);
                    let sample = self.jitter.hash_one(self.failed_rounds) % (extra_ms + 1);
                    delay = Duration::from_millis(nominal_ms + sample);
                    self.failed_rounds = (self.failed_rounds + 1).min(ROUND_DELAYS_SECS.len() - 1);
                }
                Some(kind)
            }
        };
        let address = self.routes.addresses()[self.index].clone();
        self.snapshot.selected_address = Some(address.clone());
        self.snapshot.next_attempt_at = match outcome {
            AttemptOutcome::Connected => None,
            _ => SystemTime::now()
                .checked_add(delay)
                .and_then(|next| next.duration_since(SystemTime::UNIX_EPOCH).ok())
                .and_then(|next| i64::try_from(next.as_millis()).ok()),
        };
        (address, delay)
    }

    /// The wait after a session that lasted `lasted`: none after a healthy
    /// session, otherwise between half and all of the nominal short delay.
    fn short_session_delay(&mut self, lasted: Duration) -> Duration {
        if lasted >= HEALTHY_SESSION {
            self.short_sessions = 0;
            return Duration::ZERO;
        }
        let nominal = SHORT_SESSION_DELAY
            .saturating_mul(1 << self.short_sessions.min(5))
            .min(MAX_SHORT_SESSION_DELAY);
        let half = nominal / 2;
        let spread = u64::try_from(half.as_millis()).unwrap_or(u64::MAX - 1);
        // Salt the sample so it is independent of the round backoff jitter.
        let sample = self.jitter.hash_one(("short_session", self.short_sessions)) % (spread + 1);
        self.short_sessions = self.short_sessions.saturating_add(1);
        half + Duration::from_millis(sample)
    }

    pub fn snapshot(&self) -> RouteSnapshot {
        self.snapshot.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::candidate_deadline;
    use tokio::time::Instant;

    fn routes(values: &[&str]) -> Routes {
        Routes::parse(
            &values
                .iter()
                .map(|value| (*value).into())
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn tether_retry_clock() {
        let first = "first.example:443";
        let second = "[2001:db8::1]:65535";
        let mut retry = Retry::new(routes(&[first, second]));
        assert_eq!(
            retry.next(AttemptOutcome::Disconnected),
            (first.into(), Duration::ZERO)
        );
        let start = Instant::now();
        tokio::time::sleep_until(candidate_deadline(start)).await;
        assert_eq!(start.elapsed(), Duration::from_secs(10));

        for nominal in [5, 10, 20, 40, 80, 120, 120] {
            assert_eq!(
                retry.next(AttemptOutcome::Failed(FailureKind::Timeout)),
                (second.into(), Duration::ZERO)
            );
            let (address, delay) = retry.next(AttemptOutcome::Failed(FailureKind::Connect));
            assert_eq!(address, first);
            assert!(delay >= Duration::from_secs(nominal));
            assert!(delay <= Duration::from_millis((nominal * 1200).min(120_000)));
        }

        retry.next(AttemptOutcome::Connected);
        assert_eq!(retry.snapshot().last_error, None);
        assert_eq!(
            retry.next(AttemptOutcome::Disconnected),
            (first.into(), Duration::ZERO)
        );
        assert_eq!(
            retry.next(AttemptOutcome::Failed(FailureKind::Timeout)).0,
            second
        );
        assert!(
            retry.next(AttemptOutcome::Failed(FailureKind::Connect)).1 < Duration::from_secs(7)
        );

        for values in [
            vec![],
            vec!["a:1", "A:01"],
            vec!["[::01]:443", "[::1]:443"],
            vec!["a/b:2"],
            vec!["host name:443"],
            vec!["a:0"],
            vec!["a:65536"],
            vec!["::1:443"],
            vec![
                "a:1", "a:2", "a:3", "a:4", "a:5", "a:6", "a:7", "a:8", "a:9",
            ],
        ] {
            assert!(
                Routes::parse(
                    &values
                        .iter()
                        .map(|value| (*value).into())
                        .collect::<Vec<_>>()
                )
                .is_err(),
                "{values:?}"
            );
        }
    }

    fn unix_ms() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    #[test]
    fn tether_short_session_schedule() {
        let first = "first:443";
        let second = "second:443";
        let mut retry = Retry::new(routes(&[first, second]));
        retry.next(AttemptOutcome::Disconnected);
        retry.next(AttemptOutcome::Failed(FailureKind::Connect));
        assert!(
            retry.next(AttemptOutcome::Failed(FailureKind::Connect)).1 >= Duration::from_secs(5)
        );
        retry.next(AttemptOutcome::Failed(FailureKind::Connect));
        assert!(
            retry.next(AttemptOutcome::Failed(FailureKind::Connect)).1 >= Duration::from_secs(10)
        );

        // Consecutive short sessions wait longer each time on their own
        // schedule, never on the connection backoff, and restart at the
        // first address.
        let short = AttemptOutcome::Ended {
            lasted: Duration::from_secs(1),
        };
        for round in 0..8 {
            let before = unix_ms();
            let (address, delay) = retry.next(short);
            let after = unix_ms();
            let nominal = (SHORT_SESSION_DELAY * 2_u32.pow(round)).min(MAX_SHORT_SESSION_DELAY);
            assert_eq!(address, first);
            assert!(delay >= nominal / 2 && delay <= nominal, "{delay:?}");
            let snapshot = retry.snapshot();
            assert_eq!(snapshot.selected_address.as_deref(), Some(first));
            assert_eq!(snapshot.last_error, Some(FailureKind::Interrupted));
            let delay_ms = i64::try_from(delay.as_millis()).unwrap();
            let next = snapshot.next_attempt_at.unwrap();
            assert!((before + delay_ms..=after + delay_ms).contains(&next));
        }

        // A short session still proves the route: the next failed round
        // waits on the first connection backoff step.
        retry.next(AttemptOutcome::Failed(FailureKind::Connect));
        let (_, delay) = retry.next(AttemptOutcome::Failed(FailureKind::Connect));
        assert!(delay >= Duration::from_secs(5) && delay <= Duration::from_secs(6));

        // A healthy session redials at once and restarts the short schedule.
        let healthy = AttemptOutcome::Ended {
            lasted: HEALTHY_SESSION,
        };
        assert_eq!(retry.next(healthy), (first.into(), Duration::ZERO));
        assert_eq!(retry.snapshot().last_error, Some(FailureKind::Interrupted));
        let (_, delay) = retry.next(AttemptOutcome::Ended {
            lasted: Duration::ZERO,
        });
        assert!(delay >= SHORT_SESSION_DELAY / 2 && delay <= SHORT_SESSION_DELAY);
    }

    #[tokio::test(start_paused = true)]
    async fn tether_snapshot_is_read_only() {
        let mut observed = Retry::new(routes(&["first:443", "second:443"]));
        observed.next(AttemptOutcome::Disconnected);
        let mut unobserved = observed.clone();
        let failure = AttemptOutcome::Failed(FailureKind::Timeout);
        for _ in 0..4 {
            let snapshot = observed.snapshot();
            tokio::time::advance(Duration::from_secs(1)).await;
            assert_eq!(observed.snapshot(), snapshot);
            let actual = observed.next(failure);
            let expected = unobserved.next(failure);
            assert_eq!(actual, expected);
            let start = Instant::now();
            assert_eq!(
                candidate_deadline(start + actual.1),
                candidate_deadline(start + expected.1)
            );
        }
    }
}
