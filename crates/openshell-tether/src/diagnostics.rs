// SPDX-License-Identifier: Apache-2.0

//! Shared clocks and throttling for sanitized tether observations.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};
use tokio::time::Instant;

use crate::FailureKind;

pub fn utc_now_ms() -> Option<i64> {
    let elapsed = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?;
    i64::try_from(elapsed.as_millis()).ok()
}

/// Wait until the wall clock reaches `deadline_ms`, in Unix milliseconds.
///
/// The clock is read again at least every 30 seconds, so a clock change or a
/// suspended host does not stretch the wait.
pub async fn wait_until_ms(deadline_ms: i64) {
    const RECHECK: Duration = Duration::from_secs(30);
    loop {
        let Some(now) = utc_now_ms() else {
            tokio::time::sleep(RECHECK).await;
            continue;
        };
        let remaining = deadline_ms.saturating_sub(now);
        if remaining <= 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(remaining.cast_unsigned()).min(RECHECK)).await;
    }
}

/// Bound repeated messages by category while allowing a new failure through.
#[derive(Default)]
pub struct FailureLog {
    emitted: HashMap<FailureKind, Instant>,
}

impl FailureLog {
    pub fn should_emit(&mut self, failure: FailureKind, now: Instant) -> bool {
        const INTERVAL: Duration = Duration::from_secs(30);
        if self
            .emitted
            .get(&failure)
            .is_some_and(|last| now.duration_since(*last) < INTERVAL)
        {
            return false;
        }
        self.emitted.insert(failure, now);
        true
    }
}
