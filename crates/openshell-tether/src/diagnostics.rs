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
