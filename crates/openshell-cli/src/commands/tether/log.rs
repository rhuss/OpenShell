// SPDX-License-Identifier: Apache-2.0

//! The log of the foreground listener on stderr.
//!
//! Everything `tether listen` writes to stderr goes through [`report`].

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};

use jiff::Timestamp;

/// Repeats of a message are counted for this long after it was written.
const REPEAT_WINDOW_MS: i64 = 30_000;

static LOG: Mutex<ListenerLog> = Mutex::new(ListenerLog::new());

/// Write `message` as one line with the current UTC time in front.
///
/// A message is written at once unless the same one was written within the last
/// 30 seconds. Such repeats are counted, and the next line with this message
/// carries the count. A flapping connection therefore writes each of its
/// messages at most twice a minute.
pub(super) fn report(message: &str) {
    let line = LOG
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .line(message, Timestamp::now());
    if let Some(line) = line {
        eprintln!("{line}");
    }
}

/// When each message was last written, and how often it was held back since.
struct ListenerLog(BTreeMap<String, Written>);

struct Written {
    at_ms: i64,
    held_back: u32,
}

impl ListenerLog {
    const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// The line for `message` at `now`, or `None` if it is held back.
    ///
    /// The window uses the wall clock, because a timer may stand still while
    /// the laptop sleeps. A clock that went backwards holds nothing back.
    fn line(&mut self, message: &str, now: Timestamp) -> Option<String> {
        let now_ms = now.as_millisecond();
        let held_back = match self.0.get_mut(message) {
            Some(written) if (0..REPEAT_WINDOW_MS).contains(&(now_ms - written.at_ms)) => {
                written.held_back = written.held_back.saturating_add(1);
                return None;
            }
            Some(written) => written.held_back,
            None => 0,
        };
        self.0.insert(
            message.to_owned(),
            Written {
                at_ms: now_ms,
                held_back: 0,
            },
        );
        let time = now.strftime("%Y-%m-%dT%H:%M:%SZ");
        let message = message.replace('\n', " ");
        Some(match held_back {
            0 => format!("{time} {message}"),
            count => format!("{time} {message} (repeats not shown: {count})"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Report `message` at `seconds` after a fixed time.
    fn at(log: &mut ListenerLog, seconds: i64, message: &str) -> Option<String> {
        let start: Timestamp = "2026-12-23T09:30:00.750Z".parse().unwrap();
        let now = Timestamp::from_millisecond(start.as_millisecond() + seconds * 1000).unwrap();
        log.line(message, now)
    }

    #[test]
    fn tether_log_repeats_are_counted() {
        let mut log = ListenerLog::new();
        assert_eq!(
            at(&mut log, 0, "connected").unwrap(),
            "2026-12-23T09:30:00Z connected"
        );
        // Another message is not held back, and neither is a rare one.
        assert_eq!(
            at(&mut log, 1, "waiting").unwrap(),
            "2026-12-23T09:30:01Z waiting"
        );
        assert_eq!(
            at(&mut log, 100, "waiting").unwrap(),
            "2026-12-23T09:31:40Z waiting"
        );

        // A flapping connection writes one line and then the count.
        for seconds in [2, 10, 29] {
            assert_eq!(at(&mut log, seconds, "connected"), None);
        }
        assert_eq!(
            at(&mut log, 30, "connected").unwrap(),
            "2026-12-23T09:30:30Z connected (repeats not shown: 3)"
        );
        assert_eq!(at(&mut log, 59, "connected"), None);
        assert_eq!(
            at(&mut log, 200, "connected").unwrap(),
            "2026-12-23T09:33:20Z connected (repeats not shown: 1)"
        );
        // A corrected clock does not silence the log.
        assert_eq!(
            at(&mut log, 5, "connected").unwrap(),
            "2026-12-23T09:30:05Z connected"
        );
        // An error text with several lines stays one log line.
        assert_eq!(
            at(&mut log, 0, "first\nsecond").unwrap(),
            "2026-12-23T09:30:00Z first second"
        );
    }
}
