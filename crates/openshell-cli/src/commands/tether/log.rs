// SPDX-License-Identifier: Apache-2.0

//! The log of the foreground listener on stderr.
//!
//! Everything `tether listen` writes to stderr goes through [`report`]. A
//! message is written at once, unless the same one was written within the last
//! 30 seconds. Such a repeat is held back and counted. At the end of the 30
//! seconds, the last repeat of each message is written with its own time and the
//! count.
//!
//! The lines are always in the order in which their events happened: held-back
//! lines go out before any newer line. The last line therefore matches the real
//! state at the latest 30 seconds after an event, and a flapping connection
//! writes few lines.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use jiff::Timestamp;
use tokio::sync::Notify;

/// Repeats of a message are held back for this long after it was written.
const REPEAT_WINDOW_MS: i64 = 30_000;

static LOG: Mutex<ListenerLog> = Mutex::new(ListenerLog::new());
static REPORTED: Notify = Notify::const_new();

/// Report `message` with the current time.
pub(super) fn report(message: &str) {
    write(|log, now_ms| log.report(message, now_ms));
    REPORTED.notify_one();
}

/// Write held-back lines when their time comes. Run this next to the listener.
pub(super) async fn write_held_back() -> Infallible {
    loop {
        let wait = LOG
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_due(Timestamp::now().as_millisecond());
        match wait {
            None => REPORTED.notified().await,
            Some(wait_ms) => {
                // A timer may stand still while the laptop sleeps, so look at the
                // clock again after a second at most.
                let wait = Duration::from_millis(wait_ms.unsigned_abs());
                tokio::time::sleep(wait.min(Duration::from_secs(1))).await;
                write(ListenerLog::write_due);
            }
        }
    }
}

/// Write all held-back lines before the process ends or is replaced.
pub(super) fn finish() {
    write(ListenerLog::write_all);
}

fn write(step: impl FnOnce(&mut ListenerLog, i64) -> Vec<String>) {
    let mut log = LOG.lock().unwrap_or_else(PoisonError::into_inner);
    for line in step(&mut log, Timestamp::now().as_millisecond()) {
        eprintln!("{line}");
    }
}

/// The messages written so far, and what is held back of each.
struct ListenerLog {
    messages: BTreeMap<String, Entry>,
    /// Number of the next held-back event.
    next_event: u64,
}

struct Entry {
    written_ms: i64,
    held_back: Option<HeldBack>,
}

#[derive(Clone, Copy)]
struct HeldBack {
    last_ms: i64,
    last_event: u64,
    repeats: u32,
}

impl Entry {
    /// Time until a repeat may be written. A clock that went backwards holds
    /// nothing back.
    fn wait_ms(&self, now_ms: i64) -> i64 {
        let age = now_ms - self.written_ms;
        if (0..REPEAT_WINDOW_MS).contains(&age) {
            REPEAT_WINDOW_MS - age
        } else {
            0
        }
    }
}

impl ListenerLog {
    const fn new() -> Self {
        Self {
            messages: BTreeMap::new(),
            next_event: 0,
        }
    }

    /// The lines to write when `message` occurs at `now_ms`.
    fn report(&mut self, message: &str, now_ms: i64) -> Vec<String> {
        let mut repeats = 0;
        if let Some(entry) = self.messages.get_mut(message) {
            let earlier = entry.held_back.map_or(0, |held| held.repeats);
            if entry.wait_ms(now_ms) > 0 {
                entry.held_back = Some(HeldBack {
                    last_ms: now_ms,
                    last_event: self.next_event,
                    repeats: earlier.saturating_add(1),
                });
                self.next_event += 1;
                return self.write_due(now_ms);
            }
            if earlier > 0 {
                repeats = earlier.saturating_add(1);
            }
            entry.held_back = None;
        }
        let mut lines = self.write_all(now_ms);
        self.messages.insert(
            message.to_owned(),
            Entry {
                written_ms: now_ms,
                held_back: None,
            },
        );
        lines.push(line(message, now_ms, repeats));
        lines
    }

    /// Time until held-back lines are due, or `None` if there are none.
    fn next_due(&self, now_ms: i64) -> Option<i64> {
        self.messages
            .values()
            .filter(|entry| entry.held_back.is_some())
            .map(|entry| entry.wait_ms(now_ms))
            .min()
    }

    /// All held-back lines if one of them is due. Writing only that one could
    /// put an older event behind a newer one.
    fn write_due(&mut self, now_ms: i64) -> Vec<String> {
        if self.next_due(now_ms) == Some(0) {
            self.write_all(now_ms)
        } else {
            Vec::new()
        }
    }

    /// All held-back lines, in the order in which their events last happened.
    fn write_all(&mut self, now_ms: i64) -> Vec<String> {
        let mut held: Vec<_> = self
            .messages
            .iter_mut()
            .filter_map(|(message, entry)| {
                let held = entry.held_back.take()?;
                entry.written_ms = now_ms;
                Some((held, message))
            })
            .collect();
        held.sort_by_key(|(held, _)| held.last_event);
        held.into_iter()
            .map(|(held, message)| line(message, held.last_ms, held.repeats))
            .collect()
    }
}

/// One log line. `repeats` counts the events since the previous line with this
/// message, and includes the one that this line shows.
fn line(message: &str, at_ms: i64, repeats: u32) -> String {
    let time = Timestamp::from_millisecond(at_ms).unwrap_or_default();
    let time = time.strftime("%Y-%m-%dT%H:%M:%SZ");
    let message = message.replace('\n', " ");
    match repeats {
        0 => format!("{time} {message}"),
        repeats => format!("{time} {message} (repeats: {repeats})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Milliseconds at `seconds` after a fixed time.
    fn at(seconds: i64) -> i64 {
        let start: Timestamp = "2026-12-23T09:30:00.750Z".parse().unwrap();
        start.as_millisecond() + seconds * 1000
    }

    fn report(log: &mut ListenerLog, seconds: i64, message: &str) -> Vec<String> {
        log.report(message, at(seconds))
    }

    const NOTHING: [&str; 0] = [];

    #[test]
    fn tether_log_writes_rare_messages_at_once() {
        let mut log = ListenerLog::new();
        for (seconds, message, line) in [
            (0, "connected", "2026-12-23T09:30:00Z connected"),
            (1, "waiting", "2026-12-23T09:30:01Z waiting"),
            (30, "connected", "2026-12-23T09:30:30Z connected"),
            (100, "waiting", "2026-12-23T09:31:40Z waiting"),
            // An error text with several lines stays one log line.
            (100, "first\nsecond", "2026-12-23T09:31:40Z first second"),
            // A clock that was corrected does not silence the log.
            (5, "waiting", "2026-12-23T09:30:05Z waiting"),
        ] {
            assert_eq!(report(&mut log, seconds, message), [line]);
            assert_eq!(log.next_due(at(seconds)), None);
        }
    }

    #[test]
    fn tether_log_ends_with_the_last_state() {
        let mut log = ListenerLog::new();
        report(&mut log, 0, "connected");
        report(&mut log, 5, "waiting");
        for (seconds, message) in [
            (6, "connected"),
            (7, "waiting"),
            (8, "connected"),
            (9, "waiting"),
            (10, "connected"),
        ] {
            assert_eq!(report(&mut log, seconds, message), NOTHING);
        }
        // The window of the first message ends first. Everything goes out then,
        // because "waiting" alone would come too late and look like the state.
        assert_eq!(log.next_due(at(10)), Some(20_000));
        assert_eq!(log.write_due(at(29)), NOTHING);
        assert_eq!(
            log.write_due(at(30)),
            [
                "2026-12-23T09:30:09Z waiting (repeats: 2)",
                "2026-12-23T09:30:10Z connected (repeats: 3)",
            ]
        );
        assert_eq!(log.next_due(at(30)), None);

        // The window starts over, so no repeat waits for more than 30 seconds.
        assert_eq!(report(&mut log, 31, "waiting"), NOTHING);
        assert_eq!(log.next_due(at(31)), Some(29_000));
        assert_eq!(
            log.write_all(at(32)),
            ["2026-12-23T09:30:31Z waiting (repeats: 1)"]
        );
        assert_eq!(log.write_all(at(33)), NOTHING);
    }

    #[test]
    fn tether_log_lines_stay_in_order() {
        let mut log = ListenerLog::new();
        report(&mut log, 0, "connected");
        report(&mut log, 1, "connected");
        // A new message is not held back, and older events go before it.
        assert_eq!(
            report(&mut log, 10, "credential expired"),
            [
                "2026-12-23T09:30:01Z connected (repeats: 1)",
                "2026-12-23T09:30:10Z credential expired",
            ]
        );
        // The timer may come late. The next event then carries the count.
        report(&mut log, 12, "connected");
        report(&mut log, 13, "credential expired");
        assert_eq!(
            report(&mut log, 50, "connected"),
            [
                "2026-12-23T09:30:13Z credential expired (repeats: 1)",
                "2026-12-23T09:30:50Z connected (repeats: 2)",
            ]
        );
    }
}
