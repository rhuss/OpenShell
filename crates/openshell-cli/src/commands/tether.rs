// SPDX-License-Identifier: Apache-2.0

//! Local commands for the direct gateway tether.

#[cfg(unix)]
pub mod enroll;
#[cfg(unix)]
pub mod listener;
#[cfg(unix)]
mod status;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{TetherCommand, run_tether};
