// SPDX-License-Identifier: Apache-2.0

//! Private primitives for the opt-in outbound gateway tether.

#[cfg(unix)]
pub mod control;
pub mod diagnostics;
mod encoding;
#[cfg(unix)]
pub mod enrollment;
pub mod retry;
#[cfg(unix)]
pub mod revocation;
pub mod routes;
pub mod session;
#[cfg(unix)]
pub mod state;
#[cfg(unix)]
pub mod store;
pub mod transport;
pub mod wire;

pub use wire::{
    FailureKind, Frame, Generation, Operation, PairId, Phase, RouteSnapshot, Side, Status, decode,
    encode,
};

#[cfg(unix)]
pub use control::{Control, ControlRequest, PeerIdentity};
#[cfg(unix)]
pub use state::Record;
#[cfg(unix)]
pub use store::Store;

/// SHA-256 digest used for opaque IDs, certificates, and receipts.
pub type Digest = [u8; 32];
