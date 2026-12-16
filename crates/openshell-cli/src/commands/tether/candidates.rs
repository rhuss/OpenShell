// SPDX-License-Identifier: Apache-2.0

//! Accepting tether network candidates that are not yet authenticated.
//!
//! Anyone who can reach a listen address can connect to it. Each accepted
//! connection becomes a candidate that must start its TLS handshake within
//! [`CLIENT_HELLO_WAIT`] and then pass caller-defined verification within
//! its own deadline. Candidates are verified concurrently. Accepting a
//! candidate beyond [`MAX_PENDING_CANDIDATES`] drops the oldest candidate of
//! the source with the most, so idle, stalled or newly opened connections
//! from one source cannot evict the paired peer's handshake. A source is an
//! IPv4 address or an IPv6 /64 prefix. A host that shares the paired peer's
//! source, or that connects from more sources than the table holds, can
//! still evict it by opening connections faster than its handshake
//! completes.

use std::collections::VecDeque;
use std::future::{Future, Ready, ready};
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use futures::StreamExt as _;
use futures::future::{AbortHandle, Abortable, Join, join};
use futures::stream::FuturesUnordered;
use nix::errno::Errno;
use openshell_core::net::set_tcp_nodelay_best_effort;
use openshell_tether::FailureKind;
use tokio::net::{TcpListener, TcpStream};
use tokio::time::Instant;

/// Candidates verified at once.
pub(super) const MAX_PENDING_CANDIDATES: usize = 16;

/// Time a new connection has to send the first bytes of its TLS handshake.
pub(super) const CLIENT_HELLO_WAIT: Duration = Duration::from_secs(2);

const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);
const ACCEPT_WARNING_INTERVAL: Duration = Duration::from_secs(30);

static LAST_ACCEPT_WARNING: Mutex<Option<Instant>> = Mutex::new(None);

/// Network candidates accepted from one listener and verified concurrently.
pub(super) struct Candidates<'a, S, F: Future> {
    listener: &'a TcpListener,
    verify: S,
    pending: FuturesUnordered<Abortable<Join<Ready<u64>, F>>>,
    /// Pending candidates, oldest first.
    order: VecDeque<Pending>,
    next_id: u64,
}

struct Pending {
    id: u64,
    source: IpAddr,
    abort: AbortHandle,
}

impl<'a, S, F> Candidates<'a, S, F>
where
    S: FnMut(TcpStream) -> F,
    F: Future,
{
    /// Verify each connection accepted from `listener` with `verify`.
    pub(super) fn new(listener: &'a TcpListener, verify: S) -> Self {
        Self {
            listener,
            verify,
            pending: FuturesUnordered::new(),
            order: VecDeque::new(),
            next_id: 0,
        }
    }

    /// Accept connections until one candidate finishes and return its result.
    ///
    /// Fails only when the listener itself fails. Dropping the returned
    /// future keeps the candidates in progress for the next call.
    pub(super) async fn next(&mut self) -> io::Result<F::Output> {
        loop {
            tokio::select! {
                // Finished and evicted candidates are reaped before the next
                // accept, so an evicted candidate's socket closes at once and
                // at most MAX_PENDING_CANDIDATES sockets stay open.
                biased;
                Some(finished) = self.pending.next() => {
                    // A dropped candidate already left `order`.
                    if let Ok((id, output)) = finished {
                        self.order.retain(|pending| pending.id != id);
                        return Ok(output);
                    }
                }
                socket = next_connection(self.listener) => self.push(socket?),
            }
        }
    }

    fn push(&mut self, socket: TcpStream) {
        // A connection that already failed has no source to account it to.
        if let Ok(peer) = socket.peer_addr() {
            self.push_from(socket, peer.ip());
        }
    }

    fn push_from(&mut self, socket: TcpStream, address: IpAddr) {
        let source = source_of(address);
        let evicted = if self.order.len() >= MAX_PENDING_CANDIDATES {
            self.busiest_source()
        } else {
            None
        };
        if let Some(evicted) = evicted
            && let Some(position) = self
                .order
                .iter()
                .position(|pending| pending.source == evicted)
            && let Some(oldest) = self.order.remove(position)
        {
            oldest.abort.abort();
        }
        let id = self.next_id;
        self.next_id += 1;
        let (abort, registration) = AbortHandle::new_pair();
        self.order.push_back(Pending { id, source, abort });
        let candidate = join(ready(id), (self.verify)(socket));
        self.pending.push(Abortable::new(candidate, registration));
    }

    fn pending_from(&self, source: IpAddr) -> usize {
        self.order
            .iter()
            .filter(|pending| pending.source == source)
            .count()
    }

    /// The source with the most pending candidates. On a tie, the source
    /// whose oldest candidate has waited longest.
    fn busiest_source(&self) -> Option<IpAddr> {
        let mut busiest: Option<(IpAddr, usize)> = None;
        for pending in &self.order {
            let count = self.pending_from(pending.source);
            if busiest.is_none_or(|(_, most)| count > most) {
                busiest = Some((pending.source, count));
            }
        }
        busiest.map(|(source, _)| source)
    }
}

/// The source a candidate from `address` is accounted to: an IPv4 address,
/// or the /64 prefix of an IPv6 address, since one host commonly holds a
/// whole /64.
fn source_of(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(address) => IpAddr::V6(Ipv6Addr::from_bits(
            address.to_bits() & !u128::from(u64::MAX),
        )),
        address @ IpAddr::V4(_) => address,
    }
}

/// Wait until a new connection sends the first bytes of its handshake.
pub(super) async fn client_hello(socket: &TcpStream) -> Result<(), FailureKind> {
    let mut first = [0; 1];
    match tokio::time::timeout(CLIENT_HELLO_WAIT, socket.peek(&mut first)).await {
        Ok(Ok(read)) if read > 0 => Ok(()),
        Ok(_) => Err(FailureKind::Connect),
        Err(_) => Err(FailureKind::Timeout),
    }
}

/// Accept the next connection.
///
/// A failure of one pending connection is skipped. Running out of
/// descriptors, buffers or memory backs off briefly with a throttled
/// warning. Only a failure of the listening socket itself is returned.
pub(super) async fn next_connection(listener: &TcpListener) -> io::Result<TcpStream> {
    accept_with(|| listener.accept()).await
}

async fn accept_with<A, F>(mut accept_once: A) -> io::Result<TcpStream>
where
    A: FnMut() -> F,
    F: Future<Output = io::Result<(TcpStream, SocketAddr)>>,
{
    loop {
        let error = match accept_once().await {
            Ok((socket, _)) => {
                set_tcp_nodelay_best_effort(&socket);
                return Ok(socket);
            }
            Err(error) => error,
        };
        match AcceptFailure::of(&error) {
            AcceptFailure::Connection => {
                tracing::debug!(%error, "tether connection failed before accept");
            }
            AcceptFailure::Backoff => {
                if accept_warning_due(Instant::now()) {
                    tracing::warn!(%error, "tether listener cannot accept connections; retrying");
                }
                tokio::time::sleep(ACCEPT_BACKOFF).await;
            }
            AcceptFailure::Listener => return Err(error),
        }
    }
}

fn accept_warning_due(now: Instant) -> bool {
    let mut last = LAST_ACCEPT_WARNING
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if last.is_some_and(|last| now.duration_since(last) < ACCEPT_WARNING_INTERVAL) {
        return false;
    }
    *last = Some(now);
    true
}

#[derive(Debug, Eq, PartialEq)]
enum AcceptFailure {
    /// The pending connection failed; accept the next one at once.
    Connection,
    /// The process is short of resources, or the error is unknown.
    Backoff,
    /// The listening socket is unusable.
    Listener,
}

impl AcceptFailure {
    fn of(error: &io::Error) -> Self {
        let Some(code) = error.raw_os_error() else {
            return Self::Backoff;
        };
        match Errno::from_raw(code) {
            // Linux reports pending network errors of the new connection
            // from accept; they say nothing about the listener.
            Errno::ECONNABORTED
            | Errno::ECONNRESET
            | Errno::EINTR
            | Errno::EPROTO
            | Errno::EPERM
            | Errno::ETIMEDOUT
            | Errno::ENETDOWN
            | Errno::ENETUNREACH
            | Errno::EHOSTDOWN
            | Errno::EHOSTUNREACH
            | Errno::ENOPROTOOPT
            | Errno::EOPNOTSUPP => Self::Connection,
            Errno::EBADF | Errno::EINVAL | Errno::ENOTSOCK | Errno::EFAULT => Self::Listener,
            _ => Self::Backoff,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_core::net::connect_tcp_nodelay_best_effort;
    use std::net::Ipv4Addr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Push the gateway's candidate from `gateway_source`, then push up to
    /// `flood_total` idle connections from `flood_source(n)` while the
    /// gateway's handshake takes 200 ms. Returns whether the gateway was
    /// verified.
    async fn gateway_survives(
        gateway_source: IpAddr,
        flood_source: impl Fn(u16) -> IpAddr + Send + Sync,
        flood_total: u16,
    ) -> bool {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        // Every test connection comes from 127.0.0.1, and macOS assigns no
        // other loopback address, so candidates are pushed with injected
        // source addresses.
        let flood_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let flood_address = flood_listener.local_addr().unwrap();
        let mut candidates = Candidates::new(&listener, |mut socket: TcpStream| async move {
            client_hello(&socket).await?;
            let mut greeting = [0; 8];
            match tokio::time::timeout(Duration::from_secs(5), socket.read_exact(&mut greeting))
                .await
            {
                Ok(Ok(_)) => Ok(greeting),
                _ => Err(FailureKind::Timeout),
            }
        });

        // The gateway's handshake outlasts many rounds of the flood.
        let gateway = tokio::spawn(async move {
            let mut socket = connect_tcp_nodelay_best_effort(address).await.unwrap();
            socket.write_all(b"gate").await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = socket.write_all(b"way!").await;
            socket
        });
        let (server, _) = listener.accept().await.unwrap();
        candidates.push_from(server, gateway_source);

        let mut flood = VecDeque::new();
        let mut pushed = 0;
        let verified = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                for _ in 0..MAX_PENDING_CANDIDATES {
                    if pushed == flood_total {
                        break;
                    }
                    let client = connect_tcp_nodelay_best_effort(flood_address)
                        .await
                        .unwrap();
                    let (server, _) = flood_listener.accept().await.unwrap();
                    candidates.push_from(server, flood_source(pushed));
                    pushed += 1;
                    // Keep every pending flood connection open.
                    flood.push_back(client);
                    if flood.len() > 2 * MAX_PENDING_CANDIDATES {
                        flood.pop_front();
                    }
                }
                if let Ok(Ok(Ok(greeting))) =
                    tokio::time::timeout(Duration::from_millis(1), candidates.next()).await
                {
                    break greeting;
                }
            }
        })
        .await;
        drop(gateway.await.unwrap());
        verified.is_ok_and(|greeting| &greeting == b"gateway!")
    }

    #[tokio::test]
    async fn tether_connection_flood_does_not_evict_gateway() {
        let gateway = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // A flood from a few addresses.
        let few = |n: u16| IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1 + u8::try_from(n % 4).unwrap()));
        assert!(gateway_survives(gateway, few, u16::MAX).await);
        // A new address for every connection, all in one IPv6 /64.
        let prefix = |n: u16| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, n, 1));
        assert!(gateway_survives(gateway, prefix, u16::MAX).await);
        // Connections from the gateway's own source cost it nothing while
        // the table has room.
        let shared = |_: u16| gateway;
        let room = u16::try_from(MAX_PENDING_CANDIDATES - 1).unwrap();
        assert!(gateway_survives(gateway, shared, room).await);
    }

    #[test]
    fn tether_candidate_sources() {
        let v6 = |segments: [u16; 8]| IpAddr::V6(Ipv6Addr::from(segments));
        assert_eq!(
            source_of(v6([0x2001, 0xdb8, 1, 2, 3, 4, 5, 6])),
            v6([0x2001, 0xdb8, 1, 2, 0, 0, 0, 0])
        );
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 0, 2, 7).to_ipv6_mapped());
        assert_eq!(source_of(mapped), IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7)));
    }

    #[test]
    fn tether_accept_errors_are_classified() {
        let failure = |errno: Errno| AcceptFailure::of(&io::Error::from_raw_os_error(errno as i32));
        for errno in [
            Errno::ECONNABORTED,
            Errno::ECONNRESET,
            Errno::EINTR,
            Errno::EPROTO,
        ] {
            assert_eq!(failure(errno), AcceptFailure::Connection, "{errno}");
        }
        for errno in [Errno::EMFILE, Errno::ENFILE, Errno::ENOBUFS, Errno::ENOMEM] {
            assert_eq!(failure(errno), AcceptFailure::Backoff, "{errno}");
        }
        for errno in [Errno::EBADF, Errno::EINVAL, Errno::ENOTSOCK] {
            assert_eq!(failure(errno), AcceptFailure::Listener, "{errno}");
        }
    }

    #[tokio::test]
    async fn tether_transient_accept_errors_do_not_end_listener() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = tokio::spawn(connect_tcp_nodelay_best_effort(address));
        let mut injected = vec![Errno::EMFILE, Errno::ECONNABORTED, Errno::EPROTO];
        let accepted = tokio::time::timeout(
            Duration::from_secs(5),
            accept_with(|| {
                let injected = injected.pop();
                let listener = &listener;
                async move {
                    match injected {
                        Some(errno) => Err(io::Error::from_raw_os_error(errno as i32)),
                        None => listener.accept().await,
                    }
                }
            }),
        )
        .await
        .unwrap()
        .unwrap();
        let client = client.await.unwrap().unwrap();
        assert_eq!(accepted.peer_addr().unwrap(), client.local_addr().unwrap());

        let ended = accept_with(|| async {
            Err::<(TcpStream, SocketAddr), _>(io::Error::from_raw_os_error(Errno::EBADF as i32))
        })
        .await;
        assert_eq!(ended.unwrap_err().raw_os_error(), Some(Errno::EBADF as i32));
    }
}
