// SPDX-License-Identifier: Apache-2.0

//! Foreground listener for a saved tether pairing.

use std::convert::Infallible;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::Duration;

use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_crypto::pki::certificate_expiry_ms;
use openshell_tether::control::{Control, ControlRequest, revoke_stopped};
use openshell_tether::diagnostics::{utc_now_ms, wait_until_ms};
use openshell_tether::revocation::{
    abandon_expired_laptop_delivery, confirm, record_confirmation, withdraw_with_receipt,
};
use openshell_tether::session::{MAX_CLIENT_STREAMS, Session};
use openshell_tether::state::{ListenerStateRecord, Record, RevocationEndpoint, RevocationRecord};
use openshell_tether::store::Store;
use openshell_tether::transport::{
    Channel, ChannelPurpose, PeerTrust, TransportIdentity, accept, candidate_deadline,
    validate_listener,
};
use openshell_tether::wire::{FailureKind, Frame, Operation, PairId, Side};
use tokio::net::{TcpListener, TcpStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::candidates::{Candidates, client_hello, next_connection};
use super::enroll::{parse_local_address, parse_network_address};
use super::log::report;
use super::staging::reconcile_published;
use super::status::ListenerDiagnostics;

/// Logged when the listener stops because its withdrawal is complete.
const WITHDRAWN: &str = "Tether pairing revoked. Run tether invite to enroll again.";

/// Time a live session has to answer when the paired gateway connects again.
/// It leaves most of the candidate budget for setting up the replacement.
const STALE_SESSION_PROBE: Duration = Duration::from_secs(3);

/// An authenticated gateway connection and the deadline of its setup.
type Verified = (Channel, Instant);

struct Listener {
    peer: PeerListener,
    local: TcpListener,
    publication: Frame,
}

struct PeerListener {
    network: TcpListener,
    trust: PeerTrust,
    identity: TransportIdentity,
    commit_receipt: openshell_tether::Digest,
}

struct Exchange {
    session: Session,
    response: Frame,
    deadline: Instant,
}

impl PeerListener {
    /// Authenticate one network candidate as the paired gateway.
    async fn verify(&self, socket: TcpStream) -> Result<Verified, FailureKind> {
        let deadline = candidate_deadline(Instant::now());
        client_hello(&socket).await?;
        let channel = accept(
            socket,
            Some(&self.trust),
            &self.identity,
            ChannelPurpose::Active,
            deadline,
        )
        .await
        .map_err(|error| error.failure())?;
        Ok((channel, deadline))
    }

    /// Send `frame` on the first gateway session that completes setup,
    /// starting with the already authenticated connection in `next`.
    async fn exchange<S, F>(
        &self,
        frame: &Frame,
        gateways: &mut Candidates<'_, S, F>,
        mut next: Option<Verified>,
        diagnostics: &ListenerDiagnostics,
    ) -> Result<Exchange>
    where
        S: FnMut(TcpStream) -> F,
        F: Future<Output = Result<Verified, FailureKind>>,
    {
        loop {
            let candidate = match next.take() {
                Some(verified) => Ok(verified),
                None => gateways.next().await.into_diagnostic()?,
            };
            let result = match candidate {
                Ok(verified) => self.set_up(verified, frame).await,
                Err(failure) => Err(failure),
            };
            match result {
                Ok(exchange) => return Ok(exchange),
                Err(failure) => diagnostics.failed(frame.pair_id, failure),
            }
        }
    }

    /// Open a session on an authenticated connection and send `frame` first.
    async fn set_up(
        &self,
        (channel, deadline): Verified,
        frame: &Frame,
    ) -> Result<Exchange, FailureKind> {
        let setup = async {
            let session = Session::open(channel, Side::Laptop, self.commit_receipt)
                .await
                .map_err(|_| FailureKind::Protocol)?;
            let response = session
                .control(frame.clone())
                .await
                .map_err(|_| FailureKind::Protocol)?;
            if response.pair_id != frame.pair_id
                || response.enrollment_id != frame.enrollment_id
                || response.receipt.is_none_or(|receipt| receipt == [0; 32])
            {
                return Err(FailureKind::PeerVerification);
            }
            Ok(Exchange {
                session,
                response,
                deadline,
            })
        };
        tokio::time::timeout_at(deadline, setup)
            .await
            .unwrap_or(Err(FailureKind::Timeout))
    }

    async fn bind_withdrawal(
        revoked: &RevocationRecord,
        diagnostics: &ListenerDiagnostics,
    ) -> Result<Self> {
        let control = revoked
            .control
            .as_ref()
            .ok_or_else(|| miette!("missing withdrawal transport"))?;
        let RevocationEndpoint::Listen {
            address,
            allow_wildcard,
        } = &control.endpoint
        else {
            return Err(miette!("tether listener requires laptop pairing state"));
        };
        let address = parse_network_address(address, *allow_wildcard)?;
        let trust = PeerTrust::new(control.peer_ca.as_slice(), control.peer_leaf_digest, None);
        let identity = TransportIdentity::try_from(&control.identity)
            .into_diagnostic()
            .wrap_err("invalid saved laptop transport identity")?;
        validate_listener(&trust, &identity)
            .into_diagnostic()
            .wrap_err("invalid saved tether transport identity or peer trust")?;
        Ok(Self {
            network: bind_network(address, None, revoked.pairing_id, diagnostics)
                .await
                .wrap_err("failed to bind the tether withdrawal listener")?,
            trust,
            identity,
            commit_receipt: control.commit_receipt,
        })
    }
}

impl Listener {
    async fn bind(saved: ListenerStateRecord, diagnostics: &ListenerDiagnostics) -> Result<Self> {
        let (enrollment_id, receipt) = (saved.enrollment_id, saved.publication_receipt);
        let network_address = parse_network_address(&saved.listen_address, saved.allow_wildcard)?;
        let local_address = parse_local_address(&saved.local_address, network_address.port())?;
        let trust = PeerTrust::new(
            saved.gateway_transport_ca,
            saved.gateway_transport_leaf_digest,
            None,
        );
        let identity = TransportIdentity::try_from(&saved.laptop_transport_identity)
            .into_diagnostic()
            .wrap_err("invalid saved laptop transport identity")?;
        validate_listener(&trust, &identity)
            .into_diagnostic()
            .wrap_err("invalid saved tether transport identity or peer trust")?;
        let local = TcpListener::bind(local_address)
            .await
            .into_diagnostic()
            .wrap_err("failed to bind the tether local endpoint")?;
        let network = bind_network(network_address, Some(&local), saved.pairing_id, diagnostics)
            .await
            .wrap_err("failed to bind the tether network listener")?;
        Ok(Self {
            peer: PeerListener {
                network,
                trust,
                identity,
                commit_receipt: receipt,
            },
            local,
            publication: Frame {
                version: 1,
                operation: Operation::Published,
                pair_id: Some(saved.pairing_id),
                enrollment_id: Some(enrollment_id),
                generation: None,
                receipt: Some(receipt),
                status: None,
                data: Some(saved.published_leaf),
                failure: None,
                message: None,
            },
        })
    }

    async fn serve(
        &self,
        shutdown: impl Future<Output = ()>,
        diagnostics: &ListenerDiagnostics,
    ) -> Result<Option<Exchange>> {
        tokio::pin!(shutdown);
        let mut gateways = Candidates::new(&self.peer.network, |socket| self.peer.verify(socket));
        let mut replacement = None;
        report("Tether listener waiting for gateway.");
        'waiting: loop {
            let session = {
                let connect = self.peer.exchange(
                    &self.publication,
                    &mut gateways,
                    replacement.take(),
                    diagnostics,
                );
                tokio::pin!(connect);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => return Ok(None),
                        session = &mut connect => {
                            let exchange = session?;
                            match exchange.response.operation {
                                Operation::Revoke => return Ok(Some(exchange)),
                                Operation::PublicationAcknowledged
                                    if exchange.response.receipt == self.publication.receipt =>
                                {
                                    break Arc::new(exchange.session);
                                }
                                _ => {
                                    diagnostics
                                        .failed(self.publication.pair_id, FailureKind::Protocol);
                                    continue 'waiting;
                                }
                            }
                        },
                        socket = next_connection(&self.local) => {
                            // Fail promptly while unauthenticated or disconnected.
                            drop(socket.into_diagnostic()?);
                        }
                    }
                }
            };
            diagnostics.connected(session.observe());
            report("Tether gateway connected.");
            let mut clients = JoinSet::new();
            // Whether the session answers while `replacement` waits for it.
            let mut answers: Pin<Box<dyn Future<Output = bool> + Send>> =
                Box::pin(std::future::pending());
            let stopping = loop {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break true,
                    () = session.closed() => break false,
                    healthy = &mut answers, if replacement.is_some() => {
                        if !healthy {
                            break false;
                        }
                        replacement = None;
                    }
                    Some(_) = clients.join_next(), if !clients.is_empty() => {}
                    // Local clients come before peer candidates, so a flood
                    // of unauthenticated network connections cannot starve
                    // them.
                    socket = next_connection(&self.local) => {
                        let mut socket = socket.into_diagnostic()?;
                        if clients.len() >= MAX_CLIENT_STREAMS {
                            report(&format!(
                                "Tether listener refused a local client: all {MAX_CLIENT_STREAMS} streams are in use."
                            ));
                            continue;
                        }
                        let session = session.clone();
                        clients.spawn(async move {
                            if let Ok(mut stream) = session.client().await {
                                let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                            }
                        });
                    }
                    candidate = gateways.next() => {
                        // The paired gateway connects again only after it lost
                        // this session, which the laptop may not know yet. A
                        // session that still answers keeps its place, and no
                        // other peer gets this far.
                        if let Ok(verified) = candidate.into_diagnostic()?
                            && replacement.is_none()
                        {
                            replacement = Some(verified);
                            let session = session.clone();
                            answers = Box::pin(async move {
                                tokio::time::timeout(STALE_SESSION_PROBE, session.delivered())
                                    .await
                                    .is_ok_and(|answer| answer.is_ok())
                            });
                        }
                    }
                }
            };

            drop(answers);
            session.close();
            clients.shutdown().await;
            if let Some(session) = Arc::into_inner(session) {
                session.shutdown().await;
            }
            if stopping {
                return Ok(None);
            }
            diagnostics.failed(self.publication.pair_id, FailureKind::Interrupted);
            report("Tether listener waiting for gateway.");
        }
    }
}

async fn bind_network(
    address: std::net::SocketAddr,
    local: Option<&TcpListener>,
    pair: PairId,
    diagnostics: &ListenerDiagnostics,
) -> Result<TcpListener> {
    let mut delay = Duration::from_secs(1);
    loop {
        match TcpListener::bind(address).await {
            Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => {
                diagnostics.failed(Some(pair), FailureKind::AddressUnavailable);
            }
            result => {
                let listener = result.into_diagnostic()?;
                diagnostics.network_ready();
                return Ok(listener);
            }
        }
        let retry = tokio::time::sleep(delay);
        tokio::pin!(retry);
        loop {
            tokio::select! {
                biased;
                () = &mut retry => break,
                socket = async {
                    if let Some(local) = local {
                        next_connection(local).await
                    } else {
                        std::future::pending().await
                    }
                } => drop(socket.into_diagnostic()?),
            }
        }
        delay = (delay * 2).min(Duration::from_secs(5));
    }
}

/// What ended a step of listener work.
enum Step<T> {
    Done(T),
    Shutdown,
    Revoked,
}

/// Run `work` while answering owner control requests.
///
/// With `until_revoked`, an owner request that leaves the store revoked ends
/// the step before `work` finishes.
async fn with_owner<F: Future>(
    store: &mut Store,
    owner: &mut Control,
    diagnostics: &ListenerDiagnostics,
    mut shutdown: Pin<&mut impl Future<Output = ()>>,
    until_revoked: bool,
    work: F,
) -> Result<Step<F::Output>> {
    let mut work = Box::pin(work);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => return Ok(Step::Shutdown),
            request = owner.next() => {
                handle_owner_request(store, request, diagnostics);
                if until_revoked
                    && matches!(store.read().into_diagnostic()?, Some(Record::Revocation(_)))
                {
                    return Ok(Step::Revoked);
                }
            }
            output = &mut work => return Ok(Step::Done(output)),
        }
    }
}

/// Run the listener using only its saved pairing and exclusive directory lock.
pub async fn run_listener(mut store: Store) -> Result<()> {
    let mut interrupt = signal(SignalKind::interrupt()).into_diagnostic()?;
    let mut terminate = signal(SignalKind::terminate()).into_diagnostic()?;
    let shutdown = async {
        tokio::select! {
            _ = interrupt.recv() => {},
            _ = terminate.recv() => {},
        }
    };
    tokio::pin!(shutdown);
    let mut owner = Control::bind(&store).into_diagnostic()?;
    let diagnostics = ListenerDiagnostics::default();
    let saved = match store.read().into_diagnostic()? {
        Some(Record::ListenerState(saved)) => {
            reconcile_published(store.directory(), &saved, report)?;
            saved
        }
        Some(Record::Revocation(record)) if record.side == Side::Laptop => {
            return Box::pin(run_withdrawal_listener(
                store,
                owner,
                record,
                shutdown,
                &diagnostics,
            ))
            .await;
        }
        _ => {
            return Err(miette!(
                "tether listener requires a saved pairing; run tether invite first"
            ));
        }
    };

    let expires_at_ms = certificate_expiry_ms(&saved.published_leaf);
    let bind = Listener::bind(saved, &diagnostics);
    let step = with_owner(
        &mut store,
        &mut owner,
        &diagnostics,
        shutdown.as_mut(),
        true,
        bind,
    )
    .await?;
    let listener = match step {
        Step::Done(listener) => listener?,
        Step::Shutdown => return Ok(()),
        Step::Revoked => {
            let Some(Record::Revocation(revoked)) = store.read().into_diagnostic()? else {
                return Err(miette!("missing tether withdrawal"));
            };
            return Box::pin(run_withdrawal_listener(
                store,
                owner,
                revoked,
                shutdown,
                &diagnostics,
            ))
            .await;
        }
    };

    // The listener stops serving on shutdown itself so live clients drain.
    let serve = async {
        tokio::select! {
            served = listener.serve(&mut shutdown, &diagnostics) => served,
            never = report_expiry(expires_at_ms) => match never {},
        }
    };
    let step = with_owner(
        &mut store,
        &mut owner,
        &diagnostics,
        pin!(std::future::pending::<()>()),
        true,
        serve,
    )
    .await?;
    let remote = match step {
        Step::Done(served) => {
            let Some(exchange) = served? else {
                return Ok(());
            };
            Some(exchange)
        }
        Step::Revoked => None,
        Step::Shutdown => return Ok(()),
    };
    let Listener { peer, local, .. } = listener;
    drop(local);
    if let Some(exchange) = remote {
        let response = &exchange.response;
        let id = response
            .pair_id
            .ok_or_else(|| miette!("missing withdrawal pairing"))?;
        let generation = store
            .generation()
            .into_diagnostic()?
            .ok_or_else(|| miette!("missing withdrawal generation"))?;
        let result = withdraw_with_receipt(&mut store, id, generation, response.receipt);
        if let Err(error) = result {
            report_unsaved(&error);
        } else {
            let confirmation = tokio::select! {
                () = &mut shutdown => return Ok(()),
                result = confirm_exchange(&mut store, exchange) => result,
            };
            if confirmation.is_ok() {
                report(WITHDRAWN);
                return Ok(());
            }
        }
    }
    Box::pin(serve_pending(store, owner, peer, shutdown, &diagnostics)).await
}

/// Report a withdrawal that could not be saved. The listener retries it every
/// second.
fn report_unsaved(error: &impl std::fmt::Display) {
    report(&format!(
        "Tether listener failed to save the withdrawal: {error}. Retrying."
    ));
}

/// Report the expiry of the dedicated credential once. From then on the
/// gateway stays away, and the listener would otherwise only keep waiting.
async fn report_expiry(expires_at_ms: Option<i64>) -> Infallible {
    if let Some(expires_at_ms) = expires_at_ms {
        wait_until_ms(expires_at_ms).await;
        report(
            "Tether credential expired. Revoke the pairing with openshell tether revoke, then enroll again with openshell tether invite.",
        );
    }
    std::future::pending().await
}

async fn run_withdrawal_listener(
    mut store: Store,
    mut owner: Control,
    record: RevocationRecord,
    shutdown: impl Future<Output = ()>,
    diagnostics: &ListenerDiagnostics,
) -> Result<()> {
    tokio::pin!(shutdown);
    if !flush_withdrawal(&mut store, &mut owner, diagnostics, shutdown.as_mut()).await?
        || abandon_expired_delivery(&mut store)?
    {
        return Ok(());
    }
    let Some(expires_at_ms) = record.delivery_expires_at_ms() else {
        report(WITHDRAWN);
        return Ok(());
    };
    let bind = async {
        tokio::select! {
            peer = PeerListener::bind_withdrawal(&record, diagnostics) => Some(peer),
            () = wait_until_ms(expires_at_ms) => None,
        }
    };
    let step = with_owner(
        &mut store,
        &mut owner,
        diagnostics,
        shutdown.as_mut(),
        false,
        bind,
    )
    .await?;
    match step {
        Step::Done(Some(peer)) => {
            Box::pin(serve_pending(store, owner, peer?, shutdown, diagnostics)).await
        }
        Step::Done(None) => {
            if flush_withdrawal(&mut store, &mut owner, diagnostics, shutdown.as_mut()).await? {
                abandon_expired_delivery(&mut store)?;
            }
            Ok(())
        }
        Step::Shutdown | Step::Revoked => Ok(()),
    }
}

/// Save a staged withdrawal, retrying a failed write every second while
/// local access stays blocked and the owner socket keeps answering.
///
/// Returns `false` when the listener stops instead.
async fn flush_withdrawal(
    store: &mut Store,
    owner: &mut Control,
    diagnostics: &ListenerDiagnostics,
    mut shutdown: Pin<&mut impl Future<Output = ()>>,
) -> Result<bool> {
    while let Err(error) = store.flush_withdrawal() {
        report_unsaved(&error);
        let retry = tokio::time::sleep(Duration::from_secs(1));
        let step = with_owner(store, owner, diagnostics, shutdown.as_mut(), false, retry).await?;
        if !matches!(step, Step::Done(())) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Drop a saved laptop withdrawal's delivery obligation once the withdrawn
/// credential has expired, since the gateway no longer dials that pairing.
///
/// Returns whether the obligation was dropped.
fn abandon_expired_delivery(store: &mut Store) -> Result<bool> {
    let now = utc_now_ms().ok_or_else(|| miette!("system time is invalid"))?;
    let abandoned = abandon_expired_laptop_delivery(store, now)
        .into_diagnostic()
        .wrap_err("failed to stop tether withdrawal delivery")?
        .is_some();
    if abandoned {
        report(
            "Tether withdrawal delivery stopped because the withdrawn credential expired. Run tether invite to enroll again.",
        );
    }
    Ok(abandoned)
}

/// Deliver a saved laptop withdrawal to the gateway until it confirms or
/// the withdrawn credential expires.
async fn serve_pending(
    mut store: Store,
    mut owner: Control,
    peer: PeerListener,
    shutdown: impl Future<Output = ()>,
    diagnostics: &ListenerDiagnostics,
) -> Result<()> {
    tokio::pin!(shutdown);
    report("Tether listener waiting to reconcile withdrawal.");
    loop {
        if !flush_withdrawal(&mut store, &mut owner, diagnostics, shutdown.as_mut()).await?
            || abandon_expired_delivery(&mut store)?
        {
            return Ok(());
        }
        let Some(Record::Revocation(revoked)) = store.read().into_diagnostic()? else {
            return Err(miette!("missing tether withdrawal"));
        };
        let Some(expires_at_ms) = revoked.delivery_expires_at_ms() else {
            report(WITHDRAWN);
            return Ok(());
        };
        let frame = revoked.frame(Operation::Revoke);
        let connect = async {
            tokio::select! {
                exchange = async {
                    let mut gateways =
                        Candidates::new(&peer.network, |socket| peer.verify(socket));
                    peer.exchange(&frame, &mut gateways, None, diagnostics).await
                } => Some(exchange),
                () = wait_until_ms(expires_at_ms) => None,
            }
        };
        let step = with_owner(
            &mut store,
            &mut owner,
            diagnostics,
            shutdown.as_mut(),
            false,
            connect,
        )
        .await?;
        let exchange = match step {
            Step::Done(Some(exchange)) => exchange?,
            // The next pass drops the expired obligation.
            Step::Done(None) => continue,
            Step::Shutdown | Step::Revoked => return Ok(()),
        };
        let confirmation = tokio::select! {
            () = &mut shutdown => return Ok(()),
            result = confirm_exchange(&mut store, exchange) => result,
        };
        match confirmation {
            Ok(()) => {
                report(WITHDRAWN);
                return Ok(());
            }
            Err(error) => tracing::debug!(%error, "tether withdrawal confirmation pending"),
        }
    }
}

async fn confirm_exchange(store: &mut Store, exchange: Exchange) -> Result<()> {
    let Some(Record::Revocation(local)) = store.read().into_diagnostic()? else {
        return Err(miette!("missing tether withdrawal"));
    };
    let response = exchange.response;
    if response.pair_id != Some(local.pairing_id)
        || response.enrollment_id != Some(local.enrollment_id)
        || !match response.operation {
            Operation::Revoke => true,
            Operation::RevokeAcknowledged => response.receipt == Some(local.receipt),
            _ => false,
        }
    {
        return Err(miette!("gateway did not confirm tether withdrawal"));
    }

    // Persist the gateway's decision before sending proof of delivery.
    // Keep the transport identity if delivery is interrupted so a restart
    // can finish the same exchange using only saved listener state.
    let local_receipt = local.frame(Operation::RevokeAcknowledged);
    record_confirmation(store, &local_receipt).into_diagnostic()?;
    let delivery = Frame {
        operation: Operation::RevokeAcknowledged,
        ..response
    };
    let final_reply = tokio::time::timeout_at(
        exchange.deadline,
        exchange.session.control(delivery.clone()),
    )
    .await
    .into_diagnostic()?
    .into_diagnostic()?;
    if final_reply.operation != Operation::RevokeAcknowledged
        || final_reply.pair_id != delivery.pair_id
        || final_reply.enrollment_id != delivery.enrollment_id
        || final_reply.receipt != delivery.receipt
    {
        return Err(miette!("gateway did not acknowledge withdrawal delivery"));
    }
    confirm(store, &local_receipt).into_diagnostic()?;
    // The gateway probes the session right behind its reply to learn that it
    // arrived. Closing first could hide that and make the gateway dial again.
    // Keep the wait short: owner requests are not answered meanwhile, and only
    // a gateway that probes ends the session itself.
    let _ = tokio::time::timeout(Duration::from_millis(100), exchange.session.closed()).await;
    exchange.session.shutdown().await;
    Ok(())
}

fn handle_owner_request(
    store: &mut Store,
    request: std::result::Result<ControlRequest, openshell_tether::control::ControlError>,
    diagnostics: &ListenerDiagnostics,
) {
    let request = match request {
        Ok(request) => request,
        Err(error) => {
            tracing::debug!(%error, "tether owner control request failed");
            return;
        }
    };
    let result = match request.frame.operation {
        _ if !request.peer.is_owner() => Err(miette!("tether control requires the laptop owner")),
        Operation::StatusRequest => store
            .read()
            .into_diagnostic()
            .map(|record| diagnostics.response(&request.frame, record.as_ref())),
        Operation::Revoke => revoke_stopped(store, request.frame.clone()).into_diagnostic(),
        _ => Err(miette!("unsupported tether listener control operation")),
    };
    let _ = request.reply.send(owner_reply(request.frame, result));
}

/// The response to an owner request: its result, or why it was refused.
pub(super) fn owner_reply(request: Frame, result: Result<Frame>) -> Frame {
    result.unwrap_or_else(|error| Frame {
        operation: Operation::Error,
        failure: Some(FailureKind::LocalControl),
        message: Some(error.to_string()),
        ..request
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use openshell_core::net::connect_tcp_nodelay_best_effort;
    use openshell_tether::state::StoredTransportIdentity;
    use openshell_tether::transport::dial;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio::task::JoinHandle;

    struct Pairing {
        gateway: TransportIdentity,
        laptop: TransportIdentity,
        network: SocketAddr,
        local: SocketAddr,
        saved: ListenerStateRecord,
    }

    impl Pairing {
        async fn new() -> Self {
            let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
            let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
            let network = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (network, local) = (network.local_addr().unwrap(), local.local_addr().unwrap());
            let saved = ListenerStateRecord {
                pairing_id: PairId([1; 16]),
                generation: 1,
                gateway_transport_ca: gateway.ca_der().to_vec(),
                gateway_transport_leaf_digest: gateway.leaf_digest(),
                laptop_transport_identity: StoredTransportIdentity::from(&laptop),
                listen_address: network.to_string(),
                allow_wildcard: false,
                local_address: local.to_string(),
                publication_receipt: [2; 32],
                enrollment_id: [3; 32],
                published_leaf: vec![4],
            };
            Self {
                gateway,
                laptop,
                network,
                local,
                saved,
            }
        }

        /// Bind and serve the listener until the returned sender fires.
        async fn serve(&self) -> (oneshot::Sender<()>, JoinHandle<Result<Option<Exchange>>>) {
            let diagnostics = ListenerDiagnostics::default();
            let listener = Listener::bind(self.saved.clone(), &diagnostics)
                .await
                .unwrap();
            let (stop, stopped) = oneshot::channel();
            let service = tokio::spawn(async move {
                listener
                    .serve(
                        async {
                            let _ = stopped.await;
                        },
                        &diagnostics,
                    )
                    .await
            });
            (stop, service)
        }

        /// Connect as the paired gateway and acknowledge the publication.
        async fn connect_gateway(&self) -> Session {
            self.connect_gateway_at(self.network).await.unwrap()
        }

        /// Connect through `address`. Fails if the laptop refuses the session.
        async fn connect_gateway_at(&self, address: SocketAddr) -> Result<Session> {
            let trust = PeerTrust::new(
                self.laptop.ca_der(),
                self.laptop.leaf_digest(),
                Some("laptop.tether.invalid"),
            );
            let channel = dial(
                &address.to_string(),
                &trust,
                &self.gateway,
                ChannelPurpose::Active,
                candidate_deadline(Instant::now()),
            )
            .await
            .into_diagnostic()?;
            let mut peer = Session::open(channel, Side::Gateway, [2; 32])
                .await
                .into_diagnostic()?;
            let mut control = peer.next().await.into_diagnostic()?;
            let publication = openshell_tether::wire::read_frame(&mut control)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(publication.enrollment_id, Some(self.saved.enrollment_id));
            assert_eq!(
                publication.data.as_deref(),
                Some(self.saved.published_leaf.as_slice())
            );
            peer.enable_clients(self.saved.pairing_id, [2; 32]).unwrap();
            openshell_tether::wire::write_frame(
                &mut control,
                &Frame {
                    operation: Operation::PublicationAcknowledged,
                    data: None,
                    ..publication
                },
            )
            .await
            .unwrap();
            control.shutdown().await.unwrap();
            Ok(peer)
        }

        /// Connect a local client once the listener admits client streams.
        async fn local_client(&self, payload: &[u8]) -> TcpStream {
            loop {
                let mut socket = connect_tcp_nodelay_best_effort(self.local).await.unwrap();
                if socket.write_all(payload).await.is_ok() {
                    let mut probe = [0; 1];
                    match tokio::time::timeout(Duration::from_millis(50), socket.peek(&mut probe))
                        .await
                    {
                        // A refused client is closed at once.
                        Ok(Ok(0) | Err(_)) => {}
                        _ => return socket,
                    }
                }
                tokio::task::yield_now().await;
            }
        }
    }

    #[tokio::test]
    async fn tether_listener_scope() {
        let pairing = Pairing::new().await;
        let (network, local, saved) = (pairing.network, pairing.local, pairing.saved.clone());

        let diagnostics = ListenerDiagnostics::default();
        let busy = TcpListener::bind(local).await.unwrap();
        assert!(Listener::bind(saved.clone(), &diagnostics).await.is_err());
        TcpListener::bind(network).await.unwrap();
        drop(busy);
        let invalid = ListenerStateRecord {
            local_address: format!("0.0.0.0:{}", local.port()),
            ..saved.clone()
        };
        assert!(Listener::bind(invalid, &diagnostics).await.is_err());
        let invalid = ListenerStateRecord {
            laptop_transport_identity: StoredTransportIdentity {
                certificate_der: pairing.laptop.certificate_der().to_vec(),
                private_key_pkcs8: TransportIdentity::generate(Side::Laptop)
                    .unwrap()
                    .private_key_pkcs8(),
            },
            ..saved.clone()
        };
        assert!(Listener::bind(invalid, &diagnostics).await.is_err());

        let absent = ListenerStateRecord {
            listen_address: format!("192.0.2.1:{}", network.port()),
            ..saved.clone()
        };
        let boot =
            tokio::spawn(
                async move { Listener::bind(absent, &ListenerDiagnostics::default()).await },
            );
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Ok(mut socket) = connect_tcp_nodelay_best_effort(local).await {
                    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
                    break;
                }
                assert!(
                    !boot.is_finished(),
                    "an absent interface must not end startup"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        boot.abort();
        let _ = boot.await;

        let (stop, service) = pairing.serve().await;
        let result = tokio::time::timeout(Duration::from_secs(8), async {
            let mut socket = connect_tcp_nodelay_best_effort(local).await.unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            let mut peer = pairing.connect_gateway().await;
            let local_client = async {
                let mut socket = pairing.local_client(b"opaque").await;
                let mut reply = [0; 5];
                socket.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"reply");
                socket
            };
            let gateway_client = async {
                let mut client = peer.next().await.unwrap();
                let mut payload = [0; 6];
                client.read_exact(&mut payload).await.unwrap();
                assert_eq!(&payload, b"opaque");
                client.write_all(b"reply").await.unwrap();
                client
            };
            let (mut socket, _client) = tokio::join!(local_client, gateway_client);
            peer.shutdown().await;
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
        })
        .await;
        stop.send(()).unwrap();
        service.await.unwrap().unwrap();
        result.expect("tether lifecycle test timed out");
        TcpListener::bind(local).await.unwrap();
        TcpListener::bind(network).await.unwrap();
    }

    /// Relay one connection to `target`. Once the returned switch is on, both
    /// ends stay open and nothing passes, as after a laptop changes networks.
    async fn silent_route(target: SocketAddr) -> (SocketAddr, oneshot::Sender<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (silence, silenced) = oneshot::channel();
        tokio::spawn(async move {
            let (mut gateway, _) = listener.accept().await.unwrap();
            let mut laptop = connect_tcp_nodelay_best_effort(target).await.unwrap();
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut gateway, &mut laptop) => {}
                _ = silenced => std::future::pending::<()>().await,
            }
        });
        (address, silence)
    }

    #[tokio::test]
    async fn tether_replacement_ends_only_a_stale_session() {
        let pairing = Pairing::new().await;
        let (stop, service) = pairing.serve().await;
        let (route, silence) = silent_route(pairing.network).await;
        let mut first = pairing.connect_gateway_at(route).await.unwrap();
        let (mut client, mut stream) = tokio::join!(pairing.local_client(b"ping"), async {
            first.next().await.unwrap()
        });
        let mut payload = [0; 4];
        stream.read_exact(&mut payload).await.unwrap();

        // A second connection of the paired gateway leaves a healthy session
        // and its clients alone.
        let duplicate = tokio::time::timeout(
            Duration::from_secs(8),
            pairing.connect_gateway_at(pairing.network),
        )
        .await
        .expect("the duplicate connection was neither served nor refused");
        assert!(duplicate.is_err());
        stream.write_all(b"pong").await.unwrap();
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"pong");

        // Once the old connection went silent, the gateway's next attempt
        // succeeds without waiting for the probes to give up on it.
        silence.send(()).unwrap();
        let mut second = tokio::time::timeout(
            Duration::from_secs(8),
            pairing.connect_gateway_at(pairing.network),
        )
        .await
        .expect("the replacement connection timed out")
        .expect("a stale session refused its replacement");
        let closed = tokio::time::timeout(Duration::from_secs(5), client.read(&mut payload))
            .await
            .expect("a client of the stale session stayed open");
        assert!(matches!(closed, Ok(0) | Err(_)));
        let (_client, mut stream) = tokio::join!(pairing.local_client(b"next"), async {
            second.next().await.unwrap()
        });
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"next");

        second.shutdown().await;
        stop.send(()).unwrap();
        service.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn tether_idle_candidates_do_not_block_gateway() {
        let pairing = Pairing::new().await;
        let (stop, service) = pairing.serve().await;
        let mut idle = Vec::new();
        for index in 0..48 {
            let mut socket = connect_tcp_nodelay_best_effort(pairing.network)
                .await
                .unwrap();
            if index % 3 == 0 {
                // Start a TLS record and stall inside the handshake.
                socket
                    .write_all(&[0x16, 0x03, 0x01, 0x02, 0x00])
                    .await
                    .unwrap();
            }
            idle.push(socket);
        }

        // Well inside the gateway's own candidate budget.
        let mut peer = tokio::time::timeout(Duration::from_secs(5), pairing.connect_gateway())
            .await
            .expect("idle candidates delayed the paired gateway");
        let (mut socket, mut client) = tokio::join!(pairing.local_client(b"ping"), async {
            peer.next().await.unwrap()
        });
        let mut payload = [0; 4];
        client.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        client.write_all(b"pong").await.unwrap();
        socket.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"pong");

        drop(idle);
        peer.shutdown().await;
        stop.send(()).unwrap();
        service.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn tether_pending_withdrawal_ends_at_expiry() {
        use openshell_tether::revocation::withdraw;
        use openshell_tether::wire::RevocationStatus;
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pairing = Pairing::new().await;
        // A dedicated credential that expires in a few seconds.
        let key = openshell_crypto::pki::generate_keypair().unwrap();
        let request = openshell_crypto::pki::create_request(&key).unwrap();
        let verified = openshell_crypto::pki::verify_request(&request).unwrap();
        let chain =
            openshell_crypto::pki::issue_client(&verified, "alice", utc_now_ms().unwrap() + 3_000)
                .unwrap();
        let saved = ListenerStateRecord {
            published_leaf: chain.leaf_der,
            ..pairing.saved.clone()
        };
        let mut store = Store::open(directory.path()).unwrap();
        store
            .commit(None, &Record::ListenerState(saved.clone()))
            .unwrap();
        let pending = withdraw(&mut store, saved.pairing_id, 1).unwrap();
        assert_eq!(pending.status, RevocationStatus::Pending);
        let expiry = pending.delivery_expires_at_ms().unwrap();

        // No gateway ever dials an expired pairing, so the listener stops
        // owing the withdrawal once the credential expires.
        let owner = Control::bind(&store).unwrap();
        tokio::time::timeout(
            Duration::from_secs(10),
            run_withdrawal_listener(
                store,
                owner,
                pending.clone(),
                std::future::pending(),
                &ListenerDiagnostics::default(),
            ),
        )
        .await
        .expect("the expired withdrawal kept the listener waiting")
        .unwrap();
        assert!(utc_now_ms().unwrap() >= expiry);
        let Some(Record::Revocation(abandoned)) =
            Store::open(directory.path()).unwrap().read().unwrap()
        else {
            panic!("the withdrawal was not kept");
        };
        assert_eq!(abandoned.receipt, pending.receipt);
        assert_eq!(abandoned.status, RevocationStatus::Confirmed);
        assert!(abandoned.control.is_none());
        TcpListener::bind(pairing.network).await.unwrap();
    }

    #[tokio::test]
    async fn tether_interrupted_request_is_not_replayed() {
        let pairing = Pairing::new().await;
        let (stop, service) = pairing.serve().await;
        let mut deliveries = Vec::new();
        let result = tokio::time::timeout(Duration::from_secs(20), async {
            let mut first = pairing.connect_gateway().await;
            let (mut client, mut stream) = tokio::join!(pairing.local_client(b"part-"), async {
                first.next().await.unwrap()
            });
            let mut received = [0; 5];
            stream.read_exact(&mut received).await.unwrap();
            deliveries.push(received.to_vec());

            // Sever the tether before the request completes.
            first.shutdown().await;
            let mut rest = [0; 1];
            let closed = tokio::time::timeout(Duration::from_secs(5), client.read(&mut rest))
                .await
                .expect("the interrupted client stayed open");
            assert!(matches!(closed, Ok(0) | Err(_)));
            let _ = client.write_all(b"rest").await;

            let mut second = pairing.connect_gateway().await;
            assert!(
                tokio::time::timeout(Duration::from_millis(500), second.next())
                    .await
                    .is_err(),
                "the reconnected tether replayed a client stream"
            );
            let (_retry, mut stream) = tokio::join!(pairing.local_client(b"again"), async {
                second.next().await.unwrap()
            });
            let mut received = [0; 5];
            stream.read_exact(&mut received).await.unwrap();
            deliveries.push(received.to_vec());
            second.shutdown().await;
        })
        .await;
        stop.send(()).unwrap();
        service.await.unwrap().unwrap();
        result.expect("tether replay test timed out");
        assert_eq!(deliveries, [b"part-".to_vec(), b"again".to_vec()]);
    }
}
