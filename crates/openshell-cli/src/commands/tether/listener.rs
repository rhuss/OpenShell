// SPDX-License-Identifier: Apache-2.0

//! Foreground listener for a saved tether pairing.

use std::sync::Arc;
use std::time::Duration;

use miette::{IntoDiagnostic, Result, WrapErr, miette};
use openshell_core::net::set_tcp_nodelay_best_effort;
use openshell_tether::control::{Control, ControlRequest, revoke_stopped};
use openshell_tether::revocation::{confirm, record_gateway_confirmation, withdraw_with_receipt};
use openshell_tether::session::Session;
use openshell_tether::state::{ListenerStateRecord, Record, RevocationEndpoint, RevocationRecord};
use openshell_tether::store::Store;
use openshell_tether::transport::{
    PeerTrust, TransportIdentity, accept, candidate_deadline, validate_listener,
};
use openshell_tether::wire::{FailureKind, Frame, Operation, PairId, Phase, Side};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::enroll::{live_transport, parse_local_address, parse_network_address};
use super::status::ListenerDiagnostics;

const MAX_CLIENTS: usize = 32;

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
    async fn exchange(&self, frame: &Frame, diagnostics: &ListenerDiagnostics) -> Result<Exchange> {
        loop {
            let (socket, _) = self.network.accept().await.into_diagnostic()?;
            let deadline = candidate_deadline(Instant::now());
            let handshake = async {
                let channel = accept(socket, &self.trust, &self.identity, Phase::Active, deadline)
                    .await
                    .map_err(|error| error.failure())?;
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
            match tokio::time::timeout_at(deadline, handshake).await {
                Ok(Ok(exchange)) => return Ok(exchange),
                Ok(Err(failure)) => diagnostics.failed(frame.pair_id, failure),
                Err(_) => diagnostics.failed(frame.pair_id, FailureKind::Timeout),
            }
        }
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
        let identity = live_transport(&control.identity)?;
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
        if saved.phase != Phase::Active || saved.revocation_receipt.is_some() {
            return Err(miette!("tether listener requires an active pairing"));
        }
        let (Some(enrollment_id), Some(receipt)) = (saved.enrollment_id, saved.publication_receipt)
        else {
            return Err(miette!(
                "saved tether pairing is missing publication proof; enroll again"
            ));
        };
        if saved.published_leaf.is_empty() || enrollment_id == [0; 32] || receipt == [0; 32] {
            return Err(miette!("saved tether publication proof is invalid"));
        }
        let network_address = parse_network_address(&saved.listen_address, saved.allow_wildcard)?;
        let local_address = parse_local_address(&saved.local_address, network_address.port())?;
        let trust = PeerTrust::new(
            saved.gateway_transport_ca,
            saved.gateway_transport_leaf_digest,
            None,
        );
        let identity = live_transport(&saved.laptop_transport_identity)?;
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
        eprintln!("Tether listener waiting for gateway.");
        'waiting: loop {
            let connect = self.peer.exchange(&self.publication, diagnostics);
            tokio::pin!(connect);
            let session = loop {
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
                                diagnostics.failed(self.publication.pair_id, FailureKind::Protocol);
                                continue 'waiting;
                            }
                        }
                    },
                    socket = self.local.accept() => {
                        // Fail promptly while unauthenticated or disconnected.
                        drop(socket.into_diagnostic()?);
                    }
                }
            };
            diagnostics.connected(session.observe());
            eprintln!("Tether gateway connected.");
            let mut clients = JoinSet::new();
            let stopping = loop {
                tokio::select! {
                    biased;
                    () = &mut shutdown => break true,
                    () = session.closed() => break false,
                    Some(_) = clients.join_next(), if !clients.is_empty() => {}
                    socket = self.peer.network.accept() => {
                        // A second candidate cannot replace a live connection.
                        if let Err(error) = socket {
                            tracing::debug!(%error, "tether candidate accept failed");
                        }
                    }
                    socket = self.local.accept() => {
                        let (mut socket, _) = socket.into_diagnostic()?;
                        if clients.len() >= MAX_CLIENTS {
                            continue;
                        }
                        set_tcp_nodelay_best_effort(&socket);
                        let session = session.clone();
                        clients.spawn(async move {
                            if let Ok(mut stream) = session.client().await {
                                let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                            }
                        });
                    }
                }
            };

            session.close();
            clients.shutdown().await;
            if let Some(session) = Arc::into_inner(session) {
                session.shutdown().await;
            }
            if stopping {
                return Ok(None);
            }
            diagnostics.failed(self.publication.pair_id, FailureKind::Interrupted);
            eprintln!("Tether listener waiting for gateway.");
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
                        local.accept().await
                    } else {
                        std::future::pending().await
                    }
                } => drop(socket.into_diagnostic()?),
            }
        }
        delay = (delay * 2).min(Duration::from_secs(5));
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
    match store.read().into_diagnostic()? {
        Some(Record::ListenerState(saved)) => {
            let listener = {
                let bind = Listener::bind(saved, &diagnostics);
                tokio::pin!(bind);
                loop {
                    tokio::select! {
                        biased;
                        () = &mut shutdown => return Ok(()),
                        request = owner.next() => {
                            handle_owner_request(&mut store, request, &diagnostics);
                            if let Some(Record::Revocation(revoked)) = store.read().into_diagnostic()? {
                                break Err(revoked);
                            }
                        }
                        result = &mut bind => break Ok(result?),
                    }
                }
            };
            let listener = match listener {
                Ok(listener) => listener,
                Err(revoked) => {
                    return run_withdrawal_listener(store, owner, revoked, shutdown, &diagnostics)
                        .await;
                }
            };
            let remote = {
                let serve = listener.serve(&mut shutdown, &diagnostics);
                tokio::pin!(serve);
                loop {
                    tokio::select! {
                        biased;
                        request = owner.next() => {
                            handle_owner_request(&mut store, request, &diagnostics);
                            if matches!(store.read().into_diagnostic()?, Some(Record::Revocation(_))) {
                                break None;
                            }
                        }
                        result = &mut serve => {
                            let exchange = result?;
                            if exchange.is_none() {
                                return Ok(());
                            }
                            break exchange;
                        }
                    }
                }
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
                    tracing::warn!(%error, "failed to persist tether withdrawal");
                } else {
                    let confirmation = tokio::select! {
                        () = &mut shutdown => return Ok(()),
                        result = confirm_exchange(&mut store, exchange) => result,
                    };
                    if confirmation.is_ok() {
                        return Ok(());
                    }
                }
            }
            serve_pending(store, owner, peer, shutdown, &diagnostics).await
        }
        Some(Record::Revocation(record)) if record.side == Some(Side::Laptop) => {
            run_withdrawal_listener(store, owner, record, shutdown, &diagnostics).await
        }
        _ => Err(miette!(
            "tether listener requires a saved pairing; run tether invite first"
        )),
    }
}

async fn run_withdrawal_listener(
    mut store: Store,
    mut owner: Control,
    record: RevocationRecord,
    shutdown: impl Future<Output = ()>,
    diagnostics: &ListenerDiagnostics,
) -> Result<()> {
    if record.control.is_none() {
        return Ok(());
    }
    tokio::pin!(shutdown);
    let bind = PeerListener::bind_withdrawal(&record, diagnostics);
    tokio::pin!(bind);
    let peer = loop {
        tokio::select! {
            biased;
            () = &mut shutdown => return Ok(()),
            request = owner.next() => handle_owner_request(&mut store, request, diagnostics),
            result = &mut bind => break result?,
        }
    };
    serve_pending(store, owner, peer, shutdown, diagnostics).await
}

async fn serve_pending(
    mut store: Store,
    mut owner: Control,
    peer: PeerListener,
    shutdown: impl Future<Output = ()>,
    diagnostics: &ListenerDiagnostics,
) -> Result<()> {
    tokio::pin!(shutdown);
    eprintln!("Tether listener waiting to reconcile withdrawal.");
    loop {
        if let Err(error) = store.flush_withdrawal() {
            tracing::warn!(%error, "failed to persist tether withdrawal");
            tokio::select! {
                () = &mut shutdown => return Ok(()),
                request = owner.next() => handle_owner_request(&mut store, request, diagnostics),
                () = tokio::time::sleep(Duration::from_secs(1)) => {},
            }
            continue;
        }
        let Some(Record::Revocation(revoked)) = store.read().into_diagnostic()? else {
            return Err(miette!("missing tether withdrawal"));
        };
        if revoked.control.is_none() {
            return Ok(());
        }
        let frame = revoked.frame(Operation::Revoke);
        let connect = peer.exchange(&frame, diagnostics);
        tokio::pin!(connect);
        let exchange = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => return Ok(()),
                request = owner.next() => handle_owner_request(&mut store, request, diagnostics),
                result = &mut connect => break result?,
            }
        };
        let confirmation = tokio::select! {
            () = &mut shutdown => return Ok(()),
            result = confirm_exchange(&mut store, exchange) => result,
        };
        match confirmation {
            Ok(()) => return Ok(()),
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
        || response.enrollment_id != local.enrollment_id
        || !match response.operation {
            Operation::Revoke => true,
            Operation::RevokeAcknowledged => response.receipt == local.receipt,
            _ => false,
        }
    {
        return Err(miette!("gateway did not confirm tether withdrawal"));
    }

    // Persist the gateway's decision before sending proof of delivery.
    // Keep the transport identity if delivery is interrupted so a restart
    // can finish the same exchange using only saved listener state.
    let local_receipt = local.frame(Operation::RevokeAcknowledged);
    record_gateway_confirmation(store, &local_receipt).into_diagnostic()?;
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
    let response = result.unwrap_or_else(|error| Frame {
        operation: Operation::Error,
        failure: Some(FailureKind::LocalControl),
        message: Some(error.to_string()),
        ..request.frame
    });
    let _ = request.reply.send(response);
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_tether::state::TransportIdentity as StoredIdentity;
    use openshell_tether::transport::dial;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn tether_listener_scope() {
        let gateway = TransportIdentity::generate(Side::Gateway).unwrap();
        let laptop = TransportIdentity::generate(Side::Laptop).unwrap();
        let distinct_addresses = async {
            let network = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let local = TcpListener::bind("127.0.0.1:0").await.unwrap();
            (network.local_addr().unwrap(), local.local_addr().unwrap())
        };
        let (network, local) = distinct_addresses.await;
        let saved = ListenerStateRecord {
            pairing_id: PairId([1; 16]),
            generation: 1,
            phase: Phase::Active,
            gateway_transport_ca: gateway.ca_der().to_vec(),
            gateway_transport_leaf_digest: gateway.leaf_digest(),
            laptop_transport_identity: StoredIdentity {
                certificate_der: laptop.certificate_der().to_vec(),
                private_key_pkcs8: laptop.private_key_pkcs8(),
            },
            listen_address: network.to_string(),
            allow_wildcard: false,
            local_address: local.to_string(),
            revocation_receipt: None,
            publication_receipt: Some([2; 32]),
            enrollment_id: Some([3; 32]),
            published_leaf: vec![4],
        };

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
            laptop_transport_identity: StoredIdentity {
                certificate_der: laptop.certificate_der().to_vec(),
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
                if let Ok(mut socket) =
                    openshell_core::net::connect_tcp_nodelay_best_effort(local).await
                {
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

        let listener = Listener::bind(saved.clone(), &diagnostics).await.unwrap();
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
        let result = tokio::time::timeout(Duration::from_secs(8), async {
            let mut socket = openshell_core::net::connect_tcp_nodelay_best_effort(local)
                .await
                .unwrap();
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);

            let trust = PeerTrust::new(
                laptop.ca_der(),
                laptop.leaf_digest(),
                Some("laptop.tether.invalid"),
            );
            let channel = dial(
                &network.to_string(),
                &trust,
                &gateway,
                Phase::Active,
                candidate_deadline(Instant::now()),
            )
            .await
            .unwrap();
            let mut peer = Session::open(channel, Side::Gateway, [2; 32])
                .await
                .unwrap();
            let mut control = peer.next().await.unwrap();
            let mut prefix = [0; 4];
            control.read_exact(&mut prefix).await.unwrap();
            let mut request = prefix.to_vec();
            request.resize(4 + u32::from_be_bytes(prefix) as usize, 0);
            control.read_exact(&mut request[4..]).await.unwrap();
            let publication = openshell_tether::decode(&request).unwrap();
            assert_eq!(publication.enrollment_id, saved.enrollment_id);
            assert_eq!(
                publication.data.as_deref(),
                Some(saved.published_leaf.as_slice())
            );
            peer.enable_clients(saved.pairing_id, [2; 32]).unwrap();
            control
                .write_all(
                    &openshell_tether::encode(&Frame {
                        operation: Operation::PublicationAcknowledged,
                        data: None,
                        ..publication
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            control.shutdown().await.unwrap();

            let local_client = async {
                loop {
                    let mut socket = openshell_core::net::connect_tcp_nodelay_best_effort(local)
                        .await
                        .unwrap();
                    let mut reply = [0; 5];
                    if socket.write_all(b"opaque").await.is_ok()
                        && socket.read_exact(&mut reply).await.is_ok()
                    {
                        assert_eq!(&reply, b"reply");
                        break socket;
                    }
                    tokio::task::yield_now().await;
                }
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
}
