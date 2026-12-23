// SPDX-License-Identifier: Apache-2.0

//! Bounded HTTP/2 sessions for tether control and client streams.

use bytes::Bytes;
use h2::client::{ResponseFuture, SendRequest};
use h2::server::SendResponse;
use h2::{Ping, PingPong, Reason, RecvStream, SendStream};
use http::{Method, Request, Response, StatusCode, Version};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::transport::Channel;
use crate::wire::{Frame, Generation, Operation, PairId, Side, WireError};

const CONTROL_PATH: &str = "/v1/control";
const CLIENT_PATH: &str = "/v1/client";
const H2_AUTHORITY: &str = "openshell-tether.invalid";
/// Bound on data buffered per stream outside the HTTP/2 flow-control window.
const MAX_STREAM_BUFFER: usize = 64 * 1024;
/// HTTP/2 receive windows. One stream can keep a 100 ms path busy at about
/// 10 MB/s, and the connection window bounds what all streams buffer
/// together. Capacity is released only as the reader consumes data.
const STREAM_WINDOW: u32 = 1024 * 1024;
const CONNECTION_WINDOW: u32 = 8 * 1024 * 1024;
/// Client streams one session carries at once.
pub const MAX_CLIENT_STREAMS: usize = 32;
const MAX_CLIENT_STREAMS_U32: u32 = 32;
const MAX_SETUP_ATTEMPTS: usize = 8;
const PROBE_INTERVAL: Duration = Duration::from_secs(10);
const MISSED_PROBE_LIMIT: u32 = 3;

type Result<T, E = SessionError> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum SessionError {
    #[error("tether session protocol is invalid")]
    Protocol,
    #[error("tether session requires control first")]
    ControlRequired,
    #[error("tether client streams are disabled")]
    ClientsDisabled,
    #[error("tether publication acknowledgement does not match the committed grant")]
    PublicationMismatch,
    #[error("tether session capacity is exhausted")]
    ResourceExhausted,
    #[error("a healthy tether session is already active")]
    Conflict,
    #[error(transparent)]
    H2(#[from] h2::Error),
    #[error(transparent)]
    Wire(WireError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl From<WireError> for SessionError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Io(error) => Self::Io(error),
            error => Self::Wire(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamPath {
    Control,
    Client,
}

impl StreamPath {
    fn as_str(self) -> &'static str {
        match self {
            Self::Control => CONTROL_PATH,
            Self::Client => CLIENT_PATH,
        }
    }
}

pub struct Session {
    role: Side,
    client: Option<SendRequest<Bytes>>,
    incoming: Option<mpsc::Receiver<ClientStream>>,
    commit_receipt: [u8; 32],
    pair_id: Mutex<Option<PairId>>,
    clients_enabled: Arc<AtomicBool>,
    client_permits: Arc<Semaphore>,
    control_permits: Arc<Semaphore>,
    setup_permits: Arc<Semaphore>,
    shutdown: watch::Sender<bool>,
    closed: watch::Receiver<()>,
    probes: mpsc::Sender<oneshot::Sender<()>>,
    driver: Option<JoinHandle<()>>,
    selected_address: Option<String>,
}

#[derive(Clone)]
pub struct SessionObservation {
    clients: Arc<Semaphore>,
    closed: watch::Receiver<()>,
}

impl SessionObservation {
    /// The count exists only while the driver can serve the streams.
    pub fn active_streams(&self) -> Option<u32> {
        self.closed.has_changed().ok()?;
        u32::try_from(MAX_CLIENT_STREAMS - self.clients.available_permits()).ok()
    }
}

impl Session {
    pub fn observe(&self) -> SessionObservation {
        SessionObservation {
            clients: self.client_permits.clone(),
            closed: self.closed.clone(),
        }
    }

    /// Client streams this session can still accept.
    pub fn free_client_slots(&self) -> usize {
        self.client_permits.available_permits()
    }

    pub async fn open(channel: Channel, role: Side, commit_receipt: [u8; 32]) -> Result<Self> {
        Self::open_io(channel, role, commit_receipt).await
    }

    async fn open_io(
        channel: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
        role: Side,
        commit_receipt: [u8; 32],
    ) -> Result<Self> {
        let (shutdown, _) = watch::channel(false);
        let (driver_lifetime, closed) = watch::channel(());
        let clients_enabled = Arc::new(AtomicBool::new(false));
        let control_seen = Arc::new(AtomicBool::new(false));
        let pair_id = Mutex::new(None);
        let (probes, probe_requests) = mpsc::channel(1);
        let common = Self {
            role,
            client: None,
            incoming: None,
            commit_receipt,
            pair_id,
            clients_enabled: clients_enabled.clone(),
            client_permits: Arc::new(Semaphore::new(MAX_CLIENT_STREAMS)),
            control_permits: Arc::new(Semaphore::new(1)),
            setup_permits: Arc::new(Semaphore::new(MAX_SETUP_ATTEMPTS)),
            shutdown,
            closed,
            probes,
            driver: None,
            selected_address: None,
        };

        match role {
            Side::Laptop => {
                let mut builder = h2::client::Builder::new();
                configure_client_builder(&mut builder);
                let (client, mut connection) = builder.handshake(channel).await?;
                let pings = connection.ping_pong().ok_or(SessionError::Protocol)?;
                let mut shutdown = common.shutdown.subscribe();
                let driver = tokio::spawn(async move {
                    let _driver_lifetime = driver_lifetime;
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => {}
                        () = probe_peer(pings, probe_requests) => {}
                        _ = connection => {}
                    }
                });
                Ok(Self {
                    client: Some(client),
                    driver: Some(driver),
                    ..common
                })
            }
            Side::Gateway => {
                let mut builder = h2::server::Builder::new();
                configure_server_builder(&mut builder);
                let mut connection = builder.handshake(channel).await?;
                let pings = connection.ping_pong().ok_or(SessionError::Protocol)?;
                let (sender, receiver) = mpsc::channel(MAX_CLIENT_STREAMS + 1);
                let client_permits = common.client_permits.clone();
                let mut shutdown = common.shutdown.subscribe();
                let driver = tokio::spawn(async move {
                    let _driver_lifetime = driver_lifetime;
                    let serve = async {
                        while let Some(Ok((request, respond))) = connection.accept().await {
                            let Some(stream) = accept_request(
                                request,
                                respond,
                                &control_seen,
                                &clients_enabled,
                                &client_permits,
                            ) else {
                                continue;
                            };
                            match sender.try_send(stream) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(mut stream)) => stream.reset(),
                                Err(mpsc::error::TrySendError::Closed(_)) => break,
                            }
                        }
                    };
                    tokio::select! {
                        biased;
                        _ = shutdown.changed() => {}
                        () = probe_peer(pings, probe_requests) => {}
                        () = serve => {}
                    }
                });
                Ok(Self {
                    incoming: Some(receiver),
                    driver: Some(driver),
                    ..common
                })
            }
        }
    }

    pub async fn client(&self) -> Result<ClientStream> {
        if self.role != Side::Laptop {
            return Err(SessionError::Protocol);
        }
        if self.is_closed() || !self.clients_enabled.load(Ordering::SeqCst) {
            return Err(SessionError::ClientsDisabled);
        }
        self.open_stream(StreamPath::Client).await
    }

    pub async fn next(&mut self) -> Result<ClientStream> {
        if self.role != Side::Gateway {
            return Err(SessionError::Protocol);
        }
        let closed = self.closed();
        let incoming = self.incoming.as_mut().ok_or(SessionError::Protocol)?;
        tokio::select! {
            biased;
            () = closed => Err(SessionError::Protocol),
            stream = incoming.recv() => stream.ok_or(SessionError::Protocol),
        }
    }

    pub async fn control(&self, frame: Frame) -> Result<Frame> {
        if self.role != Side::Laptop {
            return Err(SessionError::Protocol);
        }
        let mut stream = self.open_stream(StreamPath::Control).await?;
        crate::wire::write_frame(&mut stream, &frame).await?;
        stream.shutdown().await?;
        let response = crate::wire::read_frame(&mut stream)
            .await?
            .ok_or(SessionError::Protocol)?;
        if response.operation == Operation::PublicationAcknowledged
            && response.receipt == Some(self.commit_receipt)
            && let Some(pair_id) = response.pair_id
        {
            self.remember_pair(pair_id)?;
            self.clients_enabled.store(true, Ordering::SeqCst);
        }
        Ok(response)
    }

    pub fn enable_clients(&self, pair: PairId, publication_ack: [u8; 32]) -> Result<()> {
        if publication_ack != self.commit_receipt {
            return Err(SessionError::PublicationMismatch);
        }
        self.remember_pair(pair)?;
        self.clients_enabled.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub fn close(&self) {
        self.disable_clients();
        let _ = self.shutdown.send(true);
    }

    pub fn is_closed(&self) -> bool {
        self.closed.has_changed().is_err()
    }

    pub fn set_selected_address(&mut self, address: String) {
        self.selected_address = Some(address);
    }

    /// Wait for the HTTP/2 transport driver to exit, including on idle peer loss.
    pub fn closed(&self) -> impl Future<Output = ()> + use<> {
        let mut closed = self.closed.clone();
        async move {
            let _ = closed.changed().await;
        }
    }

    /// Wait until the peer has received everything written before this call.
    ///
    /// The peer's HTTP/2 driver answers a probe that follows those writes. An
    /// error means that the session ended first and their fate is unknown.
    pub async fn delivered(&self) -> Result<()> {
        let (reply, answered) = oneshot::channel();
        self.probes
            .send(reply)
            .await
            .map_err(|_| SessionError::Protocol)?;
        answered.await.map_err(|_| SessionError::Protocol)
    }

    /// Stop admitting streams while already accepted clients drain.
    pub fn disable_clients(&self) {
        self.clients_enabled.store(false, Ordering::SeqCst);
    }

    /// Close the transport and wait for its driver to exit.
    pub async fn shutdown(mut self) {
        self.close();
        if let Some(driver) = self.driver.take() {
            let _ = driver.await;
        }
    }

    fn remember_pair(&self, pair: PairId) -> Result<()> {
        let mut stored = self.pair_id.lock().map_err(|_| SessionError::Protocol)?;
        match *stored {
            None => *stored = Some(pair),
            Some(current) if current == pair => {}
            Some(_) => return Err(SessionError::PublicationMismatch),
        }
        Ok(())
    }

    async fn open_stream(&self, path: StreamPath) -> Result<ClientStream> {
        let permit = match path {
            StreamPath::Control => self
                .control_permits
                .clone()
                .try_acquire_owned()
                .map_err(|_| SessionError::ResourceExhausted)?,
            StreamPath::Client => self
                .client_permits
                .clone()
                .try_acquire_owned()
                .map_err(|_| SessionError::ResourceExhausted)?,
        };
        let _setup = self
            .setup_permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| SessionError::ResourceExhausted)?;

        let mut send_request = self
            .client
            .clone()
            .ok_or(SessionError::Protocol)?
            .ready()
            .await?;
        let request = Request::builder()
            .version(Version::HTTP_2)
            .method(Method::POST)
            .uri(format!("http://{H2_AUTHORITY}{}", path.as_str()))
            .body(())
            .map_err(|_| SessionError::Protocol)?;
        let (response, send) = send_request.send_request(request, false)?;
        Ok(ClientStream {
            path,
            kind: StreamKind::Initiated {
                send,
                response: Some(Box::pin(response)),
                recv: None,
            },
            read_buffer: Vec::new(),
            _permit: Some(permit),
        })
    }
}

/// One active session with a local generation for cleanup and observations.
#[derive(Default)]
pub struct Sessions {
    generation: Generation,
    current: Option<Session>,
}

impl Sessions {
    pub fn activate(&mut self, session: Session) -> Result<Generation> {
        if self.count() != 0 {
            return Err(SessionError::Conflict);
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(SessionError::Protocol)?;
        self.current = Some(session);
        Ok(self.generation)
    }

    pub fn current_mut(&mut self, generation: Generation) -> Option<&mut Session> {
        self.current
            .as_mut()
            .filter(|_| self.generation == generation)
    }

    pub fn end(&mut self, generation: Generation) -> bool {
        if self.generation != generation {
            return false;
        }
        if let Some(session) = self.current.take() {
            session.close();
            return true;
        }
        false
    }

    pub fn count(&self) -> usize {
        usize::from(
            self.current
                .as_ref()
                .is_some_and(|session| !session.is_closed()),
        )
    }

    pub fn selected_address(&self) -> Option<String> {
        self.current
            .as_ref()
            .filter(|session| !session.is_closed())?
            .selected_address
            .clone()
    }
}

/// Probe an idle peer at intervals, and at once for each request, which is
/// answered when the peer replies. Returns when the peer stops replying.
async fn probe_peer(mut pings: PingPong, mut requests: mpsc::Receiver<oneshot::Sender<()>>) {
    loop {
        let mut next = Instant::now() + PROBE_INTERVAL;
        let request = tokio::select! {
            () = sleep_until(next) => None,
            Some(request) = requests.recv() => Some(request),
        };
        if request.is_some() {
            next = Instant::now();
            // h2 sends a ping ahead of queued stream data. Let the connection,
            // which the driver polls after this future, write that data first.
            tokio::task::yield_now().await;
        }
        // h2 admits one outstanding ping. Keep waiting on that probe across
        // three response intervals and check the absolute deadline on wake.
        let deadline = next + PROBE_INTERVAL * MISSED_PROBE_LIMIT;
        if Instant::now() >= deadline
            || !matches!(
                timeout_at(deadline, pings.ping(Ping::opaque())).await,
                Ok(Ok(_))
            )
        {
            return;
        }
        if let Some(request) = request {
            let _ = request.send(());
        }
    }
}

pub struct ClientStream {
    path: StreamPath,
    kind: StreamKind,
    read_buffer: Vec<u8>,
    _permit: Option<OwnedSemaphorePermit>,
}

enum StreamKind {
    Initiated {
        send: SendStream<Bytes>,
        response: Option<Pin<Box<ResponseFuture>>>,
        recv: Option<RecvStream>,
    },
    Accepted {
        send: SendStream<Bytes>,
        recv: RecvStream,
    },
}

impl ClientStream {
    #[must_use]
    pub fn path(&self) -> StreamPath {
        self.path
    }

    pub fn reset(&mut self) {
        let send = match &mut self.kind {
            StreamKind::Initiated { send, .. } | StreamKind::Accepted { send, .. } => send,
        };
        send.send_reset(Reason::CANCEL);
    }
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let stream = self.get_mut();
        if !stream.read_buffer.is_empty() {
            let length = stream.read_buffer.len().min(buf.remaining());
            buf.put_slice(&stream.read_buffer[..length]);
            stream.read_buffer.drain(..length);
            return Poll::Ready(Ok(()));
        }

        match &mut stream.kind {
            StreamKind::Initiated {
                response: response_slot,
                recv,
                ..
            } => {
                if let Some(response_future) = response_slot.as_mut() {
                    match response_future.as_mut().poll(cx) {
                        Poll::Ready(Ok(response)) => {
                            if response.status() != StatusCode::OK || !response.headers().is_empty()
                            {
                                return Poll::Ready(Err(std::io::Error::other(
                                    SessionError::Protocol,
                                )));
                            }
                            *recv = Some(response.into_body());
                            *response_slot = None;
                        }
                        Poll::Ready(Err(error)) => {
                            return Poll::Ready(Err(std::io::Error::other(error)));
                        }
                        Poll::Pending => return Poll::Pending,
                    }
                }
                let Some(recv) = recv.as_mut() else {
                    return Poll::Ready(Ok(()));
                };
                poll_recv(recv, cx, buf, &mut stream.read_buffer)
            }
            StreamKind::Accepted { recv, .. } => poll_recv(recv, cx, buf, &mut stream.read_buffer),
        }
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let requested = buf.len().min(MAX_STREAM_BUFFER);
        let send = match &mut self.get_mut().kind {
            StreamKind::Initiated { send, .. } | StreamKind::Accepted { send, .. } => send,
        };
        send.reserve_capacity(requested);
        match send.poll_capacity(cx) {
            Poll::Ready(Some(Ok(capacity))) => {
                let length = requested.min(capacity);
                send.send_data(Bytes::copy_from_slice(&buf[..length]), false)
                    .map_err(std::io::Error::other)?;
                Poll::Ready(Ok(length))
            }
            Poll::Ready(Some(Err(error))) => Poll::Ready(Err(std::io::Error::other(error))),
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::other(SessionError::Protocol))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let send = match &mut self.get_mut().kind {
            StreamKind::Initiated { send, .. } | StreamKind::Accepted { send, .. } => send,
        };
        send.send_data(Bytes::new(), true)
            .map_err(std::io::Error::other)?;
        Poll::Ready(Ok(()))
    }
}

fn configure_client_builder(builder: &mut h2::client::Builder) {
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_frame_size(16 * 1024)
        .max_header_list_size(16 * 1024)
        .max_concurrent_streams(MAX_CLIENT_STREAMS_U32)
        .max_send_buffer_size(MAX_STREAM_BUFFER);
}

fn configure_server_builder(builder: &mut h2::server::Builder) {
    builder
        .initial_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_frame_size(16 * 1024)
        .max_header_list_size(16 * 1024)
        .max_concurrent_streams(MAX_CLIENT_STREAMS_U32 + 1)
        .max_send_buffer_size(MAX_STREAM_BUFFER);
}

fn accept_request(
    request: Request<RecvStream>,
    mut respond: SendResponse<Bytes>,
    control_seen: &AtomicBool,
    clients_enabled: &AtomicBool,
    client_permits: &Arc<Semaphore>,
) -> Option<ClientStream> {
    let (parts, recv) = request.into_parts();
    let path = if parts.method != Method::POST
        || parts.uri.scheme_str() != Some("http")
        || parts.uri.authority().map(http::uri::Authority::as_str) != Some(H2_AUTHORITY)
        || parts.uri.query().is_some()
        || !parts.headers.is_empty()
    {
        Err(StatusCode::BAD_REQUEST)
    } else {
        match parts.uri.path() {
            CONTROL_PATH => Ok(StreamPath::Control),
            CLIENT_PATH => Ok(StreamPath::Client),
            _ => Err(StatusCode::NOT_FOUND),
        }
    };

    let path = match path {
        Ok(path) => path,
        Err(status) => {
            let response = response(status);
            let _ = respond.send_response(response, true);
            return None;
        }
    };

    if path == StreamPath::Client
        && (!control_seen.load(Ordering::SeqCst) || !clients_enabled.load(Ordering::SeqCst))
    {
        let response = response(StatusCode::FORBIDDEN);
        let _ = respond.send_response(response, true);
        return None;
    }

    let permit = if path == StreamPath::Client {
        let Ok(permit) = client_permits.clone().try_acquire_owned() else {
            let _ = respond.send_response(response(StatusCode::SERVICE_UNAVAILABLE), true);
            return None;
        };
        Some(permit)
    } else {
        None
    };
    let response = response(StatusCode::OK);
    respond.send_response(response, false).map_or_else(
        |_| None,
        |send| {
            if path == StreamPath::Control {
                control_seen.store(true, Ordering::SeqCst);
            }
            Some(ClientStream {
                path,
                kind: StreamKind::Accepted { send, recv },
                read_buffer: Vec::new(),
                _permit: permit,
            })
        },
    )
}

fn response(status: StatusCode) -> Response<()> {
    Response::builder()
        .version(Version::HTTP_2)
        .status(status)
        .body(())
        .expect("static HTTP/2 response")
}

fn poll_recv(
    recv: &mut RecvStream,
    cx: &mut Context<'_>,
    buf: &mut ReadBuf<'_>,
    read_buffer: &mut Vec<u8>,
) -> Poll<std::io::Result<()>> {
    match recv.poll_data(cx) {
        Poll::Ready(Some(Ok(bytes))) => {
            let length = bytes.len();
            if read_buffer.len() + length > MAX_STREAM_BUFFER {
                return Poll::Ready(Err(std::io::Error::other(SessionError::Protocol)));
            }
            read_buffer.extend_from_slice(&bytes);
            recv.flow_control()
                .release_capacity(length)
                .map_err(std::io::Error::other)?;
            if read_buffer.is_empty() {
                return Poll::Ready(Ok(()));
            }
            let length = read_buffer.len().min(buf.remaining());
            buf.put_slice(&read_buffer[..length]);
            read_buffer.drain(..length);
            Poll::Ready(Ok(()))
        }
        Poll::Ready(Some(Err(error))) => Poll::Ready(Err(std::io::Error::other(error))),
        Poll::Ready(None) => Poll::Ready(Ok(())),
        Poll::Pending => Poll::Pending,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{ChannelPurpose, TransportIdentity, accept, candidate_deadline, dial};
    use crate::wire::{Operation, PairId, Side, read_frame};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;

    const LAPTOP_SERVER_NAME: &str = "laptop.tether.invalid";

    fn trust(identity: &TransportIdentity, name: Option<&str>) -> crate::transport::PeerTrust {
        crate::transport::PeerTrust::new(identity.ca_der().to_vec(), identity.leaf_digest(), name)
    }

    async fn connected_channels() -> (Channel, Channel) {
        let laptop_identity = TransportIdentity::generate(Side::Laptop).unwrap();
        let gateway_identity = TransportIdentity::generate(Side::Gateway).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server_laptop_identity = laptop_identity.clone();
        let server_trust = trust(&gateway_identity, None);
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            accept(
                socket,
                Some(&server_trust),
                &server_laptop_identity,
                ChannelPurpose::Active,
                candidate_deadline(Instant::now()),
            )
            .await
            .unwrap()
        });
        let client = dial(
            &address,
            &trust(&laptop_identity, Some(LAPTOP_SERVER_NAME)),
            &gateway_identity,
            ChannelPurpose::Active,
            candidate_deadline(Instant::now()),
        )
        .await
        .unwrap();
        let server = server.await.unwrap();
        (client, server)
    }

    fn frame(operation: Operation, pair: PairId, receipt: [u8; 32]) -> Frame {
        Frame {
            version: 1,
            operation,
            pair_id: Some(pair),
            enrollment_id: None,
            generation: Some(1),
            receipt: Some(receipt),
            status: None,
            data: None,
            failure: None,
            message: None,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn tether_stale_session() {
        let (local, remote) = tokio::io::duplex(MAX_STREAM_BUFFER);
        let mut builder = h2::client::Builder::new();
        configure_client_builder(&mut builder);
        let (mut client, connection) = builder.handshake::<_, Bytes>(remote).await.unwrap();
        let mut old = Session::open_io(local, Side::Gateway, [7; 32])
            .await
            .unwrap();
        old.set_selected_address("old:443".into());
        old.enable_clients(PairId([9; 16]), [7; 32]).unwrap();

        let (silence, silence_requested) = oneshot::channel();
        let driver = tokio::spawn(async move {
            tokio::pin!(connection);
            tokio::select! {
                _ = &mut connection => return,
                _ = silence_requested => {}
            }
            // Retain the transport while the peer stops processing frames.
            std::future::pending::<()>().await;
        });
        client = client.ready().await.unwrap();
        let request = Request::post(format!("http://{H2_AUTHORITY}{CONTROL_PATH}"))
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, false).unwrap();
        let _stalled_reader = old.next().await.unwrap();
        response.await.unwrap();
        let mut sessions = Sessions::default();
        let stale = sessions.activate(old).unwrap();

        let (local, remote) = tokio::io::duplex(MAX_STREAM_BUFFER);
        let (_sender, _duplicate_peer) = builder.handshake::<_, Bytes>(remote).await.unwrap();
        let duplicate = Session::open_io(local, Side::Gateway, [7; 32])
            .await
            .unwrap();
        assert!(matches!(
            sessions.activate(duplicate),
            Err(SessionError::Conflict)
        ));

        let start = Instant::now();
        silence.send(()).unwrap();
        tokio::time::timeout(
            Duration::from_secs(45),
            sessions.current_mut(stale).unwrap().closed(),
        )
        .await
        .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(40));
        driver.abort();

        let (local, remote) = tokio::io::duplex(MAX_STREAM_BUFFER);
        let (_sender, _replacement_peer) = builder.handshake::<_, Bytes>(remote).await.unwrap();
        let mut replacement = Session::open_io(local, Side::Gateway, [7; 32])
            .await
            .unwrap();
        replacement.set_selected_address("replacement:443".into());
        let current = sessions.activate(replacement).unwrap();
        assert!(!sessions.end(stale));
        assert_eq!(sessions.count(), 1);
        assert_eq!(
            sessions.selected_address().as_deref(),
            Some("replacement:443")
        );
        assert!(sessions.end(current));
    }

    #[tokio::test]
    async fn tether_interrupted_mutation() {
        let receipt = [7; 32];
        let pair = PairId([9; 16]);
        let (laptop_io, gateway_io) = tokio::io::duplex(MAX_STREAM_BUFFER);
        let laptop = Session::open_io(laptop_io, Side::Laptop, receipt)
            .await
            .unwrap();
        let mut gateway = Session::open_io(gateway_io, Side::Gateway, receipt)
            .await
            .unwrap();
        let (response, ()) = tokio::join!(
            laptop.control(frame(Operation::Published, pair, receipt)),
            async {
                let mut control = gateway.next().await.unwrap();
                read_frame(&mut control).await.unwrap().unwrap();
                gateway.enable_clients(pair, receipt).unwrap();
                crate::wire::write_frame(
                    &mut control,
                    &frame(Operation::PublicationAcknowledged, pair, receipt),
                )
                .await
                .unwrap();
                control.shutdown().await.unwrap();
            }
        );
        response.unwrap();

        // Losing the tether after the gateway read a request leaves its
        // completion unknown to the laptop client: the stream fails or ends
        // without a response and is never reported as complete.
        let mut client = laptop.client().await.unwrap();
        client.write_all(b"mutation").await.unwrap();
        let mut stream = gateway.next().await.unwrap();
        let mut bytes = [0; 8];
        stream.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"mutation");
        gateway.shutdown().await;
        let result = tokio::time::timeout(Duration::from_secs(5), client.read(&mut bytes))
            .await
            .unwrap();
        assert!(
            matches!(result, Ok(0) | Err(_)),
            "completion must be unknown"
        );
    }

    #[tokio::test]
    async fn tether_backpressure() {
        let (client_channel, server_channel) = connected_channels().await;
        let receipt = [7; 32];
        let pair = PairId([9; 16]);
        let laptop = Session::open(client_channel, Side::Laptop, receipt)
            .await
            .unwrap();
        let mut gateway = Session::open(server_channel, Side::Gateway, receipt)
            .await
            .unwrap();

        assert!(matches!(
            laptop.client().await,
            Err(SessionError::ClientsDisabled)
        ));

        let published = frame(Operation::Published, pair, receipt);
        let acknowledgement = frame(Operation::PublicationAcknowledged, pair, receipt);
        let (control_result, ()) = tokio::join!(async { laptop.control(published).await }, async {
            let mut stream = gateway.next().await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(request.operation, Operation::Published);
            gateway.enable_clients(pair, receipt).unwrap();
            let bytes = crate::wire::encode(&acknowledgement).unwrap();
            stream.write_all(&bytes).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let response = control_result.unwrap();
        assert_eq!(response.operation, Operation::PublicationAcknowledged);

        let mut stalled_client = laptop.client().await.unwrap();
        let stalled_server = gateway.next().await.unwrap();
        stalled_client.write_all(b"stalled").await.unwrap();
        let mut stalled_write = tokio::spawn(async move {
            // More than the peer's receive window plus the local send buffer.
            let payload = vec![0x55; STREAM_WINDOW as usize * 2];
            stalled_client.write_all(&payload).await
        });

        let control = frame(Operation::Control, pair, receipt);
        let control_ack = frame(Operation::PublicationAcknowledged, pair, receipt);
        let (control_result, ()) = tokio::join!(async { laptop.control(control).await }, async {
            let mut stream = gateway.next().await.unwrap();
            let request = read_frame(&mut stream).await.unwrap().unwrap();
            assert_eq!(request.operation, Operation::Control);
            let bytes = crate::wire::encode(&control_ack).unwrap();
            stream.write_all(&bytes).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        assert_eq!(
            control_result.unwrap().operation,
            Operation::PublicationAcknowledged
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut stalled_write)
                .await
                .is_err(),
            "unread client data must exert flow-control backpressure"
        );
        stalled_write.abort();
        drop(stalled_server);

        let mut half_close_client = laptop.client().await.unwrap();
        let mut half_close_server = gateway.next().await.unwrap();
        half_close_client.write_all(b"half-close").await.unwrap();
        half_close_client.shutdown().await.unwrap();
        let mut buffer = Vec::new();
        let mut chunk = [0; 16];
        loop {
            let read = half_close_server.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        assert_eq!(buffer, b"half-close");

        let mut reset_client = laptop.client().await.unwrap();
        let mut reset_server = gateway.next().await.unwrap();
        reset_client.write_all(b"reset").await.unwrap();
        reset_client.reset();
        // The reset reaches the gateway reader: it sees an error or the end
        // of the stream after any data that arrived first.
        let mut reset_buffer = [0; 16];
        let reset = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                match reset_server.read(&mut reset_buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
        assert!(reset.is_ok(), "stream reset must reach the gateway reader");

        let mut streams = Vec::new();
        while streams.len() < MAX_CLIENT_STREAMS - 2 {
            streams.push(laptop.client().await.unwrap());
        }
        assert!(matches!(
            laptop.client().await,
            Err(SessionError::ResourceExhausted)
        ));

        laptop.close();
        gateway.close();
    }

    #[tokio::test]
    async fn tether_delivery_needs_a_live_peer() {
        let (laptop_channel, gateway_channel) = connected_channels().await;
        let laptop = Session::open(laptop_channel, Side::Laptop, [7; 32])
            .await
            .unwrap();
        let mut gateway = Session::open(gateway_channel, Side::Gateway, [7; 32])
            .await
            .unwrap();
        let request = frame(Operation::Control, PairId([9; 16]), [7; 32]);
        for _ in 0..2 {
            let (reply, ()) = tokio::join!(laptop.control(request.clone()), async {
                let mut stream = gateway.next().await.unwrap();
                let request = read_frame(&mut stream).await.unwrap().unwrap();
                crate::wire::write_frame(&mut stream, &request)
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
                gateway.delivered().await.unwrap();
            });
            assert_eq!(reply.unwrap().operation, Operation::Control);
        }
        laptop.shutdown().await;
        assert!(gateway.delivered().await.is_err());
    }

    #[tokio::test]
    async fn tether_gateway_stream_cap() {
        let receipt = [7; 32];
        let pair = PairId([9; 16]);
        let (local, remote) = tokio::io::duplex(MAX_STREAM_BUFFER);
        let mut builder = h2::client::Builder::new();
        configure_client_builder(&mut builder);
        let (client, connection) = builder.handshake::<_, Bytes>(remote).await.unwrap();
        let driver = tokio::spawn(connection);
        let mut gateway = Session::open_io(local, Side::Gateway, receipt)
            .await
            .unwrap();
        let mut client = client.ready().await.unwrap();
        let post = |path: &str| {
            Request::post(format!("http://{H2_AUTHORITY}{path}"))
                .body(())
                .unwrap()
        };

        // Client streams are refused until control enables them.
        let (response, _send) = client.send_request(post(CLIENT_PATH), true).unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::FORBIDDEN);
        client = client.ready().await.unwrap();
        let (response, _control_send) = client.send_request(post(CONTROL_PATH), true).unwrap();
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        drop(gateway.next().await.unwrap());
        gateway.enable_clients(pair, receipt).unwrap();

        // The gateway enforces its own stream limit, whatever the laptop does.
        let mut accepted = Vec::new();
        for _ in 0..MAX_CLIENT_STREAMS {
            client = client.ready().await.unwrap();
            let (response, send) = client.send_request(post(CLIENT_PATH), false).unwrap();
            assert_eq!(response.await.unwrap().status(), StatusCode::OK);
            accepted.push(send);
        }
        client = client.ready().await.unwrap();
        let (response, _send) = client.send_request(post(CLIENT_PATH), false).unwrap();
        assert_eq!(
            response.await.unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(accepted.len(), MAX_CLIENT_STREAMS);

        gateway.close();
        driver.abort();
    }
}
