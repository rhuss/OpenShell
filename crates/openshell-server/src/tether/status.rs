// SPDX-License-Identifier: Apache-2.0

//! Owner-visible gateway observations from the outbound worker.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use openshell_tether::control::inspect_response;
use openshell_tether::diagnostics::{FailureLog, utc_now_ms};
use openshell_tether::session::SessionObservation;
use openshell_tether::state::{GrantRecord, Record, RevocationRecord};
use openshell_tether::wire::RevocationStatus;
use openshell_tether::{FailureKind, Frame, PairId, Phase, RouteSnapshot, Side};
use tokio::time::Instant;

use crate::auth::audit::{TetherEvent, tether_event};

/// At most one `tether_connected` event is emitted in this window. A session
/// that starts sooner is announced once the window ends, and a session that
/// ends before then is counted instead of logged.
pub(super) const CONNECTION_EVENT_WINDOW: Duration = Duration::from_secs(30);

#[derive(Default)]
pub(super) struct GatewayDiagnostics {
    observed: Mutex<Observation>,
}

#[derive(Default)]
struct Observation {
    pair: Option<PairId>,
    route: Option<RouteSnapshot>,
    live: Option<SessionObservation>,
    last_connected_at: Option<i64>,
    /// Throttled per address, so that the address that ends a round is logged
    /// with the time of the next attempt.
    failures: HashMap<String, FailureLog>,
    connections: ConnectionEvents,
}

#[derive(Default)]
struct ConnectionEvents {
    last_connected: Option<Instant>,
    announced: bool,
    suppressed: u32,
}

impl ConnectionEvents {
    /// Start a session. Returns when to announce it, or `None` to announce
    /// it now.
    fn start(&mut self, now: Instant) -> Option<Instant> {
        self.announced = false;
        self.last_connected
            .map(|last| last + CONNECTION_EVENT_WINDOW)
            .filter(|until| *until > now)
    }

    /// Announce the current session once. Returns the number of sessions
    /// skipped since the previous announcement.
    fn announce(&mut self, now: Instant) -> Option<u32> {
        if self.announced {
            return None;
        }
        self.announced = true;
        self.last_connected = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }

    /// End the current session. Returns whether its end is logged.
    fn end(&mut self) -> bool {
        if !self.announced {
            self.suppressed = self.suppressed.saturating_add(1);
        }
        std::mem::take(&mut self.announced)
    }
}

impl GatewayDiagnostics {
    pub fn dialing(&self, pair: PairId, mut route: RouteSnapshot) {
        let mut observed = self.observed.lock().unwrap();
        if observed.pair == Some(pair) {
            route.last_error = route
                .last_error
                .or_else(|| observed.route.as_ref().and_then(|route| route.last_error));
        } else {
            *observed = Observation {
                pair: Some(pair),
                ..Observation::default()
            };
        }
        observed.route = Some(route);
        observed.live = None;
    }

    /// Record an activated session. Returns when to announce it if the
    /// connection event is deferred; see [`CONNECTION_EVENT_WINDOW`].
    pub fn connected(
        &self,
        pair: PairId,
        address: &str,
        live: SessionObservation,
    ) -> Option<Instant> {
        let deferred = {
            let mut observed = self.observed.lock().unwrap();
            observed.route = Some(RouteSnapshot {
                selected_address: Some(address.to_owned()),
                last_error: None,
                next_attempt_at: None,
            });
            observed.live = Some(live);
            observed.last_connected_at = utc_now_ms();
            observed.connections.start(Instant::now())
        };
        if deferred.is_none() {
            self.announce(pair, address);
        }
        deferred
    }

    /// Emit the connection event for the current session once.
    pub fn announce(&self, pair: PairId, address: &str) {
        let Some(suppressed_reconnects) = self
            .observed
            .lock()
            .unwrap()
            .connections
            .announce(Instant::now())
        else {
            return;
        };
        tether_event(
            pair,
            TetherEvent::Connected {
                address,
                suppressed_reconnects,
            },
        );
    }

    pub fn disconnected(&self, pair: PairId, address: &str) {
        let announced = {
            let mut observed = self.observed.lock().unwrap();
            observed.live = None;
            if let Some(route) = &mut observed.route {
                route.last_error = Some(FailureKind::Interrupted);
            }
            observed.connections.end()
        };
        if announced {
            tether_event(pair, TetherEvent::Disconnected { address });
        }
    }

    pub fn failed(
        &self,
        pair: PairId,
        address: &str,
        failure: FailureKind,
        next_attempt_at: Option<i64>,
    ) {
        if self
            .observed
            .lock()
            .unwrap()
            .failures
            .entry(address.to_owned())
            .or_default()
            .should_emit(failure, Instant::now())
        {
            tether_event(
                pair,
                TetherEvent::CandidateFailed {
                    address,
                    failure,
                    next_attempt_at,
                },
            );
        }
    }

    pub fn response(&self, command: &Frame, record: Option<&Record>) -> Frame {
        let mut frame = inspect_response(command, record);
        match record {
            Some(Record::Grant(grant)) => self.grant_status(&mut frame, grant),
            Some(Record::Revocation(revoked))
                if revoked.side == Side::Gateway && revoked.status == RevocationStatus::Pending =>
            {
                self.delivery_status(&mut frame, revoked);
            }
            _ => {}
        }
        frame
    }

    fn grant_status(&self, frame: &mut Frame, grant: &GrantRecord) {
        let status = frame
            .status
            .as_mut()
            .expect("status response includes status");
        if status.state == Phase::Expired || grant.phase == Phase::RevocationPending {
            return;
        }

        let observed = self.observed.lock().unwrap();
        if observed.pair != status.pairing_id {
            return;
        }
        status.last_connected_at = observed.last_connected_at;
        let Some(route) = &observed.route else {
            return;
        };
        let streams = observed
            .live
            .as_ref()
            .and_then(SessionObservation::active_streams);
        status.selected_address.clone_from(&route.selected_address);
        status.active_streams = streams.or(Some(0));
        if streams.is_some() {
            status.state = Phase::Connected;
        } else {
            status.last_error = route
                .last_error
                .or_else(|| observed.live.as_ref().map(|_| FailureKind::Interrupted));
            status.next_attempt_at = route.next_attempt_at;
            status.state = match status.last_error {
                Some(FailureKind::Expired) => Phase::Expired,
                Some(failure) if failure.verification_failed() => Phase::VerificationFailed,
                Some(_) => Phase::Retrying,
                None if status.state == Phase::Incomplete => Phase::Incomplete,
                None => Phase::Waiting,
            };
        }
    }

    /// Report withdrawal delivery attempts while the laptop owes a receipt.
    fn delivery_status(&self, frame: &mut Frame, revoked: &RevocationRecord) {
        let status = frame
            .status
            .as_mut()
            .expect("status response includes status");
        status.expires_at = revoked.delivery_expires_at_ms();
        let observed = self.observed.lock().unwrap();
        if observed.pair != Some(revoked.pairing_id) {
            return;
        }
        if let Some(route) = &observed.route {
            status.selected_address.clone_from(&route.selected_address);
            status.last_error = route.last_error;
            status.next_attempt_at = route.next_attempt_at;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openshell_ocsf::test_support::OcsfCapture;
    use openshell_tether::retry::{AttemptOutcome, Retry};
    use openshell_tether::routes::Routes;

    #[tokio::test(start_paused = true)]
    async fn tether_log_redaction() {
        let capture = OcsfCapture::default();
        let _capture = capture.install();
        let diagnostics = GatewayDiagnostics::default();
        let pair = PairId([8; 16]);
        let address = "laptop.example:443";
        let mut retry = Retry::new(Routes::parse(&[address.into()]).unwrap());
        retry.next(AttemptOutcome::Disconnected);
        let failure = FailureKind::PeerVerification;
        retry.next(AttemptOutcome::Failed(failure));
        let snapshot = retry.snapshot();
        diagnostics.dialing(pair, snapshot.clone());

        for _ in 0..10 {
            diagnostics.failed(pair, address, failure, snapshot.next_attempt_at);
        }
        diagnostics.failed(
            pair,
            address,
            FailureKind::Connect,
            snapshot.next_attempt_at,
        );
        tokio::time::advance(Duration::from_secs(30)).await;
        diagnostics.failed(pair, address, failure, snapshot.next_attempt_at);

        let events = capture.json_events();
        assert_eq!(events.len(), 3);
        for (event, expected) in
            events
                .iter()
                .zip(["peer_verification", "connect", "peer_verification"])
        {
            assert_eq!(event["class_uid"], 4001);
            assert_eq!(event["activity_id"], 4);
            assert_eq!(event["dst_endpoint"]["domain"], "laptop.example");
            assert_eq!(event["dst_endpoint"]["port"], 443);
            let fields = &event["unmapped"];
            assert_eq!(fields["failure"], expected);
            let retry_at = fields["next_attempt_at"].as_str().unwrap();
            assert!(retry_at.ends_with('Z'));
            assert_eq!(
                retry_at
                    .parse::<jiff::Timestamp>()
                    .unwrap()
                    .as_millisecond(),
                snapshot.next_attempt_at.unwrap()
            );
            let serialized = event.to_string();
            for forbidden in [
                "BEGIN CERTIFICATE",
                "BEGIN PRIVATE KEY",
                "evidence_path",
                "client_key_reference",
                "signing_request",
                "request_body",
                "secret",
            ] {
                assert!(!serialized.contains(forbidden));
            }
        }
        assert_eq!(retry.snapshot(), snapshot);
    }

    #[tokio::test(start_paused = true)]
    async fn tether_every_failed_address_is_logged() {
        let capture = OcsfCapture::default();
        let _capture = capture.install();
        let diagnostics = GatewayDiagnostics::default();
        let pair = PairId([8; 16]);
        // Both addresses time out in every round. Only the second one, which
        // ends the round, carries the time of the next attempt.
        for _ in 0..3 {
            diagnostics.failed(pair, "home.example:443", FailureKind::Timeout, Some(1));
            tokio::time::advance(Duration::from_secs(10)).await;
            diagnostics.failed(pair, "office.example:443", FailureKind::Timeout, Some(2));
            tokio::time::advance(Duration::from_mins(2)).await;
        }
        let events = capture.json_events();
        let logged: Vec<_> = events
            .iter()
            .map(|event| event["dst_endpoint"]["domain"].as_str().unwrap())
            .collect();
        assert_eq!(logged, ["home.example", "office.example"].repeat(3));
    }

    #[test]
    fn tether_connection_events_are_throttled() {
        let mut events = ConnectionEvents::default();
        let start = Instant::now();

        // The first session is announced at once and its end is logged.
        assert_eq!(events.start(start), None);
        assert_eq!(events.announce(start), Some(0));
        assert!(events.end());
        // Sessions inside the window are deferred; one that ends early is
        // only counted.
        let second = start + Duration::from_secs(1);
        assert_eq!(events.start(second), Some(start + CONNECTION_EVENT_WINDOW));
        assert!(!events.end());
        // One that outlives the window is announced once, with the count.
        assert!(events.start(second).is_some());
        let later = start + CONNECTION_EVENT_WINDOW;
        assert_eq!(events.announce(later), Some(1));
        assert_eq!(events.announce(later), None);
        assert!(events.end());
        assert_eq!(
            events.start(later + Duration::from_secs(1)),
            Some(later + CONNECTION_EVENT_WINDOW)
        );
        assert_eq!(events.start(later + CONNECTION_EVENT_WINDOW), None);
    }

    #[test]
    fn tether_connection_event_classes() {
        let capture = OcsfCapture::default();
        let _capture = capture.install();
        let pair = PairId([8; 16]);
        // The issued leaf and the laptop transport leaf have distinct
        // digests, so a swapped or duplicated field is detected.
        let grant = super::super::ingress::tests::grant([11; 32], "alice", 4_000_000_000_000);
        assert_ne!(grant.issued_leaf_digest, grant.laptop_transport_leaf_digest);
        tether_event(
            pair,
            TetherEvent::Connected {
                address: "192.0.2.10:443",
                suppressed_reconnects: 2,
            },
        );
        tether_event(
            pair,
            TetherEvent::Disconnected {
                address: "[2001:db8::1]:443",
            },
        );
        tether_event(pair, TetherEvent::ClientCertificateRejected);
        tether_event(pair, TetherEvent::Enrolled(&grant));
        tether_event(
            pair,
            TetherEvent::CredentialIssued {
                grant: &grant,
                effective_scope: "workspace user",
                evidence_certificate_sha256: "ab",
            },
        );
        for initiator in [Side::Gateway, Side::Laptop] {
            tether_event(
                pair,
                TetherEvent::Revoked {
                    grant: &grant,
                    initiator,
                },
            );
        }
        tether_event(pair, TetherEvent::DeliveryAbandoned);

        let events = capture.json_events();
        let classes: Vec<_> = events
            .iter()
            .map(|event| {
                (
                    event["class_uid"].as_u64().unwrap(),
                    event["activity_id"].as_u64().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            classes,
            [
                (4001, 1),
                (4001, 2),
                (3002, 1),
                (5019, 1),
                (5019, 1),
                (5019, 1),
                (5019, 1),
                (5019, 1)
            ]
        );
        let pairing_id = &events[0]["unmapped"]["pairing_id"];
        assert!(
            events
                .iter()
                .all(|event| &event["unmapped"]["pairing_id"] == pairing_id)
        );
        assert_eq!(events[0]["dst_endpoint"]["ip"], "192.0.2.10");
        assert_eq!(events[0]["unmapped"]["suppressed_reconnects"], 2);
        assert_eq!(events[1]["dst_endpoint"]["ip"], "2001:db8::1");
        let rejected = &events[2];
        assert_eq!(rejected["status_id"], 2);
        assert_eq!(rejected["action_id"], 2);
        assert_eq!(rejected["disposition_id"], 2);
        assert_eq!(rejected["auth_protocol"], "mtls");
        assert_eq!(rejected["status_detail"], "invalid_credential");
        assert!(
            rejected["message"]
                .as_str()
                .unwrap()
                .starts_with("tether_client_certificate_rejected for pairing ")
        );

        let actions: Vec<_> = events[3..]
            .iter()
            .map(|event| event["state"].as_str().unwrap())
            .collect();
        assert_eq!(
            actions,
            [
                "tether_enrolled",
                "tether_credential_issued",
                "tether_revoked",
                "tether_revoked",
                "tether_withdrawal_delivery_abandoned"
            ]
        );
        let issued_leaf = hex::encode([11; 32]);
        let laptop_transport = hex::encode([4; 32]);
        for event in &events[3..7] {
            let fields = &event["unmapped"];
            assert_eq!(fields["subject"], "alice");
            assert_eq!(fields["issued_leaf_sha256"], issued_leaf);
            assert_eq!(fields["laptop_transport_sha256"], laptop_transport);
            assert!(!event.to_string().contains(&grant.evidence_path));
        }
        let issued = &events[4]["unmapped"];
        assert_eq!(issued["effective_scope"], "workspace user");
        assert_eq!(issued["evidence_certificate_sha256"], "ab");
        assert_eq!(events[5]["unmapped"]["initiator"], "gateway");
        assert_eq!(events[6]["unmapped"]["initiator"], "laptop");
        assert!(events[3]["unmapped"].get("initiator").is_none());
        let abandoned = &events[7]["unmapped"];
        assert!(abandoned.get("subject").is_none());
        assert!(abandoned.get("initiator").is_none());
    }
}
