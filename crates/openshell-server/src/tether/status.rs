// SPDX-License-Identifier: Apache-2.0

//! Owner-visible gateway observations from the outbound worker.

use std::sync::Mutex;

use openshell_tether::control::inspect_response;
use openshell_tether::diagnostics::{FailureLog, utc_now_ms};
use openshell_tether::session::SessionObservation;
use openshell_tether::state::Record;
use openshell_tether::{FailureKind, Frame, PairId, Phase, RouteSnapshot};
use tokio::time::Instant;

use crate::auth::audit::{TetherEvent, tether_event};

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
    failures: FailureLog,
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

    pub fn connected(&self, pair: PairId, address: Option<String>, live: SessionObservation) {
        {
            let mut observed = self.observed.lock().unwrap();
            observed.route = Some(RouteSnapshot {
                selected_address: address,
                last_error: None,
                next_attempt_at: None,
            });
            observed.live = Some(live);
            observed.last_connected_at = utc_now_ms();
        }
        tether_event(pair, TetherEvent::Connected);
    }

    pub fn disconnected(&self, pair: PairId) {
        {
            let mut observed = self.observed.lock().unwrap();
            observed.live = None;
            if let Some(route) = &mut observed.route {
                route.last_error = Some(FailureKind::Interrupted);
            }
        }
        tether_event(pair, TetherEvent::Disconnected);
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
            .should_emit(failure, Instant::now())
        {
            tether_event(
                pair,
                TetherEvent::Retry {
                    address,
                    failure,
                    next_attempt_at,
                },
            );
        }
    }

    pub fn response(&self, command: &Frame, record: Option<&Record>) -> Frame {
        let mut frame = inspect_response(command, record);
        let Some(Record::Grant(grant)) = record else {
            return frame;
        };
        let status = frame
            .status
            .as_mut()
            .expect("status response includes status");
        if status.state == Phase::Expired || grant.phase == Phase::RevocationPending {
            return frame;
        }

        let observed = self.observed.lock().unwrap();
        if observed.pair != status.pairing_id {
            return frame;
        }
        status.last_connected_at = observed.last_connected_at;
        let Some(route) = &observed.route else {
            return frame;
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
        frame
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
        tokio::time::advance(std::time::Duration::from_secs(30)).await;
        diagnostics.failed(pair, address, failure, snapshot.next_attempt_at);

        let events = capture.json_events();
        assert_eq!(events.len(), 3);
        for (event, expected) in
            events
                .iter()
                .zip(["peer_verification", "connect", "peer_verification"])
        {
            let fields = &event["unmapped"];
            assert_eq!(fields["failure"], expected);
            assert_eq!(fields["destination"], address);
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
}
