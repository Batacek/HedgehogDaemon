use std::path::PathBuf;
use std::time::Instant;

use tonic::{Request, Response, Status};

use crate::auth::{Access, AuthenticatedPanel};
use crate::grpc::hedgehog::v1 as pb;
use crate::grpc::hedgehog::v1::daemon_service_server::DaemonService;
use crate::health::HealthMonitor;
use crate::pairing::{self, Registration};
use crate::storage::db::Database;

/// gRPC service implementation for the Hedgehog Daemon.
#[derive(Clone, Debug)]
pub struct MyDaemonService {
    /// Process start time, used to compute uptime.
    started_at: Instant,
    /// Shared handle to the daemon's SQLite database.
    db: Database,
    /// This daemon's stable identity, read from the database at startup.
    daemon_uuid: String,
    /// Where the current pairing code is shown to the operator; removed once
    /// that code no longer works.
    code_file: PathBuf,
    /// The host's latest CPU, memory and process figures.
    health: HealthMonitor,
    /// SHA-256 of the TLS key, which the third part of pairing codes is bound to; `None` without TLS.
    tls_key: Option<[u8; 32]>,
}

impl MyDaemonService {
    pub fn new(
        db: Database,
        daemon_uuid: String,
        code_file: PathBuf,
        health: HealthMonitor,
    ) -> Self {
        Self {
            started_at: Instant::now(),
            db,
            daemon_uuid,
            code_file,
            health,
            tls_key: None,
        }
    }

    /// Makes registration check the third part of a pairing code against this TLS key.
    pub fn with_tls_key(mut self, tls_key: Option<[u8; 32]>) -> Self {
        self.tls_key = tls_key;
        self
    }

    /// Seconds elapsed since the daemon started.
    fn uptime_seconds(&self) -> i64 {
        self.started_at.elapsed().as_secs() as i64
    }

    /// What `PublicHealthCheck` answers, also carried inside `DetailedHealth`.
    fn public_health(&self) -> pb::PublicHealthCheckResponse {
        pb::PublicHealthCheckResponse {
            status: pb::Status::Ok as i32,
            error_code: pb::ErrorCode::ErrorNone as i32,
            uptime: self.uptime_seconds(),
            protocol_version: crate::grpc::PROTOCOL_VERSION.to_string(),
        }
    }
}

#[tonic::async_trait]
impl DaemonService for MyDaemonService {
    async fn public_health_check(
        &self,
        _request: Request<pb::PublicHealthCheckRequest>,
    ) -> Result<Response<pb::PublicHealthCheckResponse>, Status> {
        Ok(Response::new(self.public_health()))
    }

    async fn register_panel(
        &self,
        request: Request<pb::RegisterPanelRequest>,
    ) -> Result<Response<pb::RegisterPanelResponse>, Status> {
        let peer = request
            .remote_addr()
            .map_or_else(|| "unknown".to_string(), |addr| addr.to_string());
        let request = request.into_inner();

        // A malformed request is the caller's bug, not a wrong code, so it is a
        // gRPC status and does not count against the current code.
        let registration = pairing::validate_registration(
            &request.one_time_code,
            &request.panel_uuid,
            &request.panel_display_name,
            self.tls_key.as_ref(),
        )
        .map_err(Status::invalid_argument)?;

        match pairing::register(&self.db, &self.code_file, &registration) {
            Ok(Registration::Paired { token, replaced }) => {
                if replaced {
                    tracing::info!(
                        "Panel {} ({}) paired again from {}; its previous token no longer works",
                        registration.panel_uuid,
                        registration.display_name,
                        peer
                    );
                } else {
                    tracing::info!(
                        "Panel {} ({}) paired from {}",
                        registration.panel_uuid,
                        registration.display_name,
                        peer
                    );
                }
                Ok(Response::new(pb::RegisterPanelResponse {
                    error_code: pb::ErrorCode::ErrorNone as i32,
                    token,
                    daemon_uuid: self.daemon_uuid.clone(),
                }))
            }
            Ok(Registration::Rejected { discarded }) => {
                if discarded {
                    tracing::warn!(
                        "Wrong pairing code from {}; too many wrong codes, so the current code was \
                         discarded. Run `hedgehog-daemon pair` for a new one.",
                        peer
                    );
                } else {
                    tracing::warn!("Wrong, expired or used pairing code from {}", peer);
                }
                // Nothing about this daemon is revealed to a caller without a valid code.
                Ok(Response::new(pb::RegisterPanelResponse {
                    error_code: pb::ErrorCode::ErrorInvalidOneTimeCode as i32,
                    token: String::new(),
                    daemon_uuid: String::new(),
                }))
            }
            Err(e) => {
                tracing::error!("Pairing request from {} failed: {}", peer, e);
                Err(Status::internal("pairing failed on the daemon"))
            }
        }
    }

    async fn handshake(
        &self,
        request: Request<pb::HandshakeRequest>,
    ) -> Result<Response<pb::HandshakeResponse>, Status> {
        // The auth layer puts the panel here; without it the call never got
        // through the layer, so nothing is answered.
        let panel = request
            .extensions()
            .get::<AuthenticatedPanel>()
            .ok_or_else(|| Status::unauthenticated("no authenticated panel"))?;

        // Only the panel the token belongs to counts as heard from. A panel in
        // limited mode is someone else presenting that token.
        if panel.access == Access::Full
            && let Err(e) = self.db.touch_trusted_panel(&panel.panel_id)
        {
            tracing::warn!(
                "Failed to record when panel {} was last seen: {}",
                panel.panel_id,
                e
            );
        }

        Ok(Response::new(pb::HandshakeResponse {
            daemon_uuid: self.daemon_uuid.clone(),
            error_code: pb::ErrorCode::ErrorNone as i32,
            daemon_version: crate::grpc::DAEMON_VERSION.to_string(),
            protocol_version: crate::grpc::PROTOCOL_VERSION.to_string(),
        }))
    }

    async fn detailed_health(
        &self,
        request: Request<pb::DetailedHealthRequest>,
    ) -> Result<Response<pb::DetailedHealthResponse>, Status> {
        // The auth layer already turns away everything but full access. Checking
        // again keeps the figures from being served if this service is ever
        // mounted without it: limited mode must not be able to watch the machine.
        match request.extensions().get::<AuthenticatedPanel>() {
            None => return Err(Status::unauthenticated("no authenticated panel")),
            Some(panel) if panel.access != Access::Full => {
                return Err(Status::permission_denied(
                    "DetailedHealth needs full access; pair again to regain it",
                ));
            }
            Some(_) => {}
        }

        let host = self.health.latest();
        Ok(Response::new(pb::DetailedHealthResponse {
            cpu_usage_percent: host.cpu_usage_percent,
            // The wire has signed integers only; saturate rather than wrap negative.
            ram_used_bytes: i64::try_from(host.ram_used_bytes).unwrap_or(i64::MAX),
            ram_total_bytes: i64::try_from(host.ram_total_bytes).unwrap_or(i64::MAX),
            running_processes: i32::try_from(host.processes).unwrap_or(i32::MAX),
            daemon_uuid: self.daemon_uuid.clone(),
            public_health_check: Some(self.public_health()),
        }))
    }

    async fn start_server(
        &self,
        _request: Request<pb::StartServerRequest>,
    ) -> Result<Response<pb::StartServerResponse>, Status> {
        Err(Status::unimplemented("StartServer is not implemented yet"))
    }

    async fn stop_server(
        &self,
        _request: Request<pb::StopServerRequest>,
    ) -> Result<Response<pb::StopServerResponse>, Status> {
        Err(Status::unimplemented("StopServer is not implemented yet"))
    }

    async fn get_server_status(
        &self,
        _request: Request<pb::GetServerStatusRequest>,
    ) -> Result<Response<pb::GetServerStatusResponse>, Status> {
        Err(Status::unimplemented(
            "GetServerStatus is not implemented yet",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::health::HostHealth;

    const PANEL_UUID: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";

    fn service_reporting(host: HostHealth) -> (MyDaemonService, PathBuf) {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let file = std::env::temp_dir().join(format!("hedgehog-service-{}", uuid::Uuid::new_v4()));
        let service = MyDaemonService::new(
            db,
            "daemon-uuid".to_string(),
            file.clone(),
            HealthMonitor::fixed(host),
        );
        (service, file)
    }

    fn service() -> (MyDaemonService, PathBuf) {
        service_reporting(HostHealth::EXAMPLE)
    }

    fn request(code: &str, panel_uuid: &str) -> Request<pb::RegisterPanelRequest> {
        Request::new(pb::RegisterPanelRequest {
            one_time_code: code.to_string(),
            panel_uuid: panel_uuid.to_string(),
            panel_display_name: "Hedgehog Panel (test)".to_string(),
        })
    }

    #[tokio::test]
    async fn register_panel_with_the_code_returns_a_token_and_the_daemon_uuid() {
        let (service, file) = service();
        let issued = pairing::issue(&service.db, &file, None).unwrap();

        let response = service
            .register_panel(request(&issued.code, PANEL_UUID))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
        assert_eq!(response.daemon_uuid, "daemon-uuid");
        assert!(!response.token.is_empty());
        assert!(service.db.has_trusted_panels().unwrap());
    }

    #[tokio::test]
    async fn register_panel_with_a_wrong_code_reveals_nothing() {
        let (service, file) = service();
        pairing::issue(&service.db, &file, None).unwrap();

        let response = service
            .register_panel(request("WRNG-CODE", PANEL_UUID))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(
            response.error_code,
            pb::ErrorCode::ErrorInvalidOneTimeCode as i32
        );
        assert!(response.token.is_empty());
        assert!(response.daemon_uuid.is_empty());
        let _ = std::fs::remove_file(&file);
    }

    #[tokio::test]
    async fn register_panel_with_a_malformed_request_is_invalid_argument() {
        let (service, file) = service();
        pairing::issue(&service.db, &file, None).unwrap();

        let status = service
            .register_panel(request("ABCD-EFGH", "not-a-uuid"))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        // A malformed request is not a guess and leaves the code's allowance alone.
        let failed: i64 = service
            .db
            .with_connection(|c| {
                c.query_row("SELECT failed_attempts FROM one_time_codes", [], |r| {
                    r.get(0)
                })
            })
            .unwrap();
        assert_eq!(failed, 0);
        let _ = std::fs::remove_file(&file);
    }

    fn handshake_as(access: Access) -> Request<pb::HandshakeRequest> {
        let mut request = Request::new(pb::HandshakeRequest {});
        request.extensions_mut().insert(AuthenticatedPanel {
            panel_id: PANEL_UUID.to_string(),
            access,
        });
        request
    }

    fn last_seen(service: &MyDaemonService) -> Option<String> {
        service
            .db
            .with_connection(|c| {
                c.query_row(
                    "SELECT last_seen_at FROM trusted_panels WHERE id = ?1",
                    [PANEL_UUID],
                    |r| r.get(0),
                )
            })
            .unwrap()
    }

    async fn paired_service() -> (MyDaemonService, PathBuf) {
        let (service, file) = service();
        let issued = pairing::issue(&service.db, &file, None).unwrap();
        service
            .register_panel(request(&issued.code, PANEL_UUID))
            .await
            .unwrap();
        (service, file)
    }

    #[tokio::test]
    async fn handshake_reports_the_daemon_and_both_versions() {
        let (service, _file) = paired_service().await;

        let response = service
            .handshake(handshake_as(Access::Full))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.daemon_uuid, "daemon-uuid");
        assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
        assert_eq!(response.daemon_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(response.protocol_version, crate::grpc::PROTOCOL_VERSION);
    }

    #[tokio::test]
    async fn handshake_with_full_access_records_when_the_panel_was_seen() {
        let (service, _file) = paired_service().await;
        assert_eq!(last_seen(&service), None);

        service.handshake(handshake_as(Access::Full)).await.unwrap();

        assert!(last_seen(&service).is_some());
    }

    #[tokio::test]
    async fn handshake_in_limited_mode_answers_but_records_nothing() {
        let (service, _file) = paired_service().await;

        let response = service
            .handshake(handshake_as(Access::Limited))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.daemon_uuid, "daemon-uuid");
        assert_eq!(last_seen(&service), None);
    }

    #[tokio::test]
    async fn handshake_without_an_authenticated_panel_is_refused() {
        let (service, _file) = service();

        let status = service
            .handshake(Request::new(pb::HandshakeRequest {}))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }

    fn detailed_health_as(access: Access) -> Request<pb::DetailedHealthRequest> {
        let mut request = Request::new(pb::DetailedHealthRequest {});
        request.extensions_mut().insert(AuthenticatedPanel {
            panel_id: PANEL_UUID.to_string(),
            access,
        });
        request
    }

    #[tokio::test]
    async fn detailed_health_reports_the_host_figures() {
        let (service, _file) = service();

        let response = service
            .detailed_health(detailed_health_as(Access::Full))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.cpu_usage_percent, 12.5);
        assert_eq!(response.ram_used_bytes, 3 * 1024 * 1024 * 1024);
        assert_eq!(response.ram_total_bytes, 8 * 1024 * 1024 * 1024);
        assert_eq!(response.running_processes, 42);
    }

    #[tokio::test]
    async fn detailed_health_carries_the_daemon_uuid_and_the_public_health() {
        let (service, _file) = service();

        let response = service
            .detailed_health(detailed_health_as(Access::Full))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.daemon_uuid, "daemon-uuid");
        let public = response.public_health_check.expect("nested public health");
        assert_eq!(public.status, pb::Status::Ok as i32);
        assert_eq!(public.error_code, pb::ErrorCode::ErrorNone as i32);
        assert_eq!(public.protocol_version, crate::grpc::PROTOCOL_VERSION);
        assert!(public.uptime >= 0);
    }

    #[tokio::test]
    async fn detailed_health_saturates_figures_the_wire_cannot_hold() {
        let (service, _file) = service_reporting(HostHealth {
            ram_used_bytes: u64::MAX,
            ram_total_bytes: u64::MAX,
            processes: usize::MAX,
            ..HostHealth::EXAMPLE
        });

        let response = service
            .detailed_health(detailed_health_as(Access::Full))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.ram_used_bytes, i64::MAX);
        assert_eq!(response.ram_total_bytes, i64::MAX);
        assert_eq!(response.running_processes, i32::MAX);
    }

    #[tokio::test]
    async fn detailed_health_in_limited_mode_is_refused() {
        let (service, _file) = service();

        let status = service
            .detailed_health(detailed_health_as(Access::Limited))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn detailed_health_without_an_authenticated_panel_is_refused() {
        let (service, _file) = service();

        let status = service
            .detailed_health(Request::new(pb::DetailedHealthRequest {}))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}
