use std::path::PathBuf;
use std::time::Instant;

use tonic::{Request, Response, Status};

use crate::grpc::hedgehog::v1 as pb;
use crate::grpc::hedgehog::v1::daemon_service_server::DaemonService;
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
}

impl MyDaemonService {
    pub fn new(db: Database, daemon_uuid: String, code_file: PathBuf) -> Self {
        Self {
            started_at: Instant::now(),
            db,
            daemon_uuid,
            code_file,
        }
    }

    /// Seconds elapsed since the daemon started.
    fn uptime_seconds(&self) -> i64 {
        self.started_at.elapsed().as_secs() as i64
    }
}

#[tonic::async_trait]
impl DaemonService for MyDaemonService {
    async fn public_health_check(
        &self,
        _request: Request<pb::PublicHealthCheckRequest>,
    ) -> Result<Response<pb::PublicHealthCheckResponse>, Status> {
        let response = pb::PublicHealthCheckResponse {
            status: pb::Status::Ok as i32,
            error_code: pb::ErrorCode::ErrorNone as i32,
            uptime: self.uptime_seconds(),
            protocol_version: crate::grpc::PROTOCOL_VERSION.to_string(),
        };
        Ok(Response::new(response))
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
        _request: Request<pb::HandshakeRequest>,
    ) -> Result<Response<pb::HandshakeResponse>, Status> {
        Err(Status::unimplemented("Handshake is not implemented yet"))
    }

    async fn detailed_health(
        &self,
        _request: Request<pb::DetailedHealthRequest>,
    ) -> Result<Response<pb::DetailedHealthResponse>, Status> {
        Err(Status::unimplemented("DetailedHealth is not implemented yet"))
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
        Err(Status::unimplemented("GetServerStatus is not implemented yet"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const PANEL_UUID: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";

    fn service() -> (MyDaemonService, PathBuf) {
        let db = Database::open(Path::new(":memory:")).unwrap();
        let file = std::env::temp_dir().join(format!("hedgehog-service-{}", uuid::Uuid::new_v4()));
        let service = MyDaemonService::new(db, "daemon-uuid".to_string(), file.clone());
        (service, file)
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
        let issued = pairing::issue(&service.db, &file).unwrap();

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
        pairing::issue(&service.db, &file).unwrap();

        let response = service
            .register_panel(request("WRNG-CODE", PANEL_UUID))
            .await
            .unwrap()
            .into_inner();

        assert_eq!(response.error_code, pb::ErrorCode::ErrorInvalidOneTimeCode as i32);
        assert!(response.token.is_empty());
        assert!(response.daemon_uuid.is_empty());
        let _ = std::fs::remove_file(&file);
    }

    #[tokio::test]
    async fn register_panel_with_a_malformed_request_is_invalid_argument() {
        let (service, file) = service();
        pairing::issue(&service.db, &file).unwrap();

        let status = service
            .register_panel(request("ABCD-EFGH", "not-a-uuid"))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::InvalidArgument);
        // A malformed request is not a guess and leaves the code's allowance alone.
        let failed: i64 = service
            .db
            .with_connection(|c| c.query_row("SELECT failed_attempts FROM one_time_codes", [], |r| r.get(0)))
            .unwrap();
        assert_eq!(failed, 0);
        let _ = std::fs::remove_file(&file);
    }
}
