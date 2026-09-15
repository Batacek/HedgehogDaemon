use std::time::Instant;

use tonic::{Request, Response, Status};

use crate::grpc::hedgehog::v1 as pb;
use crate::grpc::hedgehog::v1::daemon_service_server::DaemonService;
use crate::storage::db::Database;

/// gRPC service implementation for the Hedgehog Daemon.
#[derive(Clone, Debug)]
pub struct MyDaemonService {
    /// Process start time, used to compute uptime.
    started_at: Instant,
    /// Shared handle to the daemon's SQLite database.
    #[allow(dead_code)]
    db: Database,
    /// This daemon's stable identity, read from the database at startup.
    #[allow(dead_code)]
    daemon_uuid: String,
}

impl MyDaemonService {
    pub fn new(db: Database, daemon_uuid: String) -> Self {
        Self {
            started_at: Instant::now(),
            db,
            daemon_uuid,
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
        _request: Request<pb::RegisterPanelRequest>,
    ) -> Result<Response<pb::RegisterPanelResponse>, Status> {
        Err(Status::unimplemented("RegisterPanel is not implemented yet"))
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
