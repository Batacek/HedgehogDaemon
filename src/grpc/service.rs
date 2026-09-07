use std::time::Instant;

use tonic::{Request, Response, Status};

use crate::grpc::hedgehog::v1 as pb;
use crate::grpc::hedgehog::v1::daemon_service_server::DaemonService;

/// gRPC service implementation for the Hedgehog Daemon.
#[derive(Clone, Debug)]
pub struct MyDaemonService {
    /// Process start time, used to compute uptime.
    started_at: Instant,
}

impl MyDaemonService {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
        }
    }

    /// Seconds elapsed since the daemon started.
    fn uptime_seconds(&self) -> i64 {
        self.started_at.elapsed().as_secs() as i64
    }
}

impl Default for MyDaemonService {
    fn default() -> Self {
        Self::new()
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
