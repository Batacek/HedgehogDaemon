//! Authentication and authorization of gRPC calls.
//!
//! Every call goes through [`AuthLayer`] before it reaches a service. Calls that
//! need a panel must carry `authorization: Bearer <token>` and `x-panel-uuid`.
//!
//! A token that matches the panel it was issued to gets full access. A valid token
//! presented under a different panel UUID means the panel lost its identity, for
//! example after being reinstalled against the same database. That panel is in
//! limited mode: it may only confirm who it is talking to, and gets full access
//! back only by pairing again with a new one-time code.
//!
//! Access is decided by method path, and anything not listed below needs full
//! access. A new RPC is therefore closed to limited mode until it is added here.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use tonic::Status;
use tonic::body::BoxBody;
use tonic::codegen::http;
use tower::{Layer, Service};
use uuid::Uuid;

use crate::pairing;
use crate::storage::db::Database;

/// What a call needs before it may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Required {
    /// Nothing: the call is open to anyone who can reach the daemon.
    Nothing,
    /// A valid token, even one presented by a panel in limited mode.
    LimitedAccess,
    /// A valid token presented by the panel it was issued to.
    FullAccess,
}

/// How far a panel is trusted on this call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Full,
    /// The token is valid but was issued to a different panel UUID.
    Limited,
}

/// The panel behind an authenticated call. Added to the request's extensions,
/// so services can read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedPanel {
    /// The panel the token was issued to, as stored in `trusted_panels`.
    pub panel_id: String,
    pub access: Access,
}

/// The access each method needs. Everything else needs full access.
fn required_for(path: &str) -> Required {
    match path {
        "/hedgehog.v1.DaemonService/PublicHealthCheck" => Required::Nothing,
        // The one-time code in the request is the credential.
        "/hedgehog.v1.DaemonService/RegisterPanel" => Required::Nothing,
        // Limited mode allows nothing beyond confirming identity and protocol
        // version. Even read-only calls such as health or service status stay
        // closed, so a stolen token cannot be used to watch the machine.
        "/hedgehog.v1.DaemonService/Handshake" => Required::LimitedAccess,
        _ => Required::FullAccess,
    }
}

/// Decides whether a call to `path` with these headers may run.
///
/// `Ok(None)` means the call needs no panel; `Ok(Some(_))` names the panel it runs for.
// `Status` is large, but it is what tonic hands back on every path; boxing it here
// would only be undone by the caller.
#[allow(clippy::result_large_err)]
pub fn authorize(
    db: &Database,
    path: &str,
    headers: &http::HeaderMap,
) -> Result<Option<AuthenticatedPanel>, Status> {
    let required = required_for(path);
    if required == Required::Nothing {
        return Ok(None);
    }

    let token = bearer_token(headers)
        .ok_or_else(|| Status::unauthenticated("missing or malformed authorization header"))?;
    let presented_uuid = headers
        .get("x-panel-uuid")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| Uuid::parse_str(value.trim()).ok())
        .ok_or_else(|| Status::unauthenticated("missing or malformed x-panel-uuid header"))?
        .to_string();

    let panel_id = db
        .find_trusted_panel_by_token_hash(&pairing::hash_token(token))
        .map_err(|e| {
            tracing::error!("Failed to look up a panel token: {}", e);
            Status::internal("authentication failed on the daemon")
        })?
        .ok_or_else(|| {
            tracing::warn!("Call to {} with an unknown token", path);
            Status::unauthenticated("unknown token")
        })?;

    let access = if panel_id == presented_uuid {
        Access::Full
    } else {
        Access::Limited
    };

    if access == Access::Limited && required == Required::FullAccess {
        tracing::warn!(
            "Panel {} called {} in limited mode as {}; refused",
            panel_id,
            path,
            presented_uuid
        );
        return Err(Status::permission_denied(
            "this panel's identity does not match its token; pair again to regain full access",
        ));
    }

    Ok(Some(AuthenticatedPanel { panel_id, access }))
}

/// The token from `authorization: Bearer <token>`. The scheme is case-insensitive.
fn bearer_token(headers: &http::HeaderMap) -> Option<&str> {
    let value = headers.get(http::header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

/// Tower layer that runs [`authorize`] in front of every gRPC service.
#[derive(Clone, Debug)]
pub struct AuthLayer {
    db: Database,
}

impl AuthLayer {
    pub fn new(db: Database) -> Self {
        Self { db }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthService {
            inner,
            db: self.db.clone(),
        }
    }
}

/// The service [`AuthLayer`] wraps around the server's routes.
#[derive(Clone, Debug)]
pub struct AuthService<S> {
    inner: S,
    db: Database,
}

impl<S, B> Service<http::Request<B>> for AuthService<S>
where
    S: Service<http::Request<B>, Response = http::Response<BoxBody>>,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        match authorize(&self.db, request.uri().path(), request.headers()) {
            Ok(panel) => {
                if let Some(panel) = panel {
                    request.extensions_mut().insert(panel);
                }
                Box::pin(self.inner.call(request))
            }
            Err(status) => Box::pin(async move { Ok(status.to_http()) }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::storage::db::NewTrustedPanel;

    const PANEL: &str = "6f9619ff-8b86-d011-b42d-00c04fc964ff";
    const OTHER_PANEL: &str = "0b0e5c9a-3c1f-4a55-9d0e-2f6a1c7d8e90";
    const TOKEN: &str = "a-valid-token";

    const HANDSHAKE: &str = "/hedgehog.v1.DaemonService/Handshake";
    const DETAILED_HEALTH: &str = "/hedgehog.v1.DaemonService/DetailedHealth";

    fn db_with_trusted_panel() -> Database {
        let db = Database::open(Path::new(":memory:")).unwrap();
        db.replace_pairing_code("code", 15).unwrap();
        db.redeem_pairing_code(
            "code",
            &NewTrustedPanel {
                id: PANEL.to_string(),
                display_name: "Panel".to_string(),
                token_hash: pairing::hash_token(TOKEN),
            },
            5,
        )
        .unwrap();
        db
    }

    fn headers(authorization: Option<&str>, panel_uuid: Option<&str>) -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        if let Some(value) = authorization {
            headers.insert(http::header::AUTHORIZATION, value.parse().unwrap());
        }
        if let Some(value) = panel_uuid {
            headers.insert("x-panel-uuid", value.parse().unwrap());
        }
        headers
    }

    fn code(result: Result<Option<AuthenticatedPanel>, Status>) -> tonic::Code {
        result.unwrap_err().code()
    }

    #[test]
    fn public_calls_need_no_headers() {
        let db = db_with_trusted_panel();
        for path in [
            "/hedgehog.v1.DaemonService/PublicHealthCheck",
            "/hedgehog.v1.DaemonService/RegisterPanel",
        ] {
            assert_eq!(authorize(&db, path, &headers(None, None)).unwrap(), None);
        }
    }

    #[test]
    fn the_panel_the_token_was_issued_to_gets_full_access() {
        let db = db_with_trusted_panel();
        let bearer = format!("Bearer {TOKEN}");

        let panel = authorize(&db, DETAILED_HEALTH, &headers(Some(&bearer), Some(PANEL)))
            .unwrap()
            .unwrap();

        assert_eq!(panel.panel_id, PANEL);
        assert_eq!(panel.access, Access::Full);
    }

    #[test]
    fn the_panel_uuid_may_be_sent_in_upper_case() {
        let db = db_with_trusted_panel();
        let bearer = format!("bearer {TOKEN}");

        let panel = authorize(
            &db,
            DETAILED_HEALTH,
            &headers(Some(&bearer), Some(&PANEL.to_uppercase())),
        )
        .unwrap()
        .unwrap();

        assert_eq!(panel.access, Access::Full);
    }

    #[test]
    fn missing_or_malformed_credentials_are_unauthenticated() {
        let db = db_with_trusted_panel();
        let bearer = format!("Bearer {TOKEN}");
        let cases = [
            headers(None, Some(PANEL)),
            headers(Some(TOKEN), Some(PANEL)),
            headers(Some("Basic dXNlcjpwYXNz"), Some(PANEL)),
            headers(Some("Bearer "), Some(PANEL)),
            headers(Some(&bearer), None),
            headers(Some(&bearer), Some("not-a-uuid")),
        ];
        for case in cases {
            assert_eq!(
                code(authorize(&db, HANDSHAKE, &case)),
                tonic::Code::Unauthenticated,
                "accepted {case:?}"
            );
        }
    }

    #[test]
    fn an_unknown_token_is_unauthenticated() {
        let db = db_with_trusted_panel();

        let result = authorize(&db, HANDSHAKE, &headers(Some("Bearer forged"), Some(PANEL)));

        assert_eq!(code(result), tonic::Code::Unauthenticated);
    }

    #[test]
    fn a_token_under_another_panel_uuid_may_only_handshake() {
        let db = db_with_trusted_panel();
        let bearer = format!("Bearer {TOKEN}");
        let limited = headers(Some(&bearer), Some(OTHER_PANEL));

        let handshake = authorize(&db, HANDSHAKE, &limited).unwrap().unwrap();
        assert_eq!(handshake.access, Access::Limited);
        assert_eq!(handshake.panel_id, PANEL);

        for path in [
            DETAILED_HEALTH,
            "/hedgehog.v1.DaemonService/GetServerStatus",
            "/hedgehog.v1.DaemonService/StartServer",
            "/hedgehog.v1.DaemonService/StopServer",
        ] {
            assert_eq!(
                code(authorize(&db, path, &limited)),
                tonic::Code::PermissionDenied,
                "limited mode reached {path}"
            );
        }
    }

    #[test]
    fn methods_not_listed_need_full_access() {
        let db = db_with_trusted_panel();
        let path = "/hedgehog.v1.DaemonService/SomethingAddedLater";

        assert_eq!(
            code(authorize(&db, path, &headers(None, None))),
            tonic::Code::Unauthenticated
        );
        let bearer = format!("Bearer {TOKEN}");
        assert_eq!(
            code(authorize(
                &db,
                path,
                &headers(Some(&bearer), Some(OTHER_PANEL))
            )),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn pairing_again_retires_the_old_token() {
        let db = db_with_trusted_panel();
        db.replace_pairing_code("second", 15).unwrap();
        db.redeem_pairing_code(
            "second",
            &NewTrustedPanel {
                id: PANEL.to_string(),
                display_name: "Panel".to_string(),
                token_hash: pairing::hash_token("new-token"),
            },
            5,
        )
        .unwrap();

        let old = format!("Bearer {TOKEN}");
        assert_eq!(
            code(authorize(&db, HANDSHAKE, &headers(Some(&old), Some(PANEL)))),
            tonic::Code::Unauthenticated
        );
        let new = headers(Some("Bearer new-token"), Some(PANEL));
        assert_eq!(
            authorize(&db, HANDSHAKE, &new).unwrap().unwrap().access,
            Access::Full
        );
    }

    /// Runs the real server with the layer on a free port and calls it over gRPC,
    /// so the wiring is tested and not only `authorize`.
    #[tokio::test]
    async fn the_layer_guards_a_running_server() {
        use crate::grpc::hedgehog::v1 as pb;
        use crate::grpc::hedgehog::v1::daemon_service_client::DaemonServiceClient;
        use crate::grpc::hedgehog::v1::daemon_service_server::DaemonServiceServer;
        use crate::grpc::service::MyDaemonService;
        use crate::health::{HealthMonitor, HostHealth};

        let db = db_with_trusted_panel();
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let service = MyDaemonService::new(
            db.clone(),
            "daemon-uuid".to_string(),
            "unused".into(),
            HealthMonitor::fixed(HostHealth::EXAMPLE),
        );
        tokio::spawn(
            tonic::transport::Server::builder()
                .layer(AuthLayer::new(db))
                .add_service(DaemonServiceServer::new(service))
                .serve(addr),
        );

        let mut client = loop {
            match DaemonServiceClient::connect(format!("http://{addr}")).await {
                Ok(client) => break client,
                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(20)).await,
            }
        };

        let call = |panel_uuid: &str, token: &str| {
            let mut request = tonic::Request::new(pb::DetailedHealthRequest {});
            request
                .metadata_mut()
                .insert("authorization", format!("Bearer {token}").parse().unwrap());
            request
                .metadata_mut()
                .insert("x-panel-uuid", panel_uuid.parse().unwrap());
            request
        };

        // Public: answered without credentials.
        assert!(
            client
                .public_health_check(pb::PublicHealthCheckRequest {})
                .await
                .is_ok()
        );

        // No credentials, limited mode, full access.
        let unauthenticated = client
            .detailed_health(pb::DetailedHealthRequest {})
            .await
            .unwrap_err();
        assert_eq!(unauthenticated.code(), tonic::Code::Unauthenticated);
        let limited = client
            .detailed_health(call(OTHER_PANEL, TOKEN))
            .await
            .unwrap_err();
        assert_eq!(limited.code(), tonic::Code::PermissionDenied);
        // Full access reaches the service and gets the host's figures.
        let full = client
            .detailed_health(call(PANEL, TOKEN))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(full.daemon_uuid, "daemon-uuid");
        assert_eq!(
            full.cpu_usage_percent,
            HostHealth::EXAMPLE.cpu_usage_percent
        );
        assert_eq!(full.running_processes, 42);
    }
}
