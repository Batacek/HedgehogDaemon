//! End-to-end tests: a whole daemon assembled as `main` assembles it, called over gRPC the
//! way a panel calls it.
//!
//! The unit tests next to the code check the pieces. These check that the pieces fit: a code
//! printed to the operator turns into a token, the token opens the calls it should and no
//! others, and every way of getting it wrong is turned away the way the protocol promises.
//! The database is in memory and the server listens on a free loopback port, so the tests
//! need nothing from the machine and can run side by side.

// `tonic::Status` is large, and the helpers hand it back exactly as the client returns it.
#![allow(clippy::result_large_err)]

use std::path::PathBuf;
use std::time::Duration;

use tonic::transport::{Channel, Server};
use tonic::{Code, Request};

use crate::auth::AuthLayer;
use crate::grpc::hedgehog::v1 as pb;
use crate::grpc::hedgehog::v1::daemon_service_client::DaemonServiceClient;
use crate::grpc::hedgehog::v1::daemon_service_server::DaemonServiceServer;
use crate::grpc::service::MyDaemonService;
use crate::grpc::{DAEMON_VERSION, PROTOCOL_VERSION};
use crate::health::HealthMonitor;
use crate::pairing;
use crate::storage::db::Database;

const PANEL: &str = "4c9b1e52-0a6d-4f55-9a53-3b7c1d0f9e11";
const OTHER_PANEL: &str = "9e2f7d10-5b3a-4c68-8d14-2a6e0c7b5f33";

/// Wrong codes the daemon tolerates against one code. The number is part of what the
/// operator is told, so the tests state it instead of reading it from the code.
const WRONG_CODES_BEFORE_DISCARD: usize = 5;

/// A running daemon and a client connected to it.
struct Daemon {
    db: Database,
    uuid: String,
    /// The code the daemon issued at startup, as an operator would read it.
    code: String,
    code_file: PathBuf,
    dir: PathBuf,
    client: DaemonServiceClient<Channel>,
    server: tokio::task::JoinHandle<()>,
}

impl Daemon {
    async fn start() -> Self {
        let db = Database::open_in_memory().unwrap();
        let uuid = db.load_or_create_daemon_uuid().unwrap();

        let dir = std::env::temp_dir().join(format!("hedgehog-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let code_file = dir.join("pairing-code");
        let code = pairing::issue(&db, &code_file).unwrap().code;

        // The real sampler, so DetailedHealth answers with real figures.
        let health = HealthMonitor::start(Duration::from_secs(1)).await.unwrap();
        let service = MyDaemonService::new(db.clone(), uuid.clone(), code_file.clone(), health);

        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let layer = AuthLayer::new(db.clone());
        let server = tokio::spawn(async move {
            Server::builder()
                .layer(layer)
                .add_service(DaemonServiceServer::new(service))
                .serve(addr)
                .await
                .unwrap();
        });

        let client = loop {
            match DaemonServiceClient::connect(format!("http://{addr}")).await {
                Ok(client) => break client,
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };

        Self {
            db,
            uuid,
            code,
            code_file,
            dir,
            client,
            server,
        }
    }

    /// Issues a new code, as `hedgehog-daemon pair` does.
    fn new_code(&self) -> String {
        pairing::issue(&self.db, &self.code_file).unwrap().code
    }

    async fn register(&mut self, code: &str, panel: &str) -> pb::RegisterPanelResponse {
        self.try_register(code, panel).await.unwrap().into_inner()
    }

    async fn try_register(
        &mut self,
        code: &str,
        panel: &str,
    ) -> Result<tonic::Response<pb::RegisterPanelResponse>, tonic::Status> {
        self.client
            .register_panel(pb::RegisterPanelRequest {
                one_time_code: code.to_string(),
                panel_uuid: panel.to_string(),
                panel_display_name: "Test panel".to_string(),
            })
            .await
    }

    /// Pairs with the code issued at startup and returns the token.
    async fn pair(&mut self, panel: &str) -> String {
        let code = self.code.clone();
        let response = self.register(&code, panel).await;
        assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
        assert!(!response.token.is_empty());
        response.token
    }

    async fn handshake(
        &mut self,
        panel: &str,
        token: &str,
    ) -> Result<pb::HandshakeResponse, tonic::Status> {
        self.client
            .handshake(authenticated(
                pb::HandshakeRequest {},
                Some(panel),
                Some(token),
            ))
            .await
            .map(tonic::Response::into_inner)
    }

    async fn health(
        &mut self,
        panel: &str,
        token: &str,
    ) -> Result<pb::DetailedHealthResponse, tonic::Status> {
        self.client
            .detailed_health(authenticated(
                pb::DetailedHealthRequest {},
                Some(panel),
                Some(token),
            ))
            .await
            .map(tonic::Response::into_inner)
    }

    fn last_seen(&self, panel: &str) -> Option<String> {
        self.db
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT last_seen_at FROM trusted_panels WHERE id = ?1",
                    [panel],
                    |row| row.get(0),
                )
            })
            .unwrap()
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.server.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A request carrying whatever credentials the test wants to show.
fn authenticated<T>(message: T, panel: Option<&str>, token: Option<&str>) -> Request<T> {
    let mut request = Request::new(message);
    if let Some(token) = token {
        request
            .metadata_mut()
            .insert("authorization", format!("Bearer {token}").parse().unwrap());
    }
    if let Some(panel) = panel {
        request
            .metadata_mut()
            .insert("x-panel-uuid", panel.parse().unwrap());
    }
    request
}

// ---------- the whole chain ----------

#[tokio::test]
async fn a_code_becomes_a_token_that_opens_handshake_and_health() {
    let mut daemon = Daemon::start().await;

    // The code is typed the way an operator might: lower case and without the dash.
    let typed = daemon.code.replace('-', "").to_lowercase();
    let registered = daemon.register(&typed, PANEL).await;
    assert_eq!(registered.error_code, pb::ErrorCode::ErrorNone as i32);
    assert_eq!(registered.daemon_uuid, daemon.uuid);
    assert!(!registered.token.is_empty());
    assert!(
        !daemon.code_file.exists(),
        "a spent code must leave the code file"
    );

    let handshake = daemon.handshake(PANEL, &registered.token).await.unwrap();
    assert_eq!(handshake.daemon_uuid, daemon.uuid);
    assert_eq!(handshake.error_code, pb::ErrorCode::ErrorNone as i32);
    assert_eq!(handshake.daemon_version, DAEMON_VERSION);
    assert_eq!(handshake.protocol_version, PROTOCOL_VERSION);
    assert!(daemon.last_seen(PANEL).is_some());

    let health = daemon.health(PANEL, &registered.token).await.unwrap();
    assert_eq!(health.daemon_uuid, daemon.uuid);
    assert!((0.0..=100.0).contains(&health.cpu_usage_percent));
    assert!(health.ram_total_bytes > 0);
    assert!(health.ram_used_bytes <= health.ram_total_bytes);
    assert!(health.running_processes > 0);
    let public = health.public_health_check.unwrap();
    assert_eq!(public.protocol_version, PROTOCOL_VERSION);
    assert!(public.uptime >= 0);
}

#[tokio::test]
async fn the_public_check_needs_no_credentials_before_or_after_pairing() {
    let mut daemon = Daemon::start().await;

    let before = daemon
        .client
        .public_health_check(pb::PublicHealthCheckRequest {})
        .await
        .unwrap()
        .into_inner();
    daemon.pair(PANEL).await;
    let after = daemon
        .client
        .public_health_check(pb::PublicHealthCheckRequest {})
        .await
        .unwrap()
        .into_inner();

    for answer in [before, after] {
        assert_eq!(answer.status, pb::Status::Ok as i32);
        assert_eq!(answer.protocol_version, PROTOCOL_VERSION);
    }
}

#[tokio::test]
async fn several_panels_can_be_paired_each_with_its_own_token() {
    let mut daemon = Daemon::start().await;
    let first = daemon.pair(PANEL).await;
    let second_code = daemon.new_code();
    let second = daemon.register(&second_code, OTHER_PANEL).await.token;

    assert_ne!(first, second);
    assert!(daemon.health(PANEL, &first).await.is_ok());
    assert!(daemon.health(OTHER_PANEL, &second).await.is_ok());
}

// ---------- codes ----------

#[tokio::test]
async fn a_code_works_once() {
    let mut daemon = Daemon::start().await;
    let code = daemon.code.clone();
    let token = daemon.register(&code, PANEL).await.token;

    let again = daemon.register(&code, OTHER_PANEL).await;

    assert_eq!(
        again.error_code,
        pb::ErrorCode::ErrorInvalidOneTimeCode as i32
    );
    // Nothing about the daemon is revealed to a caller without a valid code.
    assert!(again.token.is_empty());
    assert!(again.daemon_uuid.is_empty());
    assert!(daemon.health(PANEL, &token).await.is_ok());
}

#[tokio::test]
async fn an_expired_code_is_refused() {
    let mut daemon = Daemon::start().await;
    daemon
        .db
        .with_connection(|conn| {
            conn.execute(
                "UPDATE one_time_codes SET expires_at = datetime('now', '-1 minutes')",
                [],
            )
        })
        .unwrap();

    let code = daemon.code.clone();
    let response = daemon.register(&code, PANEL).await;

    assert_eq!(
        response.error_code,
        pb::ErrorCode::ErrorInvalidOneTimeCode as i32
    );
    assert!(response.token.is_empty());
}

#[tokio::test]
async fn a_new_code_replaces_the_old_one() {
    let mut daemon = Daemon::start().await;
    let old = daemon.code.clone();
    let new = daemon.new_code();

    let refused = daemon.register(&old, PANEL).await;
    let accepted = daemon.register(&new, PANEL).await;

    assert_eq!(
        refused.error_code,
        pb::ErrorCode::ErrorInvalidOneTimeCode as i32
    );
    assert_eq!(accepted.error_code, pb::ErrorCode::ErrorNone as i32);
}

#[tokio::test]
async fn a_wrong_code_is_refused_and_the_right_one_still_works_below_the_limit() {
    let mut daemon = Daemon::start().await;

    for _ in 0..WRONG_CODES_BEFORE_DISCARD - 1 {
        let response = daemon.register("WRONG-CODE", PANEL).await;
        assert_eq!(
            response.error_code,
            pb::ErrorCode::ErrorInvalidOneTimeCode as i32
        );
    }

    let code = daemon.code.clone();
    let response = daemon.register(&code, PANEL).await;
    assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
}

#[tokio::test]
async fn too_many_wrong_codes_discard_the_current_code() {
    let mut daemon = Daemon::start().await;
    let code = daemon.code.clone();

    for _ in 0..WRONG_CODES_BEFORE_DISCARD {
        daemon.register("WRONG-CODE", PANEL).await;
    }

    // Even the right code no longer works, and its file is gone.
    let response = daemon.register(&code, PANEL).await;
    assert_eq!(
        response.error_code,
        pb::ErrorCode::ErrorInvalidOneTimeCode as i32
    );
    assert!(!daemon.code_file.exists());

    // A new code, as `hedgehog-daemon pair` issues it, starts over.
    let fresh = daemon.new_code();
    let response = daemon.register(&fresh, PANEL).await;
    assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
}

#[tokio::test]
async fn a_malformed_registration_is_a_bad_request_and_does_not_count_against_the_code() {
    let mut daemon = Daemon::start().await;
    let code = daemon.code.clone();

    let cases = [
        ("", PANEL),
        (code.as_str(), "not-a-uuid"),
        (code.as_str(), "00000000-0000-0000-0000-000000000000"),
    ];
    for _ in 0..WRONG_CODES_BEFORE_DISCARD {
        for (code, panel) in cases {
            let status = daemon.try_register(code, panel).await.unwrap_err();
            assert_eq!(status.code(), Code::InvalidArgument, "accepted {panel:?}");
        }
    }

    let response = daemon.register(&code, PANEL).await;
    assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
}

// ---------- tokens ----------

#[tokio::test]
async fn a_token_the_daemon_never_issued_is_unauthenticated() {
    let mut daemon = Daemon::start().await;
    let real = daemon.pair(PANEL).await;

    for token in ["forged", "", &format!("{real}x"), &real.to_uppercase()] {
        if token == real {
            continue;
        }
        let handshake = daemon.handshake(PANEL, token).await.unwrap_err();
        assert_eq!(
            handshake.code(),
            Code::Unauthenticated,
            "accepted {token:?}"
        );
        let health = daemon.health(PANEL, token).await.unwrap_err();
        assert_eq!(health.code(), Code::Unauthenticated, "accepted {token:?}");
    }
}

#[tokio::test]
async fn missing_or_malformed_credentials_are_unauthenticated() {
    let mut daemon = Daemon::start().await;
    let token = daemon.pair(PANEL).await;

    let cases = [
        (None, None),
        (None, Some(token.as_str())),
        (Some(PANEL), None),
        (Some("not-a-uuid"), Some(token.as_str())),
    ];
    for (panel, bearer) in cases {
        let request = authenticated(pb::HandshakeRequest {}, panel, bearer);
        let status = daemon.client.handshake(request).await.unwrap_err();
        assert_eq!(
            status.code(),
            Code::Unauthenticated,
            "accepted panel {panel:?} with token {bearer:?}"
        );
    }
}

#[tokio::test]
async fn the_token_must_be_sent_as_a_bearer_credential() {
    let mut daemon = Daemon::start().await;
    let token = daemon.pair(PANEL).await;

    let mut request = Request::new(pb::HandshakeRequest {});
    request
        .metadata_mut()
        .insert("authorization", format!("Basic {token}").parse().unwrap());
    request
        .metadata_mut()
        .insert("x-panel-uuid", PANEL.parse().unwrap());

    let status = daemon.client.handshake(request).await.unwrap_err();

    assert_eq!(status.code(), Code::Unauthenticated);
}

#[tokio::test]
async fn pairing_the_same_panel_again_retires_its_old_token() {
    let mut daemon = Daemon::start().await;
    let old = daemon.pair(PANEL).await;
    let code = daemon.new_code();

    let new = daemon.register(&code, PANEL).await.token;

    assert_eq!(
        daemon.handshake(PANEL, &old).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    assert!(daemon.handshake(PANEL, &new).await.is_ok());
    assert!(daemon.health(PANEL, &new).await.is_ok());
}

// ---------- restricted mode ----------

#[tokio::test]
async fn a_valid_token_under_another_panel_uuid_may_only_handshake() {
    let mut daemon = Daemon::start().await;
    let token = daemon.pair(PANEL).await;

    // What a panel reinstalled against the same database looks like: the token is still
    // good, but the identity it presents is new.
    let handshake = daemon.handshake(OTHER_PANEL, &token).await.unwrap();
    assert_eq!(handshake.daemon_uuid, daemon.uuid);

    let health = daemon.health(OTHER_PANEL, &token).await.unwrap_err();
    assert_eq!(health.code(), Code::PermissionDenied);

    let start = daemon
        .client
        .start_server(authenticated(
            pb::StartServerRequest::default(),
            Some(OTHER_PANEL),
            Some(&token),
        ))
        .await
        .unwrap_err();
    assert_eq!(start.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn limited_mode_does_not_count_as_hearing_from_the_panel() {
    let mut daemon = Daemon::start().await;
    let token = daemon.pair(PANEL).await;
    assert_eq!(daemon.last_seen(PANEL), None);

    daemon.handshake(OTHER_PANEL, &token).await.unwrap();
    assert_eq!(daemon.last_seen(PANEL), None);

    daemon.handshake(PANEL, &token).await.unwrap();
    assert!(daemon.last_seen(PANEL).is_some());
}

#[tokio::test]
async fn pairing_again_under_the_new_identity_restores_full_access() {
    let mut daemon = Daemon::start().await;
    let old = daemon.pair(PANEL).await;
    assert_eq!(
        daemon.health(OTHER_PANEL, &old).await.unwrap_err().code(),
        Code::PermissionDenied
    );

    let code = daemon.new_code();
    let token = daemon.register(&code, OTHER_PANEL).await.token;

    assert!(daemon.health(OTHER_PANEL, &token).await.is_ok());
    // The first identity is a separate panel and keeps its own token.
    assert!(daemon.health(PANEL, &old).await.is_ok());
}

// ---------- what is not there yet ----------

#[tokio::test]
async fn calls_that_are_not_implemented_say_so_to_a_paired_panel_and_ask_others_to_authenticate() {
    let mut daemon = Daemon::start().await;
    let token = daemon.pair(PANEL).await;

    let paired = daemon
        .client
        .start_server(authenticated(
            pb::StartServerRequest::default(),
            Some(PANEL),
            Some(&token),
        ))
        .await
        .unwrap_err();
    assert_eq!(paired.code(), Code::Unimplemented);

    let stranger = daemon
        .client
        .start_server(pb::StartServerRequest::default())
        .await
        .unwrap_err();
    assert_eq!(stranger.code(), Code::Unauthenticated);
}
