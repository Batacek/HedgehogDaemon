//! End-to-end tests: a whole daemon assembled as `main` assembles it, called over gRPC the
//! way a panel calls it.
//!
//! The unit tests next to the code check the pieces. These check that the pieces fit: a code
//! printed to the operator turns into a token, the token opens the calls it should and no
//! others, and every way of getting it wrong is turned away the way the protocol promises.
//! The database is in memory and the server listens on a free loopback port, so the tests
//! need nothing from the machine and can run side by side.
//!
//! The daemon serves TLS with a generated certificate, as it does by default, and the client
//! pins its key the way a panel does. Codes carry the key check, so pairing goes through the
//! same steps as in the field.

// `tonic::Status` is large, and the helpers hand it back exactly as the client returns it.
#![allow(clippy::result_large_err)]

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, NamedGroup, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Request};
use tonic_reflection::pb::{v1 as reflection, v1alpha as reflection_v1alpha};

use crate::grpc::hedgehog::v1 as pb;
use crate::grpc::hedgehog::v1::daemon_service_client::DaemonServiceClient;
use crate::grpc::service::MyDaemonService;
use crate::grpc::{self, DAEMON_VERSION, PROTOCOL_VERSION};
use crate::health::HealthMonitor;
use crate::pairing;
use crate::storage::db::Database;
use crate::tls::{self, TlsMode};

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
    /// The connection under `client`, for calling services other than the daemon's own.
    channel: Channel,
    server: tokio::task::JoinHandle<()>,
    addr: std::net::SocketAddr,
    /// The daemon's key, as a panel pins it; `None` without TLS.
    spki_sha256: Option<[u8; 32]>,
}

impl Daemon {
    /// A daemon as it starts by default: TLS with a generated certificate.
    async fn start() -> Self {
        Self::start_with(TlsMode::SelfSigned, false, false).await
    }

    /// The default daemon with `server.reflection` set as given.
    async fn start_with_reflection(reflection: bool) -> Self {
        Self::start_with(TlsMode::SelfSigned, false, reflection).await
    }

    async fn start_with(mode: TlsMode, require_post_quantum: bool, reflection: bool) -> Self {
        let db = Database::open_in_memory().unwrap();
        let uuid = db.load_or_create_daemon_uuid().unwrap();

        let dir = std::env::temp_dir().join(format!("hedgehog-e2e-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("daemon.db").to_string_lossy().into_owned();
        let identity = tls::load(mode, &db_path, "", "", require_post_quantum).unwrap();
        let spki_sha256 = identity.as_ref().map(|id| id.spki_sha256);

        let code_file = dir.join("pairing-code");
        let code = pairing::issue(&db, &code_file, spki_sha256.as_ref())
            .unwrap()
            .code;

        // The real sampler, so DetailedHealth answers with real figures.
        let health = HealthMonitor::start(Duration::from_secs(1)).await.unwrap();
        let service = MyDaemonService::new(db.clone(), uuid.clone(), code_file.clone(), health)
            .with_tls_key(spki_sha256);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let router = grpc::router(db.clone(), service, reflection);
        let server = tokio::spawn(async move {
            match identity {
                Some(identity) => router
                    .serve_with_incoming(tls::incoming(listener, identity.config))
                    .await
                    .unwrap(),
                None => router
                    .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                    .await
                    .unwrap(),
            }
        });

        let channel = match spki_sha256 {
            Some(pin) => tls_channel(
                addr,
                client_config(pin, &[aws_lc_rs::kx_group::X25519MLKEM768]),
            )
            .await
            .unwrap(),
            None => Endpoint::from_shared(format!("http://{addr}"))
                .unwrap()
                .connect()
                .await
                .unwrap(),
        };

        Self {
            db,
            uuid,
            code,
            code_file,
            dir,
            client: DaemonServiceClient::new(channel.clone()),
            channel,
            server,
            addr,
            spki_sha256,
        }
    }

    /// Issues a new code, as `hedgehog-daemon pair` does.
    fn new_code(&self) -> String {
        pairing::issue(&self.db, &self.code_file, self.spki_sha256.as_ref())
            .unwrap()
            .code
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

    /// Asks for the list of services over gRPC reflection, as grpcurl does.
    async fn reflected_services(
        &self,
        panel: Option<&str>,
        token: Option<&str>,
    ) -> Result<Vec<String>, tonic::Status> {
        use reflection::server_reflection_client::ServerReflectionClient;
        use reflection::server_reflection_request::MessageRequest;
        use reflection::server_reflection_response::MessageResponse;

        let list = tokio_stream::iter([reflection::ServerReflectionRequest {
            host: String::new(),
            message_request: Some(MessageRequest::ListServices(String::new())),
        }]);
        let mut answers = ServerReflectionClient::new(self.channel.clone())
            .server_reflection_info(authenticated(list, panel, token))
            .await?
            .into_inner();
        match answers.message().await?.unwrap().message_response {
            Some(MessageResponse::ListServicesResponse(list)) => {
                Ok(list.service.into_iter().map(|s| s.name).collect())
            }
            other => panic!("not a list of services: {other:?}"),
        }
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
/// Accepts the daemon's certificate when its public key has the pinned SHA-256, the way a panel
/// trusts a daemon it paired with, and checks the handshake signature with that key.
#[derive(Debug)]
struct PinnedKey {
    spki_sha256: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let seen: [u8; 32] = Sha256::digest(cert.subject_public_key_info().as_ref()).into();
        if seen == self.spki_sha256 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2 is not offered".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A TLS 1.3 client that pins `spki_sha256` and offers only `kx_groups`.
fn client_config(
    spki_sha256: [u8; 32],
    kx_groups: &[&'static dyn rustls::crypto::SupportedKxGroup],
) -> Arc<ClientConfig> {
    let provider = CryptoProvider {
        kx_groups: kx_groups.to_vec(),
        ..aws_lc_rs::default_provider()
    };
    let algorithms = provider.signature_verification_algorithms;
    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinnedKey {
            spki_sha256,
            algorithms,
        }))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

/// Completes a TLS handshake with the daemon and reports the agreed key exchange.
async fn handshake_group(
    addr: std::net::SocketAddr,
    config: Arc<ClientConfig>,
) -> std::io::Result<Option<NamedGroup>> {
    let tcp = TcpStream::connect(addr).await?;
    let stream = TlsConnector::from(config)
        .connect(ServerName::try_from("hedgehog-daemon").unwrap(), tcp)
        .await?;
    Ok(stream
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name()))
}

/// A gRPC channel over TLS with `config`.
async fn tls_channel(
    addr: std::net::SocketAddr,
    config: Arc<ClientConfig>,
) -> Result<Channel, tonic::transport::Error> {
    let connector = TlsConnector::from(config);
    Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect_with_connector(tower::service_fn(move |_| {
            let connector = connector.clone();
            async move {
                let tcp = TcpStream::connect(addr).await?;
                let stream = connector
                    .connect(ServerName::try_from("hedgehog-daemon").unwrap(), tcp)
                    .await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
}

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

// ---------- reflection ----------

#[tokio::test]
async fn reflection_is_closed_without_full_access_whether_it_is_on_or_off() {
    for on in [true, false] {
        let mut daemon = Daemon::start_with_reflection(on).await;
        let token = daemon.pair(PANEL).await;

        // The same answers on and off, so they do not tell which it is.
        let cases = [
            (None, None, Code::Unauthenticated),
            (Some(PANEL), Some("forged"), Code::Unauthenticated),
            (
                Some(OTHER_PANEL),
                Some(token.as_str()),
                Code::PermissionDenied,
            ),
        ];
        for (panel, bearer, expected) in cases {
            let status = daemon.reflected_services(panel, bearer).await.unwrap_err();
            assert_eq!(
                status.code(),
                expected,
                "reflection {on}, panel {panel:?} with token {bearer:?}"
            );
        }
    }
}

#[tokio::test]
async fn reflection_lists_the_service_to_a_paired_panel_when_it_is_on() {
    let mut daemon = Daemon::start_with_reflection(true).await;
    let token = daemon.pair(PANEL).await;

    let services = daemon
        .reflected_services(Some(PANEL), Some(&token))
        .await
        .unwrap();

    assert!(
        services.contains(&"hedgehog.v1.DaemonService".to_string()),
        "{services:?}"
    );
}

#[tokio::test]
async fn reflection_is_not_served_when_it_is_off() {
    let mut daemon = Daemon::start_with_reflection(false).await;
    let token = daemon.pair(PANEL).await;

    let status = daemon
        .reflected_services(Some(PANEL), Some(&token))
        .await
        .unwrap_err();

    assert_eq!(status.code(), Code::Unimplemented);
}

/// Older tools ask over `v1alpha`, which the daemon does not serve.
#[tokio::test]
async fn the_older_reflection_path_needs_a_token_too() {
    use reflection_v1alpha::server_reflection_client::ServerReflectionClient;

    for on in [true, false] {
        let daemon = Daemon::start_with_reflection(on).await;

        let status = ServerReflectionClient::new(daemon.channel.clone())
            .server_reflection_info(tokio_stream::iter([
                reflection_v1alpha::ServerReflectionRequest::default(),
            ]))
            .await
            .unwrap_err();

        assert_eq!(status.code(), Code::Unauthenticated, "reflection {on}");
    }
}

// ----- TLS -----

#[tokio::test]
async fn the_connection_uses_tls_13_with_the_post_quantum_key_exchange() {
    let daemon = Daemon::start().await;
    let pin = daemon.spki_sha256.unwrap();
    let both = [
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
    ];

    let group = handshake_group(daemon.addr, client_config(pin, &both))
        .await
        .unwrap();

    assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn a_client_without_ml_kem_still_connects_by_default() {
    let daemon = Daemon::start().await;
    let pin = daemon.spki_sha256.unwrap();

    let group = handshake_group(
        daemon.addr,
        client_config(pin, &[aws_lc_rs::kx_group::X25519]),
    )
    .await
    .unwrap();

    assert_eq!(group, Some(NamedGroup::X25519));
}

#[tokio::test]
async fn requiring_post_quantum_refuses_a_client_without_ml_kem() {
    let daemon = Daemon::start_with(TlsMode::SelfSigned, true, false).await;
    let pin = daemon.spki_sha256.unwrap();

    let classical = handshake_group(
        daemon.addr,
        client_config(pin, &[aws_lc_rs::kx_group::X25519]),
    )
    .await;
    let hybrid = handshake_group(
        daemon.addr,
        client_config(pin, &[aws_lc_rs::kx_group::X25519MLKEM768]),
    )
    .await;

    assert!(classical.is_err());
    assert_eq!(hybrid.unwrap(), Some(NamedGroup::X25519MLKEM768));
}

#[tokio::test]
async fn a_client_expecting_another_key_is_refused() {
    let daemon = Daemon::start().await;
    let mut wrong = daemon.spki_sha256.unwrap();
    wrong[0] ^= 0xFF;

    let result = handshake_group(
        daemon.addr,
        client_config(wrong, &[aws_lc_rs::kx_group::X25519MLKEM768]),
    )
    .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn the_code_carries_the_check_of_the_key_the_client_sees() {
    let daemon = Daemon::start().await;

    let parts: Vec<&str> = daemon.code.split('-').collect();

    assert_eq!(parts.len(), 3);
    let secret = format!("{}-{}", parts[0], parts[1]);
    assert_eq!(
        parts[2],
        tls::key_check(&secret, &daemon.spki_sha256.unwrap())
    );
}

#[tokio::test]
async fn a_panel_sends_the_code_without_its_check_and_pairs() {
    let mut daemon = Daemon::start().await;
    let without_check = daemon.code.rsplit_once('-').unwrap().0.to_string();

    let response = daemon.register(&without_check, PANEL).await;

    assert_eq!(response.error_code, pb::ErrorCode::ErrorNone as i32);
    assert!(daemon.handshake(PANEL, &response.token).await.is_ok());
}

#[tokio::test]
async fn a_code_with_the_check_of_another_key_is_a_bad_request() {
    let mut daemon = Daemon::start().await;
    let secret = daemon.code.rsplit_once('-').unwrap().0.to_string();
    let other_check = tls::key_check(&secret, &[0x5A; 32]);
    let own_check = daemon.code.rsplit_once('-').unwrap().1;
    if other_check == own_check {
        // One chance in 923,521 that another key has the same check for this secret.
        return;
    }

    let status = daemon
        .try_register(&format!("{secret}-{other_check}"), PANEL)
        .await
        .unwrap_err();

    assert_eq!(status.code(), Code::InvalidArgument);
    // The code itself is not spent, so the right one still works.
    assert_eq!(
        daemon
            .register(&daemon.code.clone(), PANEL)
            .await
            .error_code,
        pb::ErrorCode::ErrorNone as i32
    );
}

#[tokio::test]
async fn without_tls_the_daemon_still_pairs_for_development() {
    let mut daemon = Daemon::start_with(TlsMode::Disabled, false, false).await;
    assert!(daemon.spki_sha256.is_none());
    assert_eq!(daemon.code.split('-').count(), 2);

    let token = daemon.pair(PANEL).await;

    assert!(daemon.handshake(PANEL, &token).await.is_ok());
}
