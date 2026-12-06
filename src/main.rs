mod auth;
mod config;
#[cfg(test)]
mod e2e;
mod error;
mod grpc;
mod health;
mod pairing;
mod storage;
mod tls;

use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tracing_subscriber::EnvFilter;

use crate::auth::AuthLayer;
use crate::config::ConfigLoader;
use crate::grpc::hedgehog::v1::daemon_service_server::DaemonServiceServer;
use crate::grpc::service::MyDaemonService;
use crate::health::HealthMonitor;
use crate::storage::db::Database;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tonic::transport::Server;

/// Hedgehog Daemon — lightweight server management agent
#[derive(Parser, Debug)]
#[command(name = "hedgehog-daemon", version, about)]
struct Cli {
    /// Path to the configuration file
    #[arg(short, long, default_value = "daemon.toml", global = true)]
    config: PathBuf,

    /// Enable debug logging (overrides config)
    #[arg(short, long, global = true)]
    debug: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Issue a new one-time pairing code, replacing any unused one, and exit
    Pair,
    /// Replace the self-signed TLS certificate and its key, print the new fingerprint, and exit
    RotateCertificate,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    // Load configuration (tracing not yet initialized, errors go to stderr)
    let config = match ConfigLoader::load(&cli.config) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("Failed to load configuration: {}", e);
            std::process::exit(1);
        }
    };

    // Initialize tracing subscriber. `pair` exists to show a code, so it only logs
    // problems unless asked for more.
    let log_level = if cli.debug {
        "debug".to_string()
    } else if cli.command.is_some() {
        "warn".to_string()
    } else {
        config.daemon.log_level.clone()
    };

    let filter = EnvFilter::try_new(&log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_thread_ids(true)
        .init();

    tracing::info!("Hedgehog Daemon v{}", grpc::DAEMON_VERSION);

    // Ensure required directories exist
    if let Err(e) = ConfigLoader::ensure_directories(&config) {
        tracing::error!("Failed to create directories: {}", e);
        std::process::exit(1);
    }

    // Initialize SQLite database and run migrations.
    let db = match Database::open(std::path::Path::new(&config.storage.sqlite_path)) {
        Ok(db) => {
            tracing::info!("SQLite database ready");
            db
        }
        Err(e) => {
            tracing::error!("Failed to initialize database: {}", e);
            std::process::exit(1);
        }
    };

    let code_file = pairing::code_file_path(&config.storage.sqlite_path);

    // Validated at load time, so parsing cannot fail here.
    let (tls_mode, legacy_tls_mode) =
        tls::TlsMode::parse(&config.server.tls_mode).unwrap_or((tls::TlsMode::SelfSigned, false));

    if matches!(cli.command, Some(Command::RotateCertificate)) {
        match tls_mode {
            tls::TlsMode::SelfSigned => {}
            tls::TlsMode::Provided => {
                eprintln!(
                    "server.tls_mode is 'provided': replace the files at tls_cert_path and \
                     tls_key_path yourself, then restart the daemon."
                );
                std::process::exit(1);
            }
            tls::TlsMode::Disabled => {
                eprintln!("server.tls_mode is 'disabled', so there is no certificate to rotate.");
                std::process::exit(1);
            }
        }
        match tls::rotate_self_signed(&config.storage.sqlite_path) {
            Ok(spki_sha256) => {
                println!();
                println!(
                    "New key fingerprint: {}",
                    tls::format_fingerprint(&spki_sha256)
                );
                println!(
                    "Restart the daemon to use it, then confirm the new fingerprint in the panel."
                );
                return;
            }
            Err(e) => {
                tracing::error!("Failed to rotate the TLS certificate: {}", e);
                std::process::exit(1);
            }
        }
    }

    let identity = match tls::load(
        tls_mode,
        &config.storage.sqlite_path,
        &config.server.tls_cert_path,
        &config.server.tls_key_path,
        config.server.tls_require_post_quantum,
    ) {
        Ok(identity) => identity,
        Err(e) => {
            tracing::error!("Failed to set up TLS: {}", e);
            std::process::exit(1);
        }
    };
    let key_check = identity.as_ref().map(|id| id.key_check());

    if matches!(cli.command, Some(Command::Pair)) {
        match pairing::issue(&db, &code_file, key_check.as_deref()) {
            Ok(issued) => {
                println!();
                println!("Pairing code: {}", issued.code);
                println!("Valid until:  {} UTC, single use", issued.expires_at);
                if let Some(identity) = &identity {
                    println!("Key:          {}", identity.fingerprint());
                }
                println!("Written to:   {}", issued.file.display());
                println!("Any code issued before this one no longer works.");
                return;
            }
            Err(e) => {
                tracing::error!("Failed to issue a pairing code: {}", e);
                std::process::exit(1);
            }
        }
    }

    match &identity {
        Some(identity) => {
            if legacy_tls_mode {
                tracing::warn!(
                    "server.tls_mode '{}' is from an earlier version and now means 'self-signed'; \
                     set it to 'self-signed', 'provided' or 'disabled'.",
                    config.server.tls_mode
                );
            }
            tracing::info!(
                "TLS 1.3, key exchange {}. Key fingerprint: {} (certificate {})",
                if config.server.tls_require_post_quantum {
                    "X25519MLKEM768 (post-quantum) only"
                } else {
                    "X25519MLKEM768 (post-quantum) with X25519 as a fallback"
                },
                identity.fingerprint(),
                identity.cert_file.display()
            );
        }
        None => tracing::warn!(
            "TLS is disabled: tokens travel in plain text. Use this only for local development."
        ),
    }

    // The daemon's identity lives in the database, not in daemon.toml, so it
    // survives config edits and cannot be duplicated by copying the config file.
    let daemon_uuid = match db.load_or_create_daemon_uuid() {
        Ok(uuid) => uuid,
        Err(e) => {
            tracing::error!("Failed to determine daemon UUID: {}", e);
            std::process::exit(1);
        }
    };
    tracing::info!("Daemon UUID: {}", daemon_uuid);

    // An unpaired daemon issues a fresh code on every start, so the operator always
    // has a working one at hand rather than one that expired before they got to it.
    match db.has_trusted_panels() {
        Ok(true) => {}
        Ok(false) => match pairing::issue(&db, &code_file, key_check.as_deref()) {
            Ok(issued) => tracing::info!(
                "No panel is paired yet. Pairing code: {} (valid until {} UTC, single use). \
                 Also written to {}; run `hedgehog-daemon pair` for a new one.",
                issued.code,
                issued.expires_at,
                issued.file.display()
            ),
            Err(e) => {
                tracing::error!("Failed to issue a pairing code: {}", e);
                std::process::exit(1);
            }
        },
        Err(e) => {
            tracing::error!("Failed to check for paired panels: {}", e);
            std::process::exit(1);
        }
    }

    // Started before the server takes calls, so the first DetailedHealth already
    // has a CPU reading measured over a real interval.
    let health = match HealthMonitor::start(Duration::from_secs(
        config.metrics.collection_interval_seconds,
    ))
    .await
    {
        Ok(health) => health,
        Err(e) => {
            tracing::error!("Failed to start host health sampling: {}", e);
            std::process::exit(1);
        }
    };

    let service =
        MyDaemonService::new(db.clone(), daemon_uuid, code_file, health).with_key_check(key_check);

    // Validated at load time, so this only fails if the config was swapped underneath us.
    let grpc_ip: IpAddr = match config.server.grpc_address.parse() {
        Ok(ip) => ip,
        Err(e) => {
            tracing::error!(
                "Invalid server.grpc_address '{}': {}",
                config.server.grpc_address,
                e
            );
            std::process::exit(1);
        }
    };
    let grpc_addr = SocketAddr::new(grpc_ip, config.server.grpc_port);

    let reflection_service = tonic_reflection::server::Builder::configure()
        .register_encoded_file_descriptor_set(crate::grpc::FILE_DESCRIPTOR_SET)
        .build_v1()
        .expect("Failed to build gRPC reflection service");

    tracing::info!("Starting gRPC server on {}", grpc_addr);

    // Every call passes the token check before it reaches a service.
    let router = Server::builder()
        .layer(AuthLayer::new(db.clone()))
        .add_service(reflection_service)
        .add_service(DaemonServiceServer::new(service));

    let served = match identity {
        Some(identity) => {
            let listener = match tokio::net::TcpListener::bind(grpc_addr).await {
                Ok(listener) => listener,
                Err(e) => {
                    tracing::error!("Failed to listen on {}: {}", grpc_addr, e);
                    std::process::exit(1);
                }
            };
            router
                .serve_with_incoming_shutdown(
                    tls::incoming(listener, identity.config),
                    shutdown_signal(),
                )
                .await
        }
        None => {
            router
                .serve_with_shutdown(grpc_addr, shutdown_signal())
                .await
        }
    };

    if let Err(e) = served {
        tracing::error!("gRPC server failed: {}", e);
        std::process::exit(1);
    }

    tracing::info!("gRPC server stopped accepting connections");

    // --- Graceful shutdown sequence ---
    tracing::info!("Starting graceful shutdown...");

    // TODO: Stop MetricsCollector, final flush
    // TODO: Stop WASM plugins
    // TODO: Close SQLite (db drops here)

    tracing::info!("Hedgehog Daemon shut down cleanly");
}

/// Resolves once the process is asked to stop.
///
/// Ctrl+C is handled on every platform; on Unix SIGTERM is handled too, because
/// that is what service managers send and ignoring it would mean being killed
/// mid-request instead of shutting down cleanly.
async fn shutdown_signal() {
    let ctrl_c = async {
        match tokio::signal::ctrl_c().await {
            Ok(()) => tracing::info!("Received Ctrl+C"),
            Err(e) => {
                tracing::error!("Failed to listen for Ctrl+C: {}", e);
                // Leave shutdown to the other branch rather than stopping now.
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
                tracing::info!("Received SIGTERM");
            }
            Err(e) => {
                tracing::error!("Failed to listen for SIGTERM: {}", e);
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
