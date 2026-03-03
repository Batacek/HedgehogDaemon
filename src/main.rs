mod config;
mod error;
mod storage;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use crate::config::ConfigLoader;
use crate::storage::db::Database;

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Hedgehog Daemon — lightweight server management agent
#[derive(Parser, Debug)]
#[command(name = "hedgehog-daemon", version, about)]
struct Cli {
    /// Path to the configuration file
    #[arg(short, long, default_value = "daemon.toml")]
    config: PathBuf,

    /// Enable debug logging (overrides config)
    #[arg(short, long)]
    debug: bool,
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

    // Initialize tracing subscriber
    let log_level = if cli.debug {
        "debug".to_string()
    } else {
        config.daemon.log_level.clone()
    };

    let filter = EnvFilter::try_new(&log_level).unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_thread_ids(true)
        .init();

    tracing::info!("Hedgehog Daemon v{}", VERSION);
    tracing::info!("Daemon UUID: {}", config.daemon.uuid);

    // Ensure required directories exist
    if let Err(e) = ConfigLoader::ensure_directories(&config) {
        tracing::error!("Failed to create directories: {}", e);
        std::process::exit(1);
    }

    // Initialize SQLite database and run migrations
    let _db = match Database::open(std::path::Path::new(&config.storage.sqlite_path)) {
        Ok(db) => {
            tracing::info!("SQLite database ready");
            db
        }
        Err(e) => {
            tracing::error!("Failed to initialize database: {}", e);
            std::process::exit(1);
        }
    };

    // Graceful shutdown flag
    let is_shutting_down = Arc::new(AtomicBool::new(false));

    tracing::info!(
        "Daemon started successfully (gRPC port: {})",
        config.server.grpc_port
    );

    // Wait for shutdown signal (SIGTERM / CTRL+C)
    match tokio::signal::ctrl_c().await {
        Ok(()) => {
            tracing::info!("Shutdown signal received");
        }
        Err(e) => {
            tracing::error!("Failed to listen for shutdown signal: {}", e);
        }
    }

    // --- Graceful shutdown sequence ---
    is_shutting_down.store(true, Ordering::SeqCst);
    tracing::info!("Starting graceful shutdown...");

    // TODO: Stop accepting new gRPC connections
    // TODO: Wait for in-flight requests to complete
    // TODO: Stop MetricsCollector, final flush
    // TODO: Stop WASM plugins
    // TODO: Close SQLite

    tracing::info!("Hedgehog Daemon shut down cleanly");
}
