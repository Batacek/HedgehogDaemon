use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{DaemonError, Result};

/// Main daemon configuration loaded from `daemon.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub daemon: DaemonConfig,
    pub server: ServerConfig,
    pub storage: StorageConfig,
    pub metrics: MetricsConfig,
    pub logging: LoggingConfig,
    pub discovery: DiscoveryConfig,
    pub time_sync: TimeSyncConfig,
    pub cgroups: CgroupsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonConfig {
    pub log_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub grpc_address: String,
    pub grpc_port: u16,
    /// `self-signed`, `provided` or `disabled`; see [`crate::tls::TlsMode`].
    pub tls_mode: String,
    pub tls_cert_path: String,
    pub tls_key_path: String,
    /// Accept only the hybrid post-quantum key exchange, refusing clients without it.
    #[serde(default)]
    pub tls_require_post_quantum: bool,
    /// Serve gRPC reflection, which tells development tools what calls the daemon has.
    /// Off when the key is missing, so config files from earlier versions keep it off.
    #[serde(default)]
    pub reflection: bool,
    pub rate_limit_rpm: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageConfig {
    pub sqlite_path: String,
    pub service_configs_path: String,
    pub plugin_path: String,
    pub log_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricsConfig {
    pub collection_interval_seconds: u64,
    pub ring_buffer_size: usize,
    pub retention_days: u32,
    pub push_interval_seconds: u64,
    pub push_buffer_max_mb: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub max_size_mb_per_service: u64,
    pub rotation: String,
    pub rotation_interval: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryConfig {
    pub enabled: bool,
    pub broadcast_port: u16,
    pub ttl_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimeSyncConfig {
    pub max_drift_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CgroupsConfig {
    pub enabled: bool,
    pub version: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            daemon: DaemonConfig {
                log_level: "info".to_string(),
            },
            server: ServerConfig {
                grpc_address: "127.0.0.1".to_string(),
                grpc_port: 50051,
                tls_mode: "self-signed".to_string(),
                tls_cert_path: "./certs/cert.pem".to_string(),
                tls_key_path: "./certs/key.pem".to_string(),
                tls_require_post_quantum: false,
                reflection: false,
                rate_limit_rpm: 300,
            },
            storage: StorageConfig {
                sqlite_path: "./data/daemon.db".to_string(),
                service_configs_path: "./data/services/".to_string(),
                plugin_path: "./plugins/".to_string(),
                log_path: "./logs/services/".to_string(),
            },
            metrics: MetricsConfig {
                collection_interval_seconds: 5,
                ring_buffer_size: 1000,
                retention_days: 7,
                push_interval_seconds: 10,
                push_buffer_max_mb: 100,
            },
            logging: LoggingConfig {
                max_size_mb_per_service: 100,
                rotation: "both".to_string(),
                rotation_interval: "daily".to_string(),
            },
            discovery: DiscoveryConfig {
                enabled: true,
                broadcast_port: 50052,
                ttl_seconds: 60,
            },
            time_sync: TimeSyncConfig {
                max_drift_seconds: 30,
            },
            cgroups: CgroupsConfig {
                enabled: true,
                version: "auto".to_string(),
            },
        }
    }
}

pub struct ConfigLoader;

impl ConfigLoader {
    /// Loads and validates configuration from the given file.
    ///
    /// The file is only ever read. Machine-generated state such as the daemon's
    /// UUID lives in the database, so an operator can keep `daemon.toml` under
    /// their own version control without the daemon editing it underneath them.
    pub fn load(path: &Path) -> Result<Config> {
        if !path.exists() {
            return Err(DaemonError::Config(format!(
                "Configuration file not found: {}",
                path.display()
            )));
        }

        let content = fs::read_to_string(path)?;
        let config: Config = toml::from_str(&content)?;

        Self::validate(&config)?;

        tracing::info!("Configuration loaded from: {}", path.display());
        Ok(config)
    }

    /// Validates configuration values (ports, log level, TLS mode, etc.).
    fn validate(config: &Config) -> Result<()> {
        if config.server.grpc_port == 0 {
            return Err(DaemonError::Config(
                "gRPC port must be greater than 0".to_string(),
            ));
        }

        if config.server.grpc_address.parse::<IpAddr>().is_err() {
            return Err(DaemonError::Config(format!(
                "Invalid grpc_address '{}'. Expected an IP address, e.g. 127.0.0.1 or 0.0.0.0",
                config.server.grpc_address
            )));
        }

        if config.metrics.collection_interval_seconds == 0 {
            return Err(DaemonError::Config(
                "metrics.collection_interval_seconds must be greater than 0".to_string(),
            ));
        }

        let valid_levels = ["trace", "debug", "info", "warn", "error"];
        if !valid_levels.contains(&config.daemon.log_level.as_str()) {
            return Err(DaemonError::Config(format!(
                "Invalid log_level '{}'. Valid values: {:?}",
                config.daemon.log_level, valid_levels
            )));
        }

        if crate::tls::TlsMode::parse(&config.server.tls_mode).is_none() {
            return Err(DaemonError::Config(format!(
                "Invalid tls_mode '{}'. Valid values: self-signed, provided, disabled",
                config.server.tls_mode
            )));
        }

        let valid_rotations = ["size", "time", "both"];
        if !valid_rotations.contains(&config.logging.rotation.as_str()) {
            return Err(DaemonError::Config(format!(
                "Invalid logging.rotation '{}'. Valid values: {:?}",
                config.logging.rotation, valid_rotations
            )));
        }

        let valid_cgroup_versions = ["v1", "v2", "auto"];
        if !valid_cgroup_versions.contains(&config.cgroups.version.as_str()) {
            return Err(DaemonError::Config(format!(
                "Invalid cgroups.version '{}'. Valid values: {:?}",
                config.cgroups.version, valid_cgroup_versions
            )));
        }

        Ok(())
    }

    /// Ensures that required storage directories exist, creating them if necessary.
    pub fn ensure_directories(config: &Config) -> Result<()> {
        let dirs = [
            &config.storage.sqlite_path,
            &config.storage.service_configs_path,
            &config.storage.log_path,
        ];

        for dir_path in &dirs {
            let path = PathBuf::from(dir_path);
            // For sqlite_path, create the parent directory
            let dir = if dir_path.ends_with(".db") {
                path.parent().map(|p| p.to_path_buf())
            } else {
                Some(path)
            };

            if let Some(dir) = dir
                && !dir.exists()
            {
                fs::create_dir_all(&dir)?;
                tracing::info!("Created directory: {}", dir.display());
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_config() -> Config {
        Config::default()
    }

    #[test]
    fn test_valid_config_passes_validation() {
        assert!(ConfigLoader::validate(&valid_config()).is_ok());
    }

    #[test]
    fn test_invalid_log_level_fails() {
        let mut cfg = valid_config();
        cfg.daemon.log_level = "verbose".to_string();
        assert!(ConfigLoader::validate(&cfg).is_err());
    }

    #[test]
    fn test_grpc_port_zero_fails() {
        let mut cfg = valid_config();
        cfg.server.grpc_port = 0;
        assert!(ConfigLoader::validate(&cfg).is_err());
    }

    #[test]
    fn test_zero_metrics_interval_fails() {
        let mut cfg = valid_config();
        cfg.metrics.collection_interval_seconds = 0;
        assert!(ConfigLoader::validate(&cfg).is_err());
    }

    #[test]
    fn test_invalid_tls_mode_fails() {
        let mut cfg = valid_config();
        cfg.server.tls_mode = "yes".to_string();
        assert!(ConfigLoader::validate(&cfg).is_err());
    }

    #[test]
    fn test_invalid_grpc_address_fails() {
        let mut cfg = valid_config();
        cfg.server.grpc_address = "not-an-ip".to_string();
        assert!(ConfigLoader::validate(&cfg).is_err());
    }

    #[test]
    fn test_grpc_address_accepts_ipv6() {
        let mut cfg = valid_config();
        cfg.server.grpc_address = "::1".to_string();
        assert!(ConfigLoader::validate(&cfg).is_ok());
    }

    /// The default configuration as a file, for tests that change what the file says.
    fn config_file() -> toml::Table {
        toml::Table::try_from(valid_config()).unwrap()
    }

    #[test]
    fn test_reflection_is_off_by_default() {
        let shipped: Config = toml::from_str(include_str!("../daemon.toml")).unwrap();
        assert!(!shipped.server.reflection);
        assert!(!valid_config().server.reflection);
    }

    #[test]
    fn test_reflection_is_off_when_the_key_is_missing() {
        let mut file = config_file();
        let server = file["server"].as_table_mut().unwrap();
        assert!(server.remove("reflection").is_some());

        let cfg: Config = file.try_into().unwrap();

        assert!(!cfg.server.reflection);
    }

    #[test]
    fn test_reflection_can_be_turned_on() {
        let mut file = config_file();
        file["server"]["reflection"] = true.into();

        let cfg: Config = file.try_into().unwrap();

        assert!(cfg.server.reflection);
    }

    #[test]
    fn test_load_missing_file_returns_error() {
        let result = ConfigLoader::load(std::path::Path::new("/nonexistent/path.toml"));
        assert!(result.is_err());
    }
}
