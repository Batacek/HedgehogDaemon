//! TLS for the gRPC server.
//!
//! The daemon brings its own certificate, so no certificate authority is needed: a panel pins
//! the certificate's public key when it pairs. The pairing code carries a short check derived
//! from that key, which the panel compares with the key it sees before it sends the code, so
//! someone in between cannot pair in the daemon's place.
//!
//! Only TLS 1.3 is offered, with 256-bit ciphers, and the hybrid post-quantum key exchange
//! `X25519MLKEM768` is preferred: traffic recorded today stays private against a future quantum
//! computer. Plain `X25519` remains a fallback for clients whose TLS library has no ML-KEM,
//! unless `tls_require_post_quantum` is set. The certificate itself is signed with ECDSA P-256,
//! not yet with a post-quantum signature; see SECURITY.md for why.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, ServerConfig};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;
use tokio_stream::wrappers::ReceiverStream;

use crate::error::{DaemonError, Result};
use crate::pairing;

/// File names of the generated certificate and key, next to the database.
const SELF_SIGNED_CERT_FILE: &str = "tls-cert.pem";
const SELF_SIGNED_KEY_FILE: &str = "tls-key.pem";

/// Characters in the check part of a pairing code.
pub const KEY_CHECK_LENGTH: usize = 4;

/// A client gets this long to finish the handshake, so stalled connections do not pile up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// How the daemon serves gRPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsMode {
    /// TLS with a certificate the daemon generates on first start. The default.
    SelfSigned,
    /// TLS with the certificate and key at `tls_cert_path` and `tls_key_path`.
    Provided,
    /// Plain HTTP/2. Only for local development.
    Disabled,
}

impl TlsMode {
    /// Reads `server.tls_mode`. The values earlier versions accepted without effect
    /// (`optional`, `required`, `mtls`) mean the default and are reported as such.
    pub fn parse(value: &str) -> Option<(TlsMode, bool)> {
        match value {
            "self-signed" => Some((TlsMode::SelfSigned, false)),
            "provided" => Some((TlsMode::Provided, false)),
            "disabled" => Some((TlsMode::Disabled, false)),
            "optional" | "required" | "mtls" => Some((TlsMode::SelfSigned, true)),
            _ => None,
        }
    }
}

/// What the daemon presents: its certificate, the server settings and the key's fingerprint.
pub struct TlsIdentity {
    pub config: Arc<ServerConfig>,
    /// SHA-256 of the certificate's public key (SubjectPublicKeyInfo). What a panel pins.
    pub spki_sha256: [u8; 32],
    pub cert_file: PathBuf,
}

impl TlsIdentity {
    /// The fingerprint as shown to people: `SHA256:` and the hash in Base64, as SSH shows keys.
    pub fn fingerprint(&self) -> String {
        format_fingerprint(&self.spki_sha256)
    }

    /// The check part of the pairing code for this key.
    pub fn key_check(&self) -> String {
        key_check(&self.spki_sha256)
    }
}

pub fn format_fingerprint(spki_sha256: &[u8; 32]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(spki_sha256))
}

/// Four characters from the pairing alphabet derived from the key's SHA-256: the first five
/// bytes as a big-endian number, written in base 31 with the least significant digit first.
/// The panel computes the same from the key it sees.
pub fn key_check(spki_sha256: &[u8; 32]) -> String {
    let mut n = spki_sha256[..5]
        .iter()
        .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
    let base = pairing::ALPHABET.len() as u64;
    (0..KEY_CHECK_LENGTH)
        .map(|_| {
            let c = pairing::ALPHABET[(n % base) as usize] as char;
            n /= base;
            c
        })
        .collect()
}

/// Where the generated certificate and key live: beside the database.
pub fn self_signed_paths(sqlite_path: &str) -> (PathBuf, PathBuf) {
    let dir = Path::new(sqlite_path)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    (
        dir.join(SELF_SIGNED_CERT_FILE),
        dir.join(SELF_SIGNED_KEY_FILE),
    )
}

/// Loads the identity for `mode`, generating the self-signed certificate on first start.
/// Returns `None` when TLS is disabled.
pub fn load(
    mode: TlsMode,
    sqlite_path: &str,
    provided_cert: &str,
    provided_key: &str,
    require_post_quantum: bool,
) -> Result<Option<TlsIdentity>> {
    let (cert_file, key_file) = match mode {
        TlsMode::Disabled => return Ok(None),
        TlsMode::Provided => (PathBuf::from(provided_cert), PathBuf::from(provided_key)),
        TlsMode::SelfSigned => {
            let (cert, key) = self_signed_paths(sqlite_path);
            if !cert.exists() || !key.exists() {
                generate_self_signed(&cert, &key)?;
                tracing::info!(
                    "Generated a self-signed TLS certificate in {}",
                    cert.display()
                );
            }
            (cert, key)
        }
    };

    identity(&cert_file, &key_file, require_post_quantum).map(Some)
}

/// Replaces the self-signed certificate and its key with new ones.
pub fn rotate_self_signed(sqlite_path: &str) -> Result<[u8; 32]> {
    let (cert, key) = self_signed_paths(sqlite_path);
    generate_self_signed(&cert, &key)?;
    Ok(identity(&cert, &key, false)?.spki_sha256)
}

/// Generates an ECDSA P-256 key and a certificate signed with it. The panel pins the key and
/// ignores the dates, so the certificate does not expire in practice.
fn generate_self_signed(cert_file: &Path, key_file: &Path) -> Result<()> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .map_err(|e| DaemonError::Config(format!("cannot generate a TLS key: {e}")))?;
    let mut params = rcgen::CertificateParams::new(vec!["hedgehog-daemon".to_string()])
        .map_err(|e| DaemonError::Config(format!("cannot prepare the TLS certificate: {e}")))?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "Hedgehog Daemon");
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| DaemonError::Config(format!("cannot sign the TLS certificate: {e}")))?;

    if let Some(dir) = key_file.parent()
        && !dir.as_os_str().is_empty()
    {
        fs::create_dir_all(dir)?;
    }
    write_private(key_file, key_pair.serialize_pem().as_bytes())?;
    fs::write(cert_file, cert.pem())?;
    Ok(())
}

/// Writes `contents` readable only by the daemon's account on Unix.
fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(contents)?;
    Ok(())
}

/// The cryptography the daemon offers: TLS 1.3 suites with 256-bit keys, and the hybrid
/// post-quantum key exchange, with or without classical X25519 as a fallback.
pub fn crypto_provider(require_post_quantum: bool) -> CryptoProvider {
    use aws_lc_rs::{cipher_suite, kx_group};
    let kx_groups = if require_post_quantum {
        vec![kx_group::X25519MLKEM768]
    } else {
        vec![kx_group::X25519MLKEM768, kx_group::X25519]
    };
    CryptoProvider {
        cipher_suites: vec![
            cipher_suite::TLS13_AES_256_GCM_SHA384,
            cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        ],
        kx_groups,
        ..aws_lc_rs::default_provider()
    }
}

fn identity(cert_file: &Path, key_file: &Path, require_post_quantum: bool) -> Result<TlsIdentity> {
    let tls_error =
        |what: &str, e: &dyn std::fmt::Display| DaemonError::Config(format!("{what}: {e}"));

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| tls_error(&format!("cannot read {}", cert_file.display()), &e))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| tls_error(&format!("cannot read {}", cert_file.display()), &e))?;
    if certs.is_empty() {
        return Err(DaemonError::Config(format!(
            "{} holds no certificate",
            cert_file.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key_file)
        .map_err(|e| tls_error(&format!("cannot read {}", key_file.display()), &e))?;

    let provider = Arc::new(crypto_provider(require_post_quantum));
    let signing_key = provider
        .key_provider
        .load_private_key(key.clone_key())
        .map_err(|e| tls_error(&format!("cannot use the key in {}", key_file.display()), &e))?;
    let spki_sha256: [u8; 32] = {
        let spki = signing_key.public_key().ok_or_else(|| {
            DaemonError::Config(format!(
                "cannot determine the public key of {}",
                key_file.display()
            ))
        })?;
        Sha256::digest(spki.as_ref()).into()
    };
    CertifiedKey::new(certs.clone(), signing_key)
        .keys_match()
        .map_err(|e| {
            tls_error(
                &format!(
                    "{} does not belong to {}",
                    key_file.display(),
                    cert_file.display()
                ),
                &e,
            )
        })?;

    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| tls_error("cannot configure TLS", &e))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| tls_error("cannot configure TLS", &e))?;
    // gRPC runs over HTTP/2.
    config.alpn_protocols = vec![b"h2".to_vec()];

    Ok(TlsIdentity {
        config: Arc::new(config),
        spki_sha256,
        cert_file: cert_file.to_path_buf(),
    })
}

/// Accepts connections on `listener` and completes their TLS handshakes, each in its own task
/// so a slow client holds up nobody else. Yields the connections ready for gRPC.
pub fn incoming(
    listener: TcpListener,
    config: Arc<ServerConfig>,
) -> ReceiverStream<io::Result<TlsStream<TcpStream>>> {
    let acceptor = TlsAcceptor::from(config);
    let (tx, rx) = mpsc::channel(64);
    let warned = Arc::new(Mutex::new(HashSet::<IpAddr>::new()));

    tokio::spawn(async move {
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!("Failed to accept a connection: {}", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            if tx.is_closed() {
                break;
            }

            let acceptor = acceptor.clone();
            let tx = tx.clone();
            let warned = warned.clone();
            tokio::spawn(async move {
                match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                    Ok(Ok(stream)) => {
                        log_key_exchange(&stream, peer.ip(), &warned);
                        let _ = tx.send(Ok(stream)).await;
                    }
                    Ok(Err(e)) => tracing::debug!("TLS handshake with {} failed: {}", peer, e),
                    Err(_) => tracing::debug!("TLS handshake with {} timed out", peer),
                }
            });
        }
    });

    ReceiverStream::new(rx)
}

/// Logs which key exchange a connection agreed on, and warns, once per client address,
/// when it was not post-quantum.
fn log_key_exchange(stream: &TlsStream<TcpStream>, peer: IpAddr, warned: &Mutex<HashSet<IpAddr>>) {
    let (_, connection) = stream.get_ref();
    let group = connection.negotiated_key_exchange_group().map(|g| g.name());
    if group == Some(NamedGroup::X25519MLKEM768) {
        tracing::debug!("TLS connection from {} uses X25519MLKEM768", peer);
        return;
    }

    let first_time = warned
        .lock()
        .map(|mut seen| seen.insert(peer))
        .unwrap_or(true);
    if first_time {
        tracing::warn!(
            "TLS connection from {} uses the classical key exchange {:?}, not the post-quantum \
             X25519MLKEM768. Its TLS library may be too old (a panel needs OpenSSL 3.5 or newer). \
             Set server.tls_require_post_quantum = true to refuse such connections.",
            peer,
            group
        );
    } else {
        tracing::debug!("TLS connection from {} uses {:?}", peer, group);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir() -> PathBuf {
        let dir = std::env::temp_dir().join(format!("hedgehog-tls-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn db_path(dir: &Path) -> String {
        dir.join("daemon.db").to_string_lossy().into_owned()
    }

    #[test]
    fn self_signed_is_generated_once_and_reused() {
        let dir = temp_dir();
        let first = load(TlsMode::SelfSigned, &db_path(&dir), "", "", false)
            .unwrap()
            .unwrap();
        let second = load(TlsMode::SelfSigned, &db_path(&dir), "", "", false)
            .unwrap()
            .unwrap();

        assert_eq!(first.spki_sha256, second.spki_sha256);
        assert!(first.fingerprint().starts_with("SHA256:"));
        let (_, key) = self_signed_paths(&db_path(&dir));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&key).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rotation_gives_a_new_key() {
        let dir = temp_dir();
        let before = load(TlsMode::SelfSigned, &db_path(&dir), "", "", false)
            .unwrap()
            .unwrap()
            .spki_sha256;

        let after = rotate_self_signed(&db_path(&dir)).unwrap();

        assert_ne!(before, after);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn disabled_has_no_identity() {
        assert!(
            load(TlsMode::Disabled, "./x/daemon.db", "", "", false)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn provided_certificate_is_used_as_given() {
        let dir = temp_dir();
        let (cert, key) = (dir.join("cert.pem"), dir.join("key.pem"));
        generate_self_signed(&cert, &key).unwrap();
        let expected = identity(&cert, &key, false).unwrap().spki_sha256;

        let loaded = load(
            TlsMode::Provided,
            &db_path(&dir),
            cert.to_str().unwrap(),
            key.to_str().unwrap(),
            false,
        )
        .unwrap()
        .unwrap();

        assert_eq!(expected, loaded.spki_sha256);
        assert!(!self_signed_paths(&db_path(&dir)).0.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_key_that_does_not_belong_to_the_certificate_is_refused() {
        let dir = temp_dir();
        let (cert_a, key_a) = (dir.join("a-cert.pem"), dir.join("a-key.pem"));
        let (cert_b, key_b) = (dir.join("b-cert.pem"), dir.join("b-key.pem"));
        generate_self_signed(&cert_a, &key_a).unwrap();
        generate_self_signed(&cert_b, &key_b).unwrap();

        assert!(identity(&cert_a, &key_b, false).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_provided_files_are_reported() {
        assert!(
            load(
                TlsMode::Provided,
                "./x/daemon.db",
                "/nonexistent/c.pem",
                "/nonexistent/k.pem",
                false
            )
            .is_err()
        );
    }

    #[test]
    fn key_check_is_four_characters_of_the_pairing_alphabet() {
        let check = key_check(&[0xAB; 32]);
        assert_eq!(check.len(), KEY_CHECK_LENGTH);
        assert!(check.bytes().all(|b| pairing::ALPHABET.contains(&b)));
    }

    #[test]
    fn key_check_follows_the_documented_encoding() {
        // First five bytes 00 00 00 00 21 = 33 = 1 * 31 + 2, least significant digit first.
        let mut hash = [0u8; 32];
        hash[4] = 33;
        let expected: String = [
            pairing::ALPHABET[2],
            pairing::ALPHABET[1],
            pairing::ALPHABET[0],
            pairing::ALPHABET[0],
        ]
        .iter()
        .map(|b| *b as char)
        .collect();

        assert_eq!(key_check(&hash), expected);
    }

    #[test]
    fn key_check_differs_between_keys() {
        assert_ne!(key_check(&[1; 32]), key_check(&[2; 32]));
    }

    #[test]
    fn tls_modes_parse_and_old_values_mean_the_default() {
        assert_eq!(
            TlsMode::parse("self-signed"),
            Some((TlsMode::SelfSigned, false))
        );
        assert_eq!(TlsMode::parse("provided"), Some((TlsMode::Provided, false)));
        assert_eq!(TlsMode::parse("disabled"), Some((TlsMode::Disabled, false)));
        assert_eq!(
            TlsMode::parse("optional"),
            Some((TlsMode::SelfSigned, true))
        );
        assert_eq!(TlsMode::parse("yes"), None);
    }

    #[test]
    fn only_tls13_suites_with_256_bit_keys_are_offered() {
        let provider = crypto_provider(false);
        let names: Vec<_> = provider.cipher_suites.iter().map(|s| s.suite()).collect();
        assert_eq!(
            names,
            vec![
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ]
        );
    }

    #[test]
    fn the_hybrid_key_exchange_comes_first_and_can_be_required() {
        let preferred: Vec<_> = crypto_provider(false)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        let required: Vec<_> = crypto_provider(true)
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();

        assert_eq!(
            preferred,
            vec![NamedGroup::X25519MLKEM768, NamedGroup::X25519]
        );
        assert_eq!(required, vec![NamedGroup::X25519MLKEM768]);
    }
}
