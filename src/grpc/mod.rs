pub mod hedgehog;
pub mod service;

pub const FILE_DESCRIPTOR_SET: &[u8] = tonic::include_file_descriptor_set!("hedgehog_descriptor");

/// Version of the wire protocol defined in `proto/hedgehog.proto`.
///
/// Deliberately separate from the daemon's own release version: this only moves
/// when the `.proto` changes. The compatibility rules that read it are written
/// out at the top of that file. Keep the two in step.
pub const PROTOCOL_VERSION: &str = "2.0.0";

/// This daemon's own release version, reported by `Handshake`. Informational only:
/// compatibility is decided by [`PROTOCOL_VERSION`].
pub const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");
