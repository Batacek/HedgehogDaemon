# 🦔 Hedgehog Daemon

[![CI](https://github.com/Batacek/HedgehogDaemon/actions/workflows/ci.yml/badge.svg)](https://github.com/Batacek/HedgehogDaemon/actions/workflows/ci.yml)
[![License: Apache](https://img.shields.io/badge/License-Apache%202.0-yellow.svg)](LICENSE)
![Rust](https://img.shields.io/badge/Rust-1.95%2B-orange?logo=rust&logoColor=white)

The daemon of [Hedgehog Panel](https://github.com/Batacek/HedgehogPanel), a server management panel written in C#. A daemon runs on every machine the panel manages. The panel pairs with it, checks on it and, later, will use it to run server processes.

> [!WARNING]
> **This is early work and not ready to use.** Pairing with a panel, the handshake and the host's load work. Starting and stopping servers does not exist yet. There is **no rate limiting**, so do not expose the daemon to networks you do not trust. See [SECURITY.md](SECURITY.md) for what is missing.

## What works

| | |
| --- | --- |
| TLS | TLS 1.3 with a post-quantum key exchange, on a certificate the daemon generates. The panel pins its key when it pairs. |
| Pairing | A panel pairs with a one-time code and receives a token. One daemon can be paired with several panels. |
| Authentication | Every call except the public check and the pairing itself has to carry the token and the panel's UUID. |
| Handshake | The panel confirms which daemon it talks to and whether the protocol versions fit. |
| Host load | CPU, memory and the number of processes, for a panel with full access. |
| Not yet | `StartServer`, `StopServer` and `GetServerStatus` answer `UNIMPLEMENTED`. The settings for rate limiting, discovery, cgroups and metrics retention do nothing. |

## Build and run

You need Rust 1.95 or newer. Nothing else: the protocol compiler comes with the build.

```bash
cargo run
```

The daemon reads `daemon.toml` from the current directory, or the file given with `--config`. It keeps its state in `./data`, in a SQLite database it creates, and serves gRPC over TLS on `127.0.0.1:50051`. Add `--debug` for more logging.

### Pairing with a panel

A daemon that has no panel paired yet prints a one-time code every time it starts:

```
No panel is paired yet. Pairing code: K7QM-3XRA-5FQ2 (valid until 2026-11-21 16:22:50 UTC, single use). ...
```

The code is also written to `./data/pairing-code`, readable by the daemon's own account only. Enter all of it in the panel when you pair the node (see [Connecting a daemon to the panel](https://github.com/Batacek/HedgehogPanel#connecting-a-daemon-to-the-panel)).

- The third part ties the first two to the daemon's TLS key. Before the panel sends the code, it checks the key it sees against the third part, and then sends only the first two parts. Someone between the panel and the daemon has a different key, and without the first two parts cannot work out a third part that matches it. Without TLS the code has only two parts.
- A code is valid for 15 minutes and works once. Case and the dashes do not matter.
- To get a new code, run `cargo run -- pair`, or `hedgehog-daemon pair` for an installed binary. It replaces any unused code.
- Five wrong codes discard the current code, so it cannot be guessed by trying. Issue a new one.
- Pairing the same panel again gives it a new token, and the old token stops working.

A panel that has lost its identity, for example after it was reinstalled, still has a valid token but presents a different UUID. The daemon then lets it do a handshake and nothing else, until it is paired again with a new code.

### TLS

By default the daemon generates an ECDSA P-256 key and a self-signed certificate on first start, in `./data/tls-key.pem` (readable by the daemon's account only) and `./data/tls-cert.pem`. No certificate authority is involved: the panel pins the key when it pairs. The daemon prints the key's fingerprint at startup and with `hedgehog-daemon pair`:

```
Key fingerprint: SHA256:9yj0wS5Gw3iLyzrPDX20F1PABn272ejTUAjg/R6vQTU
```

It is the SHA-256 of the certificate's public key (SubjectPublicKeyInfo) in Base64, the way SSH shows keys.

The third part of the pairing code is an HMAC-SHA256 of that hash, keyed with the first two parts of the code (upper case, without the dash), over `hedgehog-pairing-key-check-v1` followed by the 32 bytes of the hash. Its first five bytes are read as a big-endian number and written as four characters of the code alphabet `ABCDEFGHJKMNPQRSTUVWXYZ23456789` (base 31, least significant digit first).

Because the check is keyed with the secret part of the code, it cannot be worked out in advance. Someone posing as the daemon gets one blind guess per pairing attempt, with a chance of one in 923,521. A wrong guess costs the operator nothing, because the panel stops before it sends the code.

- **Cryptography:** TLS 1.3 only, AES-256-GCM or ChaCha20-Poly1305, and the hybrid post-quantum key exchange `X25519MLKEM768`. Clients without ML-KEM fall back to `X25519`, which the daemon logs as a warning; `tls_require_post_quantum = true` refuses them. A panel needs OpenSSL 3.5 or newer for the hybrid. [SECURITY.md](SECURITY.md) explains why the certificate's signature is not post-quantum yet.
- **Rotation:** `hedgehog-daemon rotate-certificate` replaces the generated key and certificate and prints the new fingerprint. Restart the daemon, then confirm the new fingerprint in the panel.
- **Your own certificate:** `tls_mode = "provided"` serves the certificate and key at `tls_cert_path` and `tls_key_path`, for example from your own CA. The fingerprint works the same way.
- **No TLS:** `tls_mode = "disabled"` serves plain HTTP/2, for local development only.

## Configuration

`daemon.toml` documents every setting. Only these have an effect so far:

| Setting | Default | Meaning |
| --- | --- | --- |
| `daemon.log_level` | `info` | Log level, overridden by `--debug` |
| `server.grpc_address` | `127.0.0.1` | Address to listen on. There is no rate limiting yet, so keep it off untrusted networks |
| `server.grpc_port` | `50051` | Port to listen on |
| `server.tls_mode` | `self-signed` | `self-signed`, `provided` or `disabled`. Values from earlier versions (`optional`, `required`, `mtls`) mean `self-signed` |
| `server.tls_cert_path`, `server.tls_key_path` | `./certs/cert.pem`, `./certs/key.pem` | Certificate and key for `tls_mode = "provided"` (PEM) |
| `server.tls_require_post_quantum` | `false` | Accept only the hybrid post-quantum key exchange |
| `server.reflection` | `false` | Serve gRPC reflection, so that development tools such as `grpcurl` can list the daemon's calls. They still need the token and UUID of a paired panel |
| `storage.sqlite_path` | `./data/daemon.db` | The database, and the directory the pairing code and the generated certificate are written to |
| `metrics.collection_interval_seconds` | `5` | How often the host's load is sampled |

## Protocol

The panel and the daemon talk gRPC, defined in [`proto/hedgehog.proto`](proto/hedgehog.proto). The file has its own version, currently 2.0.0, and the rules for which versions work together are written at the top of it. The panel keeps an identical copy.

## Development

```bash
cargo build
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same on every pull request. The tests include a set that starts a whole daemon and pairs with it over gRPC, in `src/e2e.rs`. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0, like the panel. See [LICENSE](LICENSE).
