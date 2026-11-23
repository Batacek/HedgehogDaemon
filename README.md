# 🦔 Hedgehog Daemon

[![CI](https://github.com/Batacek/HedgehogDaemon/actions/workflows/ci.yml/badge.svg)](https://github.com/Batacek/HedgehogDaemon/actions/workflows/ci.yml)
[![License: Apache](https://img.shields.io/badge/License-Apache%202.0-yellow.svg)](LICENSE)
![Rust](https://img.shields.io/badge/Rust-1.95%2B-orange?logo=rust&logoColor=white)

The daemon of [Hedgehog Panel](https://github.com/Batacek/HedgehogPanel), a server management panel written in C#. A daemon runs on every machine the panel manages. The panel pairs with it, checks on it and, later, will use it to run server processes.

> [!WARNING]
> **This is early work and not ready to use.** Pairing with a panel, the handshake and the host's load work. Starting and stopping servers does not exist yet. There is **no TLS** and **no rate limiting**, so the daemon must only be reachable from a network you trust. See [SECURITY.md](SECURITY.md) for what is missing.

## What works

| | |
| --- | --- |
| Pairing | A panel pairs with a one-time code and receives a token. One daemon can be paired with several panels. |
| Authentication | Every call except the public check and the pairing itself has to carry the token and the panel's UUID. |
| Handshake | The panel confirms which daemon it talks to and whether the protocol versions fit. |
| Host load | CPU, memory and the number of processes, for a panel with full access. |
| Not yet | `StartServer`, `StopServer` and `GetServerStatus` answer `UNIMPLEMENTED`. The settings for TLS, rate limiting, discovery, cgroups and metrics retention do nothing. |

## Build and run

You need Rust 1.95 or newer. Nothing else: the protocol compiler comes with the build.

```bash
cargo run
```

The daemon reads `daemon.toml` from the current directory, or the file given with `--config`. It keeps its state in `./data`, in a SQLite database it creates, and listens on `127.0.0.1:50051`. Add `--debug` for more logging.

### Pairing with a panel

A daemon that has no panel paired yet prints a one-time code every time it starts:

```
No panel is paired yet. Pairing code: K7QM-3XRA (valid until 2026-11-21 16:22:50 UTC, single use). ...
```

The code is also written to `./data/pairing-code`, readable by the daemon's own account only. Enter it in the panel when you pair the node (see [Connecting a daemon to the panel](https://github.com/Batacek/HedgehogPanel#connecting-a-daemon-to-the-panel)).

- A code is valid for 15 minutes and works once. Case and the dash do not matter.
- To get a new code, run `cargo run -- pair`, or `hedgehog-daemon pair` for an installed binary. It replaces any unused code.
- Five wrong codes discard the current code, so it cannot be guessed by trying. Issue a new one.
- Pairing the same panel again gives it a new token, and the old token stops working.

A panel that has lost its identity, for example after it was reinstalled, still has a valid token but presents a different UUID. The daemon then lets it do a handshake and nothing else, until it is paired again with a new code.

## Configuration

`daemon.toml` documents every setting. Only these have an effect so far:

| Setting | Default | Meaning |
| --- | --- | --- |
| `daemon.log_level` | `info` | Log level, overridden by `--debug` |
| `server.grpc_address` | `127.0.0.1` | Address to listen on. The daemon has no TLS, so keep it on loopback or a private network |
| `server.grpc_port` | `50051` | Port to listen on |
| `storage.sqlite_path` | `./data/daemon.db` | The database, and the directory the pairing code is written to |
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
