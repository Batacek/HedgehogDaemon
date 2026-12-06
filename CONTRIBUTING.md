# Contributing

Thank you for looking at the daemon. It is a personal project in early development, so it helps to talk before doing anything big: open an issue first and describe what you would like to change.

## Setting up

You need Rust 1.95 or newer. Then:

```bash
cargo build
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

All four have to pass, and CI runs them on every pull request. If `cargo fmt --check` complains, run `cargo fmt`. The generated protocol code under `src/grpc/hedgehog/` is rewritten by the build and is not committed.

## Making a change

- Branch from the current `master`, with a name like `feat-…`, `fix-…`, `test-…`, `docs-…` or `chore-…`.
- Add tests with the code they test. Unit tests sit next to the code. End-to-end tests that start a whole daemon and call it over gRPC are in `src/e2e.rs`.
- Keep a commit to one logical change, and ideally to one file. Write its message as a sentence in the imperative, such as ``Implement `Handshake` ``, with bullet points that say why the change is made.
- Describe the pull request in plain terms: what changes and why, how it was checked, and what is deliberately left out.

## The protocol

`proto/hedgehog.proto` is shared with the panel, which keeps an identical copy in [its repository](https://github.com/Batacek/HedgehogPanel). A change to it has to be made in both, with the version at the top of the file raised according to the rules written there, and with `PROTOCOL_VERSION` in `src/grpc/mod.rs` kept in step.

CI checks that both copies are identical (`.github/workflows/proto.yml`). A pull request into `master` that changes the protocol fails that check until the panel's `master` has the same change. Give such a pull request the `protocol-change` label, which turns the failure into a warning, and merge it together with the panel's.

## Security

Never put a token, a pairing code or a private key in a commit, an issue or a log you paste. To report a vulnerability, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

By contributing you agree that your work is licensed under the [Apache License 2.0](LICENSE), like the rest of the project.
