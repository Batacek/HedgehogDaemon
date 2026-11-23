# Security

The daemon is in early development and **is not ready for production use**. Read the list of what is missing before you run it anywhere that others can reach.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting: on the repository's **Security** tab, choose **Report a vulnerability**. Describe what you found and how to reproduce it, and leave out real tokens and pairing codes. Only the latest commit on `master` is supported.

## What is missing

The daemon should only be reachable from a network you trust, such as a private network or a VPN. By default it listens on `127.0.0.1` only.

- **No TLS.** The connection to the panel is plain HTTP/2. Anyone who can read the traffic can read the token a panel presents. `tls_mode`, `tls_cert_path` and `tls_key_path` in `daemon.toml` are accepted but do nothing.
- **No rate limiting.** `rate_limit_rpm` does nothing. The only protection against guessing is that five wrong pairing codes discard the current code.
- **No encryption at rest.** The SQLite database is a plain file. Tokens and pairing codes are stored only as SHA-256 hashes, but the list of paired panels and the daemon's UUID are readable by anyone who can read the file. The current pairing code is also in `./data/pairing-code`; on Unix only the daemon's own account can read it, on Windows the file keeps the permissions of its directory.
- **`allowed_ip` is unused.** The column in `trusted_panels` exists for restricting a panel to an address, and nothing reads it.
- **Old pairings are not cleaned up.** When a panel pairs again under a new UUID, the entry for the old UUID stays, and so does its token. There is no way yet to remove a panel.

## What is in place

- Every call except the public health check and the pairing itself needs `authorization: Bearer <token>` and `x-panel-uuid`. A call that does not is turned away before it reaches a service, and so is any method added later until it is deliberately opened.
- Tokens are 32 random bytes from the operating system, and pairing codes are eight characters from the operating system's random source. A code is valid for 15 minutes and works once.
- A valid token presented under another panel UUID, which is what a reinstalled panel looks like, may only handshake. It cannot read the load of the host or do anything else until it is paired again with a new code.
- Pairing requests are checked for shape before they are looked at, and the panel's display name cannot contain control characters that could forge log lines.
