# Security

The daemon is in early development and **is not ready for production use**. Read the list of what is missing before you run it anywhere that others can reach.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's private reporting: on the repository's **Security** tab, choose **Report a vulnerability**. Describe what you found and how to reproduce it, and leave out real tokens and pairing codes. Only the latest commit on `master` is supported.

## What is missing

Without rate limiting the daemon should not be reachable from networks you do not trust. By default it listens on `127.0.0.1` only.

- **No rate limiting.** `rate_limit_rpm` does nothing. The only protection against guessing is that five wrong pairing codes discard the current code.
- **No encryption at rest.** The SQLite database is a plain file. Tokens and pairing codes are stored only as SHA-256 hashes, but the list of paired panels and the daemon's UUID are readable by anyone who can read the file. The current pairing code is also in `./data/pairing-code`, and the generated TLS key in `./data/tls-key.pem`; on Unix only the daemon's own account can read them, on Windows the files keep the permissions of their directory.
- **`allowed_ip` is unused.** The column in `trusted_panels` exists for restricting a panel to an address, and nothing reads it.
- **Old pairings are not cleaned up.** When a panel pairs again under a new UUID, the entry for the old UUID stays, and so does its token. There is no way yet to remove a panel.

## What is in place

- **TLS 1.3** on every connection unless `tls_mode = "disabled"`. The daemon brings its own certificate and the panel pins the certificate's public key when it pairs. The third part of the pairing code is an HMAC of that key, keyed with the code's secret part. The panel checks the key it sees against it before it sends the secret part. Someone in between cannot compute a matching check for their own key without the secret, so they get one blind guess per pairing attempt (one in 923,521). A wrong guess makes the panel stop without sending anything.

- Every call except the public health check and the pairing itself needs `authorization: Bearer <token>` and `x-panel-uuid`. A call that does not is turned away before it reaches a service, and so is any method added later until it is deliberately opened.
- Tokens are 32 random bytes from the operating system, and pairing codes are eight characters from the operating system's random source. A code is valid for 15 minutes and works once.
- A valid token presented under another panel UUID, which is what a reinstalled panel looks like, may only handshake. It cannot read the load of the host or do anything else until it is paired again with a new code.
- gRPC reflection, which lists the daemon's calls for development tools, is off unless `server.reflection` is `true`. Even then it answers only a paired panel with full access.
- Pairing requests are checked for shape before they are looked at, and the panel's display name cannot contain control characters that could forge log lines.

## Cryptography

**Post-quantum**

| Part | Choice | Why it holds up |
| --- | --- | --- |
| Key exchange | Hybrid `X25519MLKEM768` (ML-KEM-768, FIPS 203, combined with X25519) | Traffic recorded today cannot be decrypted later with a quantum computer. As a hybrid it stays as strong as X25519 even if ML-KEM were ever broken. |
| Encryption of the traffic | AES-256-GCM or ChaCha20-Poly1305 | Quantum attacks on symmetric ciphers at best halve their strength, and 256-bit keys leave a wide margin. AES-128-GCM is not offered. |
| Pinned fingerprint, stored hashes | SHA-256 | Known quantum algorithms do not make finding a matching SHA-256 hash practical. |
| Key check in the pairing code | HMAC-SHA256 keyed with the code's secret part | A symmetric construction. What limits it is its four characters, not quantum computers. |

**Not post-quantum yet: the certificate's signature (ECDSA P-256 with SHA-256)**

- **Support is not mature.** Post-quantum certificates (ML-DSA, FIPS 204) are not yet dependably supported by everything this needs: generating them, accepting them in rustls, and validating them in the panel.
- **The risk is different.** A signature only proves who is answering, at the moment the connection is made. Breaking it later reveals nothing about recorded traffic: an attacker would need a working quantum computer during the connection itself, while for the key exchange recording the traffic today is enough.
- **Moving later stays possible.** Switching to ML-DSA changes the key and its fingerprint, so paired panels would have to pin the new key. It is revisited once support is dependable.

**Fallback to the classical key exchange.** Only the hybrid is post-quantum, and a client needs a TLS library that supports ML-KEM to offer it (OpenSSL 3.5 or newer for the panel). By default the daemon accepts plain `X25519` from older clients and logs a warning; `tls_require_post_quantum = true` accepts only the hybrid.
