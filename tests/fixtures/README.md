# Test fixtures

Real sessions, not synthetic bytes: `curl` talking to the Go HTTPS server in `tools/tlssrv/main.go` over a private
loopback, recorded with `aperture -w`, together with the TLS key log (`SSLKEYLOGFILE`) curl wrote.

| File | What it is |
|---|---|
| `tls12_gcm128` / `tls12_gcm256` / `tls12_chacha` | TLS 1.2 with ECDHE-ECDSA + AES-128-GCM / AES-256-GCM (SHA-384 PRF) / ChaCha20-Poly1305 |
| `tls13_aes128` / `tls13_aes256` / `tls13_chacha` | TLS 1.3 with each of the three AEAD suites |
| `h2_tls13`, `h2_tls12` | HTTP/2 (HPACK, DATA frames, a POST with form credentials; the second adds a gzip response) |
| `http1_post` | HTTP/1.1 over TLS 1.3 with a Basic `Authorization` header and a form POST |

The certificates are throwaway and self-signed, generated at server start, so the key logs unlock nothing real.
Regenerate with `tools/record_fixtures.sh` (instructions at the top of that script).
