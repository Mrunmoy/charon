# Milestone 7 (2/2) — SNTPv4, HTTP/1.1 & TLS Transport Seam

## Architecture

```mermaid
flowchart LR
    SNTP["charon::sntp\n(RFC 4330)"] --> UDP["charon::udp"]
    HTTP["charon::http\n(RFC 9110 / 9112)"] --> TLS["charon::tls\n(Pluggable Boundary)"]
    TLS --> TCP["charon::tcp"]
    HTTP --> TCP
```

## Key Design Decisions

- **SNTPv4 Anti-Spoofing (RFC 4330 §5):** Each request transmits an entropy-backed 64-bit `orig_nonce` in `tx_ts` and rejects any reply whose `orig_ts`, source IP, or source port does not match, as well as Kiss-o'-Death (`stratum == 0`) and unsynchronized (`LI == 3`) replies.
- **HTTP/1.1 Smuggling & Injection Defenses (RFC 9112):** `write_request()` rejects CR/LF/NUL in target, host, and headers; `parse_response()` rejects whitespace before `:`, conflicting duplicate `Content-Length`, and simultaneous `Transfer-Encoding: chunked` + `Content-Length`.
- **Zero-Crypto Core TLS Seam:** `charon::tls` defines pure C++20 `noexcept` interfaces (`tls_session`, `tls_observer`, `ciphertext_transport`) so firmware can bind mbedTLS or wolfSSL without pulling crypto into `charon`'s flash footprint.
