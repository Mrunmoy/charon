# `charon::tls`

Header-only, zero-allocation TLS transport boundary interface for plugging external embedded TLS engines (mbedTLS, wolfSSL, BearSSL) over `charon::tcp` without introducing cryptographic dependencies into the core stack.

## RFC References

- [RFC 8446 — The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446)
- [RFC 6066 — Transport Layer Security (TLS) Extensions (SNI)](https://www.rfc-editor.org/rfc/rfc6066)

## Key Components

- [`tls_session.hpp`](include/charon/tls/tls_session.hpp): `tls_state`, `tls_config` (SNI + peer verification), `tls_observer`, `ciphertext_transport`, and `tls_session`.
