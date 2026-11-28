# `charon::http`

Zero-allocation RFC 9110 / RFC 9112 HTTP/1.1 request serializer and streaming response parser.

## RFC References

- [RFC 9110 — HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [RFC 9112 — HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112)

## Key Components

- [`codec.hpp`](include/charon/http/codec.hpp):
  - `write_request()`: serializes HTTP/1.1 requests with `Host:` and `Content-Length:` while rejecting CR/LF header injection.
  - `parse_response()`: zero-copy incremental header parser (`would_block` until `\r\n\r\n`), ASCII case-insensitive `find_header()`, whitespace-before-colon rejection (RFC 9112 §5.1), and simultaneous `Transfer-Encoding: chunked` + `Content-Length` smuggling rejection (RFC 9112 §6.3).
