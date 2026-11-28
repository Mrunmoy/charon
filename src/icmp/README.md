# `charon::icmp`

RFC 792 / RFC 6633 / RFC 6918 ICMPv4 Echo Request/Reply and error message handling.

## Components

- `packet.hpp` / `packet.cpp` — Bounds-checked 8-byte ICMPv4 header parser and serializer with full-message RFC 1071 checksum calculation and verification.
- `icmp_layer.hpp` / `icmp_layer.cpp` — Echo responder (ignoring broadcast/multicast requests per RFC 1122 §3.2.2.6), Echo client (`send_echo_request` + `echo_reply_observer`), and silent rejection of deprecated types (RFC 6633 Source Quench, RFC 6918).

## References

- [RFC 792 — Internet Control Message Protocol](https://www.rfc-editor.org/rfc/rfc792.txt)
- [RFC 1122 — Requirements for Internet Hosts](https://www.rfc-editor.org/rfc/rfc1122.txt)
- [RFC 6633 — Deprecation of ICMP Source Quench Messages](https://www.rfc-editor.org/rfc/rfc6633.txt)
- [RFC 6918 — Formally Deprecating Some ICMPv4 Message Types](https://www.rfc-editor.org/rfc/rfc6918.txt)
- [Dev Journal](../../docs/journal/m2-icmp.md)
