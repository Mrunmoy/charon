# `charon::udp`

Layer-4 UDP header codec, IPv4 pseudo-header checksum, endpoint demultiplexer, and datagram transmitter.

## Implemented RFCs
- [RFC 768 — User Datagram Protocol](https://www.rfc-editor.org/rfc/rfc768)
- [RFC 1122 §4.1 — Requirements for Internet Hosts: UDP](https://www.rfc-editor.org/rfc/rfc1122#section-4.1)
- [RFC 6056 — Port Randomization Recommendations](https://www.rfc-editor.org/rfc/rfc6056)
- [RFC 8085 — UDP Usage Guidelines](https://www.rfc-editor.org/rfc/rfc8085)

## Key Components
- [`header.hpp`](include/charon/udp/header.hpp): 8-byte UDP header parser/serializer, IPv4 pseudo-header checksum (`0x0000 -> 0xFFFF` TX mapping, optional `0x0000` RX checksum acceptance over IPv4), and strict length validation.
- [`udp_layer.hpp`](include/charon/udp/udp_layer.hpp): Fixed-capacity (`k_max_endpoints = 8`) endpoint table supporting exact-IP and wildcard (`0.0.0.0`) bindings, ephemeral port allocation (`49152–65535`, optionally randomized via `pal::entropy_source`), and both span-based (`send`) and zero-copy (`send_buffer`) TX paths.
