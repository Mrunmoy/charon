# `charon::ipv4`

RFC 791 IPv4 header codec, RX validation/trimming, subnet/gateway routing, ARP integration, and static protocol dispatch.

## Components

- `header.hpp` / `header.cpp` — Bounds-checked IPv4 header parser/serializer (`parse_header`, `write_header`), RFC 1071 header checksum validation, RFC 1112 multicast MAC mapping (`multicast_mac_for`), and IPv4 pseudo-header helper (`add_pseudo_header`).
- `ipv4_layer.hpp` / `ipv4_layer.cpp` — Static protocol dispatch table (`k_max_handlers = 8`), broadcast/multicast/unicast destination filtering, Ethernet pad trimming, subnet/gateway next-hop routing with ARP resolution and pending-queue handoff.

## References

- [RFC 791 — Internet Protocol](https://www.rfc-editor.org/rfc/rfc791.txt)
- [RFC 919 — Broadcasting Internet Datagrams](https://www.rfc-editor.org/rfc/rfc919.txt)
- [RFC 922 — Broadcasting Internet Datagrams in the Presence of Subnets](https://www.rfc-editor.org/rfc/rfc922.txt)
- [RFC 1122 — Requirements for Internet Hosts](https://www.rfc-editor.org/rfc/rfc1122.txt)
- [RFC 6864 — Updated Specification of the IPv4 ID Field](https://www.rfc-editor.org/rfc/rfc6864.txt)
- [Dev Journal](../../docs/journal/m2-ipv4.md)
