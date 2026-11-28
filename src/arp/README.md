# `charon::arp`

RFC 826 Ethernet/IPv4 Address Resolution Protocol cache, responder, and bounded pending-packet queue.

## Components

- `packet.hpp` / `packet.cpp` — Bounds-checked 28-byte Ethernet/IPv4 ARP packet parser and serializer (`parse_packet`, `write_packet`).
- `arp_layer.hpp` / `arp_layer.cpp` — Fixed-capacity static neighbor cache (`k_max_entries = 16` with LRU eviction), bounded pending TX queue (`k_max_pending = 4`), retry/expiration service, and `eth::ethertype_handler` integration.

## References

- [RFC 826 — An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826.txt)
- [Dev Journal](../../docs/journal/m2-arp.md)
