# `charon::eth`

RFC 894 Ethernet II header codec, MAC destination filtering, EtherType dispatch, and zero-copy TX framing.

## Components

- `frame.hpp` — Inline bounds-checked 14-byte Ethernet II (and 802.1Q VLAN) header parser and serializer (`parse_header`, `write_header`). Rejects truncated frames and IEEE 802.3 length fields (`< 0x0600`).
- `ethernet_layer.hpp` / `ethernet_layer.cpp` — Fixed-capacity static `ethertype_handler` table (`k_max_handlers = 8`), unicast/broadcast/multicast/promiscuous RX filtering, zero-copy headroom TX encapsulation, and 60-byte minimum frame zero-padding.

## References

- [RFC 894 — Transmission of IP Datagrams over Ethernet Networks](https://www.rfc-editor.org/rfc/rfc894.txt)
- [RFC 2464 — Transmission of IPv6 Packets over Ethernet Networks](https://www.rfc-editor.org/rfc/rfc2464.txt)
- [Dev Journal](../../docs/journal/m2-ethernet.md)
