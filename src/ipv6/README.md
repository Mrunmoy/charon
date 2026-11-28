# `charon::ipv6`

Zero-allocation Layer-3 IPv6 header codec, extension header walker, and packet dispatcher/transmitter.

## RFC References

- [RFC 8200 — Internet Protocol, Version 6 (IPv6) Specification](https://www.rfc-editor.org/rfc/rfc8200)
- [RFC 4291 — IP Version 6 Addressing Architecture](https://www.rfc-editor.org/rfc/rfc4291)
- [RFC 2464 — Transmission of IPv6 Packets over Ethernet Networks](https://www.rfc-editor.org/rfc/rfc2464)
- [RFC 5095 — Deprecation of Type 0 Routing Headers in IPv6](https://www.rfc-editor.org/rfc/rfc5095)

## Key Components

- [`netif::ipv6_address`](../netif/include/charon/netif/address.hpp): 128-bit IPv6 address type with Modified EUI-64 link-local derivation, solicited-node multicast computation (`ff02::1:ffXX:XXXX`), Ethernet multicast MAC mapping (`33:33:...`), and bit-exact prefix matching.
- [`header.hpp`](include/charon/ipv6/header.hpp): Fixed 40-byte IPv6 base header parse/serialize, RFC 8200 §4 extension header walker (Hop-by-Hop, Destination Options, Routing, Fragment, No Next Header), and RFC 8200 §8.1 upper-layer pseudo-header checksum helper.
- [`ipv6_layer.hpp`](include/charon/ipv6/ipv6_layer.hpp): EtherType `0x86DD` handler with 8-slot static Next Header dispatch table, multicast source rejection, destination filtering (including solicited-node multicast for DAD), source address selection, on-link/gateway routing, and an abstract `neighbor_resolver` seam for Neighbor Discovery (`charon::ndp`).
