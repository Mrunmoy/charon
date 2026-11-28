# `charon::icmpv6`

Zero-allocation ICMPv6 Echo, Neighbor Discovery (NDP), and Stateless Address Autoconfiguration (SLAAC + DAD) module.

## RFC References

- [RFC 4443 — Internet Control Message Protocol (ICMPv6) for IPv6](https://www.rfc-editor.org/rfc/rfc4443)
- [RFC 4861 — Neighbor Discovery for IP version 6 (IPv6)](https://www.rfc-editor.org/rfc/rfc4861)
- [RFC 4862 — IPv6 Stateless Address Autoconfiguration (SLAAC)](https://www.rfc-editor.org/rfc/rfc4862)

## Key Components

- [`message.hpp`](include/charon/icmpv6/message.hpp): RFC 4443 §2.3 checksum compute/verify over the IPv6 pseudo-header, common header parser, and RFC 4861 §4.6 NDP option codec (SLLAO, TLLAO, Prefix Information, MTU) with mandatory zero-length option rejection.
- [`icmpv6_layer.hpp`](include/charon/icmpv6/icmpv6_layer.hpp): Implements both `ipv6::protocol_handler` (Next Header 58) and `ipv6::neighbor_resolver`:
  - Automatic Echo Request/Reply (`ping6`) with `icmpv6_observer` notifications.
  - 16-entry LRU Neighbor Cache + 4-slot pending TX queue with automatic NS/NA resolution and Hop Limit == 255 enforcement.
  - Full SLAAC + DAD lifecycle (`start_slaac()` -> link-local DAD -> RS -> RA default router & `/64` prefix -> global DAD).
