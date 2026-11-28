# `charon::netif`

Network interface abstraction separating Layer-2 frame drivers from Layer-3 addressing and configuration.

## Components

- `address.hpp` — Strongly typed `mac_address` and `ipv4_address` value types with broadcast, multicast, loopback, and subnet helpers.
- `network_interface.hpp` — Binds a `pal::frame_driver`, `core::packet_allocator`, and `core::event_publisher` via `interface_deps`; tracks link transitions, IPv4 configuration, RX packet leasing, TX, and per-interface stats.

## References

- [RFC 919 — Broadcasting Internet Datagrams](https://www.rfc-editor.org/rfc/rfc919.txt)
- [RFC 922 — Broadcasting Internet Datagrams in the Presence of Subnets](https://www.rfc-editor.org/rfc/rfc922.txt)
- [RFC 1112 — Host Extensions for IP Multicasting](https://www.rfc-editor.org/rfc/rfc1112.txt)
- [Dev Journal](../../docs/journal/m1-core-infrastructure.md)
