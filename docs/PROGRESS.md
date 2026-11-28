# Charon Progress Log

## Current Status
- **Completed Milestones:**
  - **Milestone 0 — Investigation & Foundation:** Complete (PR #1)
  - **Milestone 1 — Core Infrastructure:** Complete (PR #1 — `charon::core`, `charon::pal`, `charon::netif`)
  - **Milestone 2 — Basic IPv4 Networking:** Complete (PR #2 `charon::eth`, PR #3 `charon::arp`, PR #4 `charon::ipv4`, PR #5 `charon::icmp` + `linux_tap_ping` example; 32/32 tests passing, 19.3 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 3 — UDP:** Complete (PR #6 `charon::udp`, RFC 768 / 1122 §4.1 / 6056 / 8085; 35/35 tests passing, 22.0 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 4 — Network Configuration:** Complete (PR #7 `charon::acd`, PR #8 `charon::dhcp`, PR #9 `charon::dns`; 51/51 tests passing, 36.9 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 5 — TCP:** Complete (PR #10 `charon::tcp` primitives + PR #11 `tcp_layer` engine; 65/65 tests passing, 0 forbidden symbols)
  - **Milestone 6 — IPv6, ICMPv6, NDP & SLAAC:** Complete (PR #12 `charon::ipv6` + PR #13 `charon::icmpv6`)
- **Next Milestone:** Milestone 7 — Advanced Embedded Protocols (802.1Q VLAN, IGMPv2, SNTPv4, HTTP/1.1, TLS seam)
- **Last Updated:** 2026-11-29

## Exact Next Actions
1. Start **Milestone 7 (1/2) — IEEE 802.1Q VLAN & IGMPv2** (`feat/m7-vlan-igmp`): 802.1Q tagging in `charon::eth` and RFC 2236 IGMPv2 host membership in `charon::igmp`.
