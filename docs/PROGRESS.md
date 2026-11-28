# Charon Progress Log

## Current Status
- **Completed Milestones:**
  - **Milestone 0 — Investigation & Foundation:** Complete (PR #1)
  - **Milestone 1 — Core Infrastructure:** Complete (PR #1 — `charon::core`, `charon::pal`, `charon::netif`)
  - **Milestone 2 — Basic IPv4 Networking:** Complete (PR #2 `charon::eth`, PR #3 `charon::arp`, PR #4 `charon::ipv4`, PR #5 `charon::icmp` + `linux_tap_ping` example; 32/32 tests passing, 19.3 KiB `-Os` flash, 0 forbidden symbols)
- **Next Milestone:** Milestone 3 — UDP (`charon::udp`, RFC 768 / 8085)
- **Last Updated:** 2026-11-29

## Exact Next Actions
1. Merge PR #5 (`feat/m2-icmp`) after CI + on-demand Claude review pass.
2. Start **Milestone 3 — UDP** (`feat/m3-udp`): RFC 768 header codec, IPv4 pseudo-header checksum, static endpoint table, async observer API, virtual-wire UDP echo integration tests.
3. Proceed to **Milestone 4** (`feat/m4-acd`, `feat/m4-dhcp`, `feat/m4-dns`) and **Milestone 5** (`feat/m5-tcp`).
