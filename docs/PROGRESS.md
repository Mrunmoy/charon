# Charon Progress Log

## Current Status
- **Completed Milestones:**
  - **Milestone 0 — Investigation & Foundation:** Complete (PR #1)
  - **Milestone 1 — Core Infrastructure:** Complete (PR #1 — `charon::core`, `charon::pal`, `charon::netif`)
  - **Milestone 2 — Basic IPv4 Networking:** Complete (PR #2 `charon::eth`, PR #3 `charon::arp`, PR #4 `charon::ipv4`, PR #5 `charon::icmp` + `linux_tap_ping` example)
  - **Milestone 3 — UDP:** In progress (`feat/m3-udp` — `charon::udp`, RFC 768 / 1122 §4.1 / 6056 / 8085)
- **Next Milestone:** Milestone 4 — Network Configuration (`charon::acd`, `charon::dhcp`, `charon::dns`)
- **Last Updated:** 2026-11-29

## Exact Next Actions
1. Review and merge `feat/m3-udp` (`charon::udp`).
2. Start **Milestone 4** stacked PRs: `feat/m4-acd` (RFC 5227), `feat/m4-dhcp` (RFC 2131/2132/3396), and `feat/m4-dns` (RFC 1034/1035/2181/2308/4343/6891).
3. Proceed to **Milestone 5 — TCP** (`feat/m5-tcp`).
