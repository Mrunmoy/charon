# Charon Progress Log

## Current Status
- **Completed Milestones:**
  - **Milestone 0 — Investigation & Foundation:** Complete (PR #1)
  - **Milestone 1 — Core Infrastructure:** Complete (PR #1 — `charon::core`, `charon::pal`, `charon::netif`)
  - **Milestone 2 — Basic IPv4 Networking:** Complete (PR #2 `charon::eth`, PR #3 `charon::arp`, PR #4 `charon::ipv4`, PR #5 `charon::icmp` + `linux_tap_ping` example; 32/32 tests passing, 19.3 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 3 — UDP:** Complete (PR #6 `charon::udp`, RFC 768 / 1122 §4.1 / 6056 / 8085; 35/35 tests passing, 22.0 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 4 — Network Configuration:** In progress (PR #7 `charon::acd` merged, PR #8 `charon::dhcp` merged, PR #9 `feat/m4-dns` — `charon::dns`, RFC 1034/1035/2181/2308/4343/6891)
- **Next Milestone:** Milestone 5 — TCP (`charon::tcp`, RFC 9293 / 5681 / 6298 / 7323 / 5961)
- **Last Updated:** 2026-11-29

## Exact Next Actions
1. Review and merge PR #9 (`feat/m4-dns`).
2. Start **Milestone 5 — TCP** (`feat/m5-tcp`).
