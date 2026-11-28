# Charon Progress Log

## Current Status
- **Completed Milestones:**
  - **Milestone 0 — Investigation & Foundation:** Complete (PR #1)
  - **Milestone 1 — Core Infrastructure:** Complete (PR #1 — `charon::core`, `charon::pal`, `charon::netif`)
  - **Milestone 2 — Basic IPv4 Networking:** Complete (PR #2 `charon::eth`, PR #3 `charon::arp`, PR #4 `charon::ipv4`, PR #5 `charon::icmp` + `linux_tap_ping` example; 32/32 tests passing, 19.3 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 3 — UDP:** Complete (PR #6 `charon::udp`, RFC 768 / 1122 §4.1 / 6056 / 8085; 35/35 tests passing, 22.0 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 4 — Network Configuration:** Complete (PR #7 `charon::acd`, PR #8 `charon::dhcp`, PR #9 `charon::dns`; 51/51 tests passing, 36.9 KiB `-Os` flash, 0 forbidden symbols)
  - **Milestone 5 — TCP:** In progress (PR #10 `feat/m5-tcp-codec` — seq/header/options/RTO/NewReno; state machine in PR #11)
- **Next Milestone:** Milestone 5 (2/2 `charon::tcp` state machine), then Milestone 6 (`IPv6 / NDP / SLAAC`)
- **Last Updated:** 2026-11-29

## Exact Next Actions
1. Review and merge PR #10 (`feat/m5-tcp-codec`).
2. Implement PR #11 (`feat/m5-tcp-engine`): RFC 9293/5961 TCP state machine, flow control, TIME-WAIT, and virtual-wire impairment tests.
