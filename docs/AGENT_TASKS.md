# Charon Agent Task Decomposition & File Ownership

Changes to frozen shared contracts (`src/core/include/`, `src/pal/include/`, `src/netif/include/`) are coordinated exclusively by the Master Architect.

## Workstream Matrix

| Workstream | Permitted File Ownership | Primary Dependencies | Target Milestone |
|---|---|---|---|
| Architecture & Governance | `docs/`, `CMakeLists.txt`, `cmake/`, `tools/` | None | M0–M8 |
| Core & Memory | `src/core/` | None | M1 |
| Platform (PAL & Adapters) | `src/pal/` | `charon::core` | M1 |
| Network Interface | `src/netif/` | `charon::core`, `charon::pal` | M1 |
| Ethernet & VLAN | `src/eth/` | `charon::netif` | M2 / M7 |
| ARP & ACD | `src/arp/` | `charon::eth` | M2 / M4 |
| IPv4 | `src/ipv4/` | `charon::eth`, `charon::arp` | M2 |
| ICMPv4 | `src/icmp/` | `charon::ipv4` | M2 |
| UDP | `src/udp/` | `charon::ipv4` | M3 |
| DHCPv4 / DHCPv6 | `src/dhcp/` | `charon::udp`, `charon::netif` | M4 / M6 |
| DNS / mDNS | `src/dns/` | `charon::udp` | M4 / M7 |
| TCP | `src/tcp/` | `charon::ipv4`, `charon::ipv6` | M5 |
| IPv6 / ICMPv6 / NDP / SLAAC | `src/ipv6/`, `src/ndp/` | `charon::eth`, `charon::netif` | M6 |
| Multicast (IGMP / MLD) | `src/multicast/` | `charon::ipv4`, `charon::ipv6` | M6 / M7 |
| Socket Facade | `src/socket/` | `charon::udp`, `charon::tcp` | M3 / M5 |
| Examples | `examples/` | Public `charon::*` headers | M1–M8 |
| Security / Perf / Fuzzing | `fuzz/`, `bench/`, `docs/SECURITY_REVIEW.md`, `docs/PERFORMANCE_REPORT.md` | Public `charon::*` headers | M2–M8 |

## Phase Execution Status
- **Phase A (Parallel Investigation):** Complete (`ms-os`/lwIP, `ms-runloop`/`ms-ringbuffer`/HelixDrift CMake, RFC corpus).
- **Phase B (Common Architecture):** Complete (`v0.1.0-m0` contracts frozen in `docs/ARCHITECTURE.md`).
- **Phase C (Milestone 1 Implementation):** Ready to launch parallel workstreams for `src/core/`, `src/pal/`, and `src/netif/` once base `core/error.hpp` and `core/result.hpp` contracts are committed.
