# Charon Progress Log

## Current Status
- **Completed Milestones:**
  - **Milestone 0 — Investigation & Foundation:** Complete
  - **Milestone 1 — Core Infrastructure:** Complete (17/17 tests passing on `host-debug` and `host-sanitizers`, `clang-format` clean, zero dynamic allocation / exception / RTTI symbols verified)
- **Next Milestone:** Milestone 2 — Basic IPv4 Networking (`charon::eth`, `charon::arp`, `charon::ipv4`, `charon::icmp`)
- **Last Updated:** 2026-11-28

## Completed Work
- **Milestone 0:**
  - Investigated HelixDrift coding standard, `.clang-format`, `.clang-tidy`, and CMake module macros.
  - Investigated `ms-os` (`hal/`, `kernel/`, `net/`, lwIP 2.2.0, ARM GCC 12.3.rel1, `IFrameDriver`/`INetEngine` seam, Zynq-7000 no-HW-RNG caveat).
  - Investigated `ms-runloop`, `ms-ringbuffer`, and `cpp/Apps/` event-driven / observer / static-pool patterns.
  - Created `tools/fetch_rfcs.py` and downloaded **74 authoritative RFCs** + JSON metadata + verified errata into `references/`.
  - Generated `docs/RFC_MANIFEST.md` and `references/manifest.json`.
  - Created `LICENSE` (MIT), `.gitignore`, `.clang-format` (C++20), `.clang-tidy`, `docs/CODING_STANDARD.md`.
  - Created CMake build system (`CMakeLists.txt`, `cmake/charon.cmake`, `CMakePresets.json`) and static allocation verifier (`tools/check_no_alloc.py`).
  - Froze architecture & governance docs (`ARCHITECTURE.md`, `DESIGN_DECISIONS.md`, `IMPLEMENTATION_PLAN.md`, `AGENT_TASKS.md`, `RFC_TRACEABILITY.md`, `MEMORY_BUDGET.md`, `TEST_STRATEGY.md`, `SECURITY_REVIEW.md`, `PERFORMANCE_REPORT.md`, `KNOWN_LIMITATIONS.md`, `COMPLIANCE_REPORT.md`).
- **Milestone 1:**
  - Implemented `charon::core`: `error`, `result<T>`, `byte_order`/`byte_reader`/`byte_writer`, RFC 1071 `checksum`, `ring_buffer`, `fixed_vector`, `object_pool`/`pool_lease`, `packet_buffer`/`packet_pool`/`packet_lease`, `event_bus`, `timer_scheduler`.
  - Implemented `charon::pal`: `monotonic_clock`, `entropy_source`, `frame_driver`, `logger`, `critical_section`, deterministic `mock_platform` (clock, entropy, frame driver with loss/corrupt/duplicate impairments), and `linux_platform` (`CLOCK_MONOTONIC`, `getrandom`, non-blocking `/dev/net/tun` TAP).
  - Implemented `charon::netif`: `mac_address`, `ipv4_address`, `network_interface`.
  - Verified all 17 tests pass under `host-debug` and `host-sanitizers` (ASan + UBSan), with `charon_no_dynamic_allocation` verifying zero forbidden symbols across all compiled static libraries.

## Exact Next Actions
1. Begin **Milestone 2 — Basic IPv4 Networking** (TDD):
   - `src/eth/` (`charon::eth`): Ethernet II framing (RFC 894), EtherType dispatch, MAC filtering.
   - `src/arp/` (`charon::arp`): ARP cache, request/reply, bounded pending TX queue, aging/retry (RFC 826).
   - `src/ipv4/` (`charon::ipv4`): IPv4 header parsing/serialization, checksum validation, subnet/broadcast routing (RFC 791, 919, 922, 6864).
   - `src/icmp/` (`charon::icmp`): ICMPv4 Echo Request/Reply and error handling (RFC 792, 6633, 6918).
2. Add two-peer virtual wire integration test (ARP + ICMP Echo end-to-end) and Linux TAP `ping` example/test.
3. Update `docs/RFC_TRACEABILITY.md` and `docs/MEMORY_BUDGET.md` with measured sizes.
