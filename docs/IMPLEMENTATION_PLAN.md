# Charon Implementation Plan

Every milestone leaves the repository buildable, formatted, warning-free, allocation-free (verified by `check_no_alloc.py`), and passing all host tests.

## Milestone 0 — Investigation & Foundation (Current)
- [x] Inspect HelixDrift coding standard, `ms-os` PAL/OSAL/HAL/lwIP, `ms-runloop`, `ms-ringbuffer`, `cpp/Apps`.
- [x] Acquire complete authoritative RFC corpus (74 RFCs + metadata + verified errata) into `references/`.
- [x] Establish `.clang-format`, `.clang-tidy`, `docs/CODING_STANDARD.md`, MIT `LICENSE`, CMake build system, GTest integration, and `tools/check_no_alloc.py`.
- [x] Freeze common architecture, shared contracts, memory model, traceability framework, and agent task breakdown.

## Milestone 1 — Core Infrastructure (TDD)
- `charon::core`:
  - `error` and `result<T>` (no exceptions, `[[nodiscard]]`).
  - `byte_order`, `byte_reader`, `byte_writer` (bounds-checked, endian-safe).
  - `checksum` (RFC 1071 Internet checksum + incremental helpers).
  - Static containers: `ring_buffer<T, Capacity>` (SPSC / single-thread), `fixed_vector<T, Capacity>`, `object_pool<T, Capacity>`.
  - `packet_buffer`, `packet_pool`, RAII `packet_lease` (headroom/tailroom, alignment, zero-copy pull/push).
  - `event_bus` (bounded static queue, `std::variant` events, observer registration, non-recursive dispatch).
  - `timer_scheduler` (bounded static slots, one-shot/periodic, wraparound-safe).
- `charon::pal`:
  - `monotonic_clock`, `entropy_source`, `frame_driver`, `logger`, `critical_section`.
  - Host test mocks (`mock_clock`, `mock_entropy`, `mock_frame_driver` / in-memory virtual wire with loss/corruption/reordering).
  - Linux TAP adapter (`linux_tap_driver` + `linux_clock` + `linux_entropy`).
- `charon::netif`:
  - `network_interface` abstraction (L2/L3 separation, MAC, MTU, link state, stats).
- **Acceptance:** Full unit tests, ASan/UBSan clean, `charon_no_dynamic_allocation` passes, initial measured `MEMORY_BUDGET.md`.

## Milestone 2 — Basic IPv4 Networking (TDD)
- `charon::eth`: Ethernet II framing (RFC 894), EtherType dispatch, MAC filtering, broadcast/multicast.
- `charon::arp`: ARP cache, request/reply, pending TX queue, aging/retransmission (RFC 826).
- `charon::ipv4`: IPv4 parsing/serialization, checksum, validation, routing/subnet/broadcast (RFC 791, 919, 922, 6864), bounded reassembly.
- `charon::icmp`: ICMPv4 Echo Request/Reply and error generation/handling (RFC 792, 6633, 6918).
- **Acceptance:** Unit tests, simulated peer tests, Linux TAP `ping` interoperability, RFC traceability updated.

## Milestone 3 — UDP (TDD)
- `charon::udp`: UDP parsing/serialization, pseudo-header checksum (RFC 768, 8085), static endpoint table, async observer API.
- **Acceptance:** Unit tests, exhaustion tests, Linux TAP `netcat`/Python UDP interoperability.

## Milestone 4 — Network Configuration (TDD)
- `charon::acd`: IPv4 Address Conflict Detection (RFC 5227).
- `charon::dhcp`: DHCPv4 client state machine (RFC 2131, 2132, 3396, 4361, 6842).
- `charon::dns`: Async DNS resolver, bounded cache + negative caching, EDNS(0) (RFC 1034, 1035, 2181, 2308, 4343, 6891).
- **Acceptance:** Full state-machine TDD tests, simulated server/impairment tests, Linux TAP interop.

## Milestone 5 — TCP (TDD)
- `charon::tcp`: RFC 9293 state machine (client & server), 32-bit wraparound-safe sequence arithmetic, Karn/Jacobson RTO (RFC 6298), flow control & persist timer, NewReno congestion control (RFC 5681, 6582), MSS/Window Scale/Timestamps (RFC 7323), SACK & loss recovery (RFC 2018, 6675), blind-attack robustness (RFC 5961), TIME-WAIT, out-of-order reassembly.
- **Acceptance:** Exhaustive state/impairment/wraparound TDD tests, Linux TAP `netcat`/`iperf3` interop, parser fuzzing.

## Milestone 6 — IPv6 (TDD)
- `charon::ipv6`, `charon::icmpv6`, `charon::ndp`, `charon::slaac`, `charon::dhcpv6`, `charon::mld` (RFC 8200, 8201, 4291, 5952, 4443, 4861, 4862, 6724, 9915, 9777).

## Milestone 7 — Advanced Features
- 802.1Q VLAN, multi-interface routing, IGMPv2/v3 (RFC 2236, 9776), AutoIP (RFC 3927), SNTP (RFC 5905), HTTP/1.1 (RFC 9110, 9112), MQTT, TLS 1.3 integration abstraction (RFC 9846), HW checksum offload & DMA hooks.

## Milestone 8 — Production Hardening
- Full RFC compliance & traceability audit, LibFuzzer/AFL harnesses for all parsers, independent security review, throughput/latency profiling, soak tests, embedded ARM cross-compile & `ms-os` integration verification, complete examples.
