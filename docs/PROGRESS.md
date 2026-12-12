# Charon Progress Log

## Current Status
- **All 8 Roadmap Milestones Complete!**
  - **Milestone 0 — Investigation & Foundation:** Complete (PR #1)
  - **Milestone 1 — Core Infrastructure:** Complete (PR #1 — `charon::core`, `charon::pal`, `charon::netif`)
  - **Milestone 2 — Basic IPv4 Networking:** Complete (PR #2 `charon::eth`, PR #3 `charon::arp`, PR #4 `charon::ipv4`, PR #5 `charon::icmp` + `linux_tap_ping`)
  - **Milestone 3 — UDP:** Complete (PR #6 `charon::udp`)
  - **Milestone 4 — Network Configuration:** Complete (PR #7 `charon::acd`, PR #8 `charon::dhcp`, PR #9 `charon::dns`)
  - **Milestone 5 — TCP:** Complete (PR #10 `charon::tcp` primitives + PR #11 `tcp_layer` engine)
  - **Milestone 6 — IPv6, ICMPv6, NDP & SLAAC:** Complete (PR #12 `charon::ipv6` + PR #13 `charon::icmpv6`)
  - **Milestone 7 — Advanced Embedded Protocols:** Complete (PR #14 802.1Q VLAN + `charon::igmp`, PR #15 `charon::sntp`, `charon::http`, `charon::tls`)
  - **Milestone 8 — Hardening, Fuzzing & RTOS Integration:** Complete (PR #16 — `fuzz/`, `pal::rtos`, `arm-cortex-m4.cmake`, `PERFORMANCE_REPORT.md`, `SECURITY_REVIEW.md`)
  - **Post-M8 — ARM Cortex-M4F Nix Cross-Compile, lwIP 2.2.0 Benchmarks & Hot-Path Optimizations:** Complete (PRs #17–#26 — `flake.nix`, ILP32 no-alloc checks, `benchmarks/`, dual-accumulator checksum, in-place RFC 1624 ICMP Echo Reply, zero-copy ARP Reply, inline hot-path codecs & `poll_rx`, O(1) ETH/IPv4/UDP/ARP caches; `40,770 B` / `39.8 KiB` ARM flash, `0 B` static RAM, 106/106 tests)
  - **Protocol Expansion, Conformance & Dual TLS Integration:** Complete (PRs #27–#33 — RFC conformance suite, IPv4 fragmentation/reassembly, full IPv6/UDP6/TCP6, MQTT 3.1.1 QoS 0/1, mDNS/DNS-SD, Mbed TLS 3.6.3 & wolfSSL 5.7.6 TLS 1.3 integrations + benchmarks; 149/149 unit tests, 0 dynamic allocation symbols across all 19 host archives)
  - **Charon NetLab (Independent Real-Network Validation & Soak Laboratory):** Complete (PRs #34–#41)
    - **M1 (PR #34):** Standalone `charon_device` over Linux TAP + rootless `unshare -Unr` Linux kernel interop (ARP, ICMPv4 64 B + fragmented 3000 B, UDP, bidirectional & 4×16 KiB concurrent TCP — 7/7 PASS).
    - **M2 (PR #35):** TCP reliability suite + `tc netem` fault injection (loss, duplication, reordering, jitter, rate caps, 1.2s blackhole, 200ms link flap, small-window RX stall, TCB exhaustion recovery — 10/10 PASS) + `set_recv_paused` RX flow control.
    - **M3 (PR #36):** Dual-stack IPv6 (NDP, ICMPv6, UDPv6, TCPv6), 802.1Q VLAN 100, DHCPv4 + DNS vs `dnsmasq`, mDNS/DNS-SD + IGMPv2, HTTP/1.1, SNTPv4, Mbed TLS 3.6.3 & wolfSSL 5.7.6 vs OpenSSL, MQTT 3.1.1 QoS 1 vs `mosquitto` (14/14 PASS in Docker). Caught and fixed a real-world RFC 9293 §3.10.7.4 zero-window persist probe ACK bug under packet loss.
    - **M4 (PR #37):** Multi-stage digest-pinned Ubuntu 24.04 Docker NetLab (`--network=none`, non-privileged) + unified `netlab/run.py` CLI (31/31 PASS, 0 skipped).
    - **M5 (PR #38):** Multi-device scale orchestrator (`1 → 1023` single-bridge `BR_MAX_PORTS` limit; verified locally up to **200 concurrent `charon_device` instances** ready in `0.15s`, `3.7 MiB` median RSS/device, 0 pool/TCB/UDP/table leaks).
    - **M6 (PR #39):** Equivalent standalone `lwIP 2.2.0` (`NO_SYS=1`) virtual device (`lwip_device`) over the exact same Linux TAP PAL driver + head-to-head real-network comparison + bidirectional direct `charon <-> lwIP` 32 KiB cross-stack TCP interop (4/4 PASS).
    - **M7 (PR #40):** Continuous soak runner (`--duration 15s|5m|1h|24h|0`), scheduled `tc netem` faults, independent host-side watchdog (liveness, stall, RSS drift), and zero-dependency standalone HTML + consolidated JSON reports (`netlab_report.html`; 15s 10-device soak verified `142.4 MiB` TCP / `29,655` conns + `118,591` UDP pkts, 0 corruptions, 0 leaks).
    - **M8 (PR #41):** `netlab-release` CMake preset, `aarch64-linux-gnu` toolchain, Raspberry Pi ARM64 Linux deployment & sizing guide (`netlab/docs/RASPBERRY_PI.md`), and nightly/manual extended NetLab CI tier (`.github/workflows/netlab-extended.yml`).
    - **ARM Cortex-M4F (`-Os`) Footprint:** `66,765 B` (`65.2 KiB`) Flash, `0 B` static RAM, 0 dynamic allocation / exception / RTTI symbols across all 18 Cortex-M4F archives (excludes host-only `libcharon_pal_linux.a`).
  - **Physical Embedded Ethernet Qualification (NUCLEO-F746ZG & PYNQ-Z2):** Complete (`e021422` — see [PHYSICAL_QUALIFICATION_REPORT.md](PHYSICAL_QUALIFICATION_REPORT.md))
    - **22/22 PASS** on both **NUCLEO-F746ZG** (216 MHz Cortex-M7, RMII MAC/DMA + LAN8742A, I/D-Cache + MPU `.dma_nc`) and **PYNQ-Z2** (650 MHz Cortex-A9, GEM0 + RTL8211E, MMU + L1/L2 Cache + `.dma_nc`): ARP, ICMPv4 (64 B / 1472 B / 3000 B frag), DHCP, NDP, ICMPv6 LL, unicast RA SLAAC, DNS, UDPv4/v6 + fragmented UDPv4, TCPv4/v6 + churn + backpressure, wire-level TCP OOO/RTO/zero-window, HTTP, HTTPS (Mbed TLS 3.6 TLS 1.2 & 1.3), pool exhaustion, and controlled link-bounce recovery.
    - **RTOS Finite Physical Qualification (NUCLEO-F746ZG):** **FreeRTOS** (`ARM_CM7/r0p1`), **Eclipse ThreadX** (`cortex_m7/gnu`), and **Zephyr** (`nucleo_f746zg`) all verified live over physical Ethernet via `charon::pal::rtos` with `0` dynamic heap allocations.
    - **Concurrent 8-Hour Physical Endurance (`28,800 s`):** Both NUCLEO-F746ZG (`565k` TCP + `565k` UDP pkts, `2.95M` Ethernet frames, `15/15` link bounces, `479/479` HTTPS checks) and PYNQ-Z2 (`566k` TCP + `568k` UDP pkts, `2.96M` Ethernet frames, `15/15` link bounces, `478/478` HTTPS checks) **PASSED** with **0 integrity errors, 0 leaks, 0 heap allocs, 0 DMA ownership errors, and 0 UART faults**.
    - **Build & Packaging Hardening:** Added `host-tsan` ThreadSanitizer preset and CMake `install()`/`export()` + standalone `find_package(charon REQUIRED)` consumer verification (`tools/ci/verify_installed_package.sh`).
- **Last Updated:** 2026-12-13

