# Charon Physical Ethernet Qualification Report

**Frozen Candidate Revision:** `e021422` (`feat/physical-ethernet-qualification`)  
**Qualification Date:** 2026-12-12 – 2026-12-13  
**Targets Qualified:**
1. **NUCLEO-F746ZG** — STM32F746ZG (ARM Cortex-M7 @ 216 MHz, onboard RMII ETH MAC/DMA + LAN8742A PHY + RJ45, ST-LINK/V2.1 `0670FF505453707867236025`)
2. **PYNQ-Z2** — Zynq-7020 XC7Z020 (ARM Cortex-A9 @ 650 MHz, onboard Gigabit GEM0 MAC/DMA + Realtek RTL8211E PHY + RJ45, FTDI FT2232HQ `0403:6010`)

---

## 1. Executive Summary

Charon's production C++20 network stack has completed full physical Ethernet qualification across two distinct embedded hardware architectures (Cortex-M7 MCU and Cortex-A9 SoC) with caches enabled, hardware DMA rings, zero dynamic heap allocation, and dual-stack IPv4/IPv6 + TLS 1.2/1.3:

- **Physical Capability Matrix:** **22/22 PASS (0 FAIL, 0 SKIP)** on **NUCLEO-F746ZG** and **22/22 PASS (0 FAIL, 0 SKIP)** on **PYNQ-Z2**.
- **Runtime Environments:** Bare-metal qualified on both targets; **FreeRTOS** (`ARM_CM7/r0p1`), **Eclipse ThreadX** (`cortex_m7/gnu`), and **Zephyr** (`nucleo_f746zg`) finite physical Ethernet qualification passed on NUCLEO-F746ZG with zero heap allocations.
- **Concurrent 8-Hour Physical Endurance (Frozen Candidate `e021422`):**
  - **NUCLEO-F746ZG:** `28,800.19 s` monotonic elapsed, `565,143` TCP + `565,239` UDP verified packets (`777.1 MB` payload / `1.72 GB` wire across `2.95M` Ethernet frames), `3,856` TCP connections, `479/479` HTTPS checks, `928/928` fragmented 3000 B ICMPv4, `15/15` controlled link-bounce recoveries, `32/32` pool-exhaustion checks, **`0` integrity errors, `0` resource leaks, `0` heap allocations, `0` DMA ownership errors, `0` UART faults**.
  - **PYNQ-Z2:** `28,800.10 s` monotonic elapsed, `566,027` TCP + `567,708` UDP verified packets (`779.3 MB` payload / `1.73 GB` wire across `2.96M` Ethernet frames), `3,844` TCP connections, `478/478` HTTPS checks, `928/928` fragmented 3000 B ICMPv4, `15/15` controlled link-bounce recoveries, `32/32` pool-exhaustion checks, **`0` integrity errors, `0` resource leaks, `0` heap allocations, `0` DMA ownership errors, `0` UART faults**.
- **Core Stack Independence:** `src/` required **zero** board-specific or OS-specific modifications. Hephaestus v0.2.0 was consumed read-only strictly inside `hw_qual/pynq_z2/` as an optional board-support package; Charon remains independently consumable via `find_package(charon REQUIRED)` with zero mandatory external dependencies.

---

## 2. Firmware Provenance & Memory Footprint (Frozen Candidate `e021422`)

| Target | Build Type | ELF SHA-256 | `.text` (B) | `.data` (B) | `.bss` (B) | Memory Utilization | `check_no_alloc.py` |
| :--- | :--- | :--- | ---: | ---: | ---: | :--- | :--- |
| **NUCLEO-F746ZG** (Bare-Metal + Mbed TLS 3.6) | `MinSizeRel` | `8f597079d04495a2a2eab080524cdc8c5df6a8de2182c99b49e121be6ad30e7e` | 373,632 | 776 | 290,384 | FLASH `35.71%` (1 MB), DTCM `75.00%` (48 KB TLS pool + 16 KB stack), SRAM1 `98.32%` (240 KB), SRAM2 `2.34%` (`.dma_nc`) | **PASS** (23 archives) |
| **PYNQ-Z2** (Bare-Metal + Mbed TLS 3.6) | `MinSizeRel` | `6042b070b820b48467e1da64d76b0cbec5e3b74f226cdee13ca021730468db5f` | 623,256 | 2,084 | 4,371,712 | `4.77 MiB / 511 MiB` DDR (incl. 1 MiB `.dma_nc`, 256 KiB static Mbed TLS pool, 128 KiB SYS stack) | **PASS** (18 archives) |

### Cache Coherency & Hardware DMA Configuration
- **NUCLEO-F746ZG (Cortex-M7):** I-Cache and D-Cache enabled; MPU Region 0 maps SRAM2 (`0x2004C000`, 16 KB) as Normal Non-Cacheable (`TEX=001, C=0, B=0, XN=1`) for Ethernet DMA TX/RX descriptors (`.dma_nc`); cacheable 32-byte-aligned packet buffers in `.dma_buf` use explicit `DCCMVAC` (clean before TX DMA) and `DCIMVAC` (invalidate before/after RX DMA).
- **PYNQ-Z2 (Cortex-A9):** MMU, L1 I/D caches, and PL310 L2 cache enabled; `.dma_nc` (1 MiB) mapped Strongly-Ordered (`0x00000C12`) for GEM0 BDs; cacheable 32-byte-aligned packet buffers use explicit A9 `DCCMVAC` / `DCIMVAC` cache maintenance via Hephaestus v0.2.0.

---

## 3. Physical Capability Qualification Matrix (`22/22 PASS` on Both Targets)

Executed via `tools/hw_qual/run_qualification.py` over physical Ethernet (`enp0s31f6`, `192.168.8.0/24`) against controlled host endpoints (`192.168.8.243`) and targeted unicast raw-Ethernet peers (`docker --net=host --cap-add=NET_RAW` via `charon-netlab:latest`, zero broadcast/multicast pollution):

| # | Capability | NUCLEO-F746ZG (`192.168.8.112`) | PYNQ-Z2 (`192.168.8.194`) |
| :-: | :--- | :--- | :--- |
| 1 | ARP & ICMPv4 Echo (64 B) | **PASS** (5/5, p50 `0.183 ms`) | **PASS** (5/5, p50 `0.122 ms`) |
| 2 | ICMPv4 MTU (1472 B DF) | **PASS** (5/5, p50 `0.482 ms`) | **PASS** (5/5, p50 `0.442 ms`) |
| 3 | IPv4 Fragmentation & Reassembly (3000 B ICMP) | **PASS** (5/5, p50 `0.807 ms`) | **PASS** (5/5, p50 `0.707 ms`) |
| 4 | DHCPv4 Lease Acquisition | **PASS** (`192.168.8.112/24`) | **PASS** (`192.168.8.194/24`) |
| 5 | NDP (NS→NA) & ICMPv6 Link-Local Echo | **PASS** (`fe80::43:48ff:fe46:746`, 5/5, p50 `0.191 ms`) | **PASS** (`fe80::282a:e0ff:fe00:1515`, 5/5, p50 `0.158 ms`) |
| 6 | IPv6 SLAAC (Unicast RA) & ULA ICMPv6 Echo | **PASS** (`fd43:4852:4e00:0:43:48ff:fe46:746`, 3/3) | **PASS** (`fd43:4852:4e00:0:282a:e0ff:fe00:1515`, 3/3) |
| 7 | DNS Resolution E2E (Controlled Host `:5353`) | **PASS** (`charon.test.local → 192.168.8.243`, logged) | **PASS** (`charon.test.local → 192.168.8.243`, logged) |
| 8 | UDPv4 Echo Integrity (Seq + CRC32) | **PASS** (15/15, 0 corrupt) | **PASS** (15/15, 0 corrupt) |
| 9 | Fragmented UDPv4 Echo (2500 B & 3500 B) | **PASS** (6/6, 0 corrupt) | **PASS** (6/6, 0 corrupt) |
| 10 | UDPv6 Echo Integrity (ULA `:9000`, Seq + CRC32) | **PASS** (10/10, 0 corrupt) | **PASS** (10/10, 0 corrupt) |
| 11 | TCPv4 Echo Integrity (64 B–4096 B, Seq + CRC32) | **PASS** (5/5, 0 corrupt) | **PASS** (5/5, 0 corrupt) |
| 12 | TCPv6 Echo Integrity (ULA `:9001`, Seq + CRC32) | **PASS** (3/3, 0 corrupt) | **PASS** (3/3, 0 corrupt) |
| 13 | TCP Connection Churn & 16 KiB Backpressure | **PASS** (9/9 churn, 16 KiB pipelined OK) | **PASS** (9/9 churn, 16 KiB pipelined OK) |
| 14 | TCP Wire-Level Out-of-Order Reassembly | **PASS** (exact reassembly, `0.32 s`) | **PASS** (exact reassembly, `0.33 s`) |
| 15 | TCP Wire-Level RTO Retransmission | **PASS** (observed RTO `999.29 ms`) | **PASS** (observed RTO `1000.04 ms`) |
| 16 | TCP Wire-Level Zero-Window Hold & Resume | **PASS** (`0 B` sent at win=0; `268/268 B` after open) | **PASS** (`0 B` sent at win=0; `268/268 B` after open) |
| 17 | HTTP Server (`GET /status`, `POST /echo`) | **PASS** (200 OK, 512/512 B exact) | **PASS** (200 OK, 512/512 B exact) |
| 18 | HTTP Client E2E (`POST /cmd/http_client`) | **PASS** (200 OK, 1024 B verified) | **PASS** (200 OK, 1024 B verified) |
| 19 | HTTPS Server (Mbed TLS 3.6, TLS 1.2 & TLS 1.3) | **PASS** (TLS 1.2 + TLS 1.3 CA-verified) | **PASS** (TLS 1.2 + TLS 1.3 CA-verified) |
| 20 | HTTPS Client E2E (`verify_peer=true`, CA-verified) | **PASS** (200 OK, 1024 B on `:8443`) | **PASS** (200 OK, 1024 B on `:8443`) |
| 21 | Packet Pool Exhaustion & Zero-Leak Reclamation | **PASS** (`pool_free 9→9`, `heap_allocs=0`) | **PASS** (`pool_free 63→63`, `heap_allocs=0`) |
| 22 | Controlled PHY Link Interruption & Recovery | **PASS** (board `2000 ms` / host `2754.4 ms`) | **PASS** (board `2703 ms` / host `4005.6 ms`) |

Evidence archives: `docs/evidence/physical-qual-e021422/stm32f746-qual/` and `docs/evidence/physical-qual-e021422/pynq-z2-qual/`.

---

## 4. RTOS Physical Ethernet Qualification (NUCLEO-F746ZG — Finite Qualification)

Distinct from the 8-hour bare-metal endurance campaigns, actual **FreeRTOS**, **Eclipse ThreadX**, and **Zephyr** integrations were built and verified live over physical Ethernet on NUCLEO-F746ZG using `charon::pal::rtos` (`rtos_frame_driver`, `rtos_clock`, `rtos_entropy`) with zero dynamic heap allocation:

| Runtime | Kernel / Port | Flash / RAM | Net Task Stack HWM | Heap Allocs | `check_no_alloc` | Live Physical Ethernet Checks |
| :--- | :--- | :--- | ---: | :---: | :--- | :--- |
| **FreeRTOS** | `ARM_CM7/r0p1` (static-only) | `78.7 KB` / `165.1 KB` | `2,968 / 8,192 B` | `0` | **PASS** (20 archives) | DHCP, SLAAC, ICMPv4 64 B & 3000 B frag, UDP `:9000`, TCP `:9001`, HTTP `:8080` — **PASS** |
| **ThreadX** | `cortex_m7/gnu` (static-only) | `79.9 KB` / `165.5 KB` | `2,979 / 8,192 B` | `0` | **PASS** (21 archives) | DHCP, SLAAC, ICMPv4 64 B & 3000 B frag, UDP `:9000`, TCP `:9001`, HTTP `:8080` — **PASS** |
| **Zephyr** | `nucleo_f746zg` (`HEAP_MEM_POOL_SIZE=0`) | `159.4 KB` / `170.1 KB` | `2,988 / 8,192 B` | `0` | N/A (Zephyr kernel, 0 heap) | DHCP, SLAAC, ICMPv4 64 B & 3000 B frag, UDP `:9000`, TCP `:9001`, HTTP `:8080` — **PASS** |

Finite qualification logs: `hw_qual/stm32f746/{freertos,threadx,zephyr}/qual_log.txt`.

---

## 5. Physical Performance & Resource Measurements

Measured via `tools/hw_qual/run_benchmarks.py` over physical 100BASE-TX full-duplex Ethernet (`enp0s31f6`).
- **Observed Latency vs. WCET:** Observed maximum RTT values represent empirical benchmark samples and are **not** formal worst-case execution time (WCET) guarantees.
- **Directional vs. Aggregate Full-Duplex Throughput:** On 100BASE-TX full-duplex links (100 Mbps TX + 100 Mbps RX concurrently), single-direction TCP goodput (`TX` and `RX`) is reported separately from aggregate full-duplex throughput (`TX + RX`). Peak single-protocol benchmark throughput is distinct from sustained mixed-workload 8-hour endurance throughput (`~0.22 Mbps` verified application payload / `~0.48 Mbps` wire across mixed TCP, UDP, fragmented ICMP, HTTP, HTTPS, and periodic link bounces).
- **Core Zero-Allocation vs. TLS Working Arenas:** Charon's core protocol libraries (`libcharon_*.a`) and TLS adapter libraries (`libcharon_tls_mbedtls.a`, `libcharon_tls_wolfssl.a`) contain **zero** dynamic allocation symbols (`tools/check_no_alloc.py`). Third-party TLS engines require working memory; on bare-metal targets Mbed TLS 3.6 is backed by a **caller-provided static memory arena** (`MBEDTLS_MEMORY_BUFFER_ALLOC_C`: `48 KiB` DTCM on NUCLEO-F746ZG, `256 KiB` DDR on PYNQ-Z2) rather than general-purpose `malloc`/heap (`_sbrk` trap recorded `0` heap allocations on both boards).

| Metric | NUCLEO-F746ZG (216 MHz Cortex-M7) | PYNQ-Z2 (650 MHz Cortex-A9) |
| :--- | ---: | ---: |
| **TCP Echo Directional Throughput (TX / RX)** | **49.29 / 49.29 Mbps** | **94.85 / 94.84 Mbps** *(100M line-rate)* |
| **TCP Echo Aggregate Full-Duplex (TX + RX)** | **98.58 Mbps** | **189.69 Mbps** *(100BASE-TX full-duplex)* |
| **UDP Echo 64 B (RX PPS / Directional Mbps / Corrupt)** | 33,350 PPS / 17.08 Mbps / 0 | 72,950 PPS / 37.35 Mbps / 0 |
| **UDP Echo 512 B (RX PPS / Directional Mbps / Corrupt)** | 19,047 PPS / 78.02 Mbps / 0 | 19,524 PPS / 79.97 Mbps / 0 |
| **UDP Echo 1400 B (RX PPS / Directional Mbps / Loss / Corrupt)** | 7,873 PPS / **88.18 Mbps** / 0.0% / 0 | 7,864 PPS / **88.08 Mbps** / 0.0% / 0 |
| **ICMPv4 64 B Observed RTT (min / p50 / p95 / max)** | 0.110 / 0.164 / 0.201 / 0.204 ms | 0.108 / 0.155 / 0.200 / 56.8 ms |
| **UDP Echo 64 B Observed RTT (min / p50 / p95 / p99 / max)** | 0.097 / 0.107 / 0.179 / 0.207 / 0.211 ms | 0.093 / 0.107 / 0.142 / 0.173 / 0.182 ms |
| **TCP Echo 64 B Observed RTT (min / p50 / p95 / p99 / max)** | 0.109 / 0.126 / 0.143 / 0.152 / 0.153 ms | 0.106 / 0.111 / 0.147 / 0.154 / 0.159 ms |
| **Packet Processing Cost (avg cycles / µs)** | 8,936 cyc (41.4 µs @ 216 MHz) | 13,239 cyc (20.4 µs @ 650 MHz) |
| **Cache Maintenance Overhead (avg cycles / µs)** | 274 cyc (1.27 µs) | 528 cyc (0.81 µs) |
| **DMA RX Overhead (avg cycles / µs)** | 1,997 cyc (9.25 µs) | 3,216 cyc (4.95 µs) |
| **Peak Benchmark CPU Utilisation** | 78% | 51% |
| **Link-Bounce Recovery Latency (Board / Host)** | 2,000 ms / 2,754 ms | 2,703 ms / 4,006 ms |
| **Stack HWM (Benchmark / 8h Endurance)** | 7,080 B / 7,124 B (of 16,384 B) | 9,816 B / 33,720 B (of 131,072 B) |
| **General-Purpose Heap Allocations (`_sbrk`)** | **0** | **0** |

> **Baseline Comparison Context:** On host `-O3` microbenchmarks (`docs/PERFORMANCE_REPORT.md`), Charon outperforms `lwIP 2.2.0` (`NO_SYS=1`) by 1.15–1.18× on full-stack TCP echo and 1.07–1.20× on RFC 1071 checksums while maintaining strict runtime bounds checking and zero global mutable state. On physical 100BASE-TX hardware, PYNQ-Z2 saturates full-duplex 100 Mbps Ethernet (`94.85 Mbps` per direction / `189.69 Mbps` aggregate full-duplex), and NUCLEO-F746ZG achieves `49.29 Mbps` per direction (`98.58 Mbps` aggregate full-duplex) TCP echo and `88.18 Mbps` directional zero-loss 1400 B UDP echo on a 216 MHz Cortex-M7.

---

## 6. Concurrent 8-Hour Physical Endurance Campaigns (Frozen Candidate `e021422`)

Both boards executed independent, concurrent 8-hour (`28,800 s`) bare-metal campaigns with sustained mixed traffic (TCP/UDP streams with sequence + CRC32, periodic 3000 B fragmented ICMPv4, HTTPS TLS 1.2/1.3 checks, TCP connection churn, 15-minute checkpoints, 30-minute controlled PHY link bounces, 15-minute packet-pool exhaustion checks, and continuous 115200 8N1 UART logging):

| Metric | NUCLEO-F746ZG | PYNQ-Z2 |
| :--- | ---: | ---: |
| **Final Verdict** | **PASS** | **PASS** |
| **Monotonic Elapsed Duration** | `28,800.19 s` (8h 00m 00.19s) | `28,800.10 s` (8h 00m 00.10s) |
| **Board Monotonic Uptime (`uptime_ms`)** | `28,922,135 ms` | `28,897,129 ms` |
| **Periodic Checkpoints Recorded** | 32 (every 900 s) | 32 (every 900 s) |
| **UART Telemetry Lines / Faults** | `2,912` / **`0`** | `2,910` / **`0`** |
| **TCP Packets Sent / Verified (CRC32)** | `565,143` / `565,143` | `566,027` / `566,027` |
| **UDP Packets Sent / Verified (CRC32)** | `565,240` / `565,239` *(see reconciliation below)* | `567,708` / `567,708` |
| **App Payload Bytes Sent / Recv** | `777,130,368` / `777,130,212 B` (~0.22 Mbps sustained) | `779,286,104` / `779,286,104 B` (~0.22 Mbps sustained) |
| **Wire Ethernet Frames (RX / TX)** | `1,767,901` / `1,180,739` (`rx_drops=0`) | `1,771,838` / `1,184,468` (`rx_drops=0`) |
| **Wire Ethernet Bytes (RX / TX)** | `878.6 MB` / `845.9 MB` (~0.48 Mbps wire) | `880.7 MB` / `847.9 MB` (~0.48 Mbps wire) |
| **TCP Connections Opened / Closed (Host)** | `3,856` / `3,856` | `3,844` / `3,844` |
| **HTTPS (TLS 1.2/1.3) Checks OK** | `479` / `479` | `478` / `478` |
| **Fragmented 3000 B ICMPv4 OK** | `928` / `928` (`ipv4_reasm_drops=0`) | `928` / `928` (`ipv4_reasm_drops=0`) |
| **Controlled PHY Link Bounces Recovered** | `15` / `15` | `15` / `15` |
| **Pool Exhaustion Checks OK / Final Free** | `32` / `32` (`pool_free=10/10`) | `32` / `32` (`pool_free=64/64`) |
| **Integrity Errors / Resource Leaks** | **`0`** / **`0`** | **`0`** / **`0`** |
| **Heap Allocs / DMA Ownership Errors / Reboots** | **`0`** / **`0`** / **`0`** | **`0`** / **`0`** / **`0`** |
| **Peak Stack HWM (flat after warm-up)** | `7,124 / 16,384 B` (43.5%) | `33,720 / 131,072 B` (25.7%) |

### Reconciliation of STM32F746 UDP Delta (`565,239 / 565,240`)
Checkpoint inspection (`docs/evidence/physical-qual-e021422/stm32f746-endurance-8h/checkpoints.jsonl`) isolates the single unreceived UDP packet to **checkpoint 4** (`t = 4500.61 s`, window `[3600.5 s, 4500.6 s]`: `delta_sent = 17,612`, `delta_verified = 17,611`, `link_bounces_in_window = 1` — controlled PHY link-down #2). All remaining 27 checkpoints over the final 6.75 hours (`476,949` UDP packets) matched `476,949 / 476,949` with zero further drops. The single unreceived packet is therefore **expected unreliable-transport loss of an in-flight UDP datagram during controlled PHY power-down**, not an outstanding packet at termination and not a stack defect.

### Pre-Freeze Bring-Up Findings Resolved Before Candidate `e021422`
Initial physical qualification runs prior to candidate freeze surfaced six firmware/integration issues (zero core `src/` protocol defects), all resolved and re-verified `22/22 PASS` before launching the 8-hour campaigns:
1. **PYNQ-Z2 `TIME_WAIT` TCB exhaustion** (`CHARON_TCP_MAX_CONNECTIONS=16U` exhausted under rapid churn + simultaneous HTTPS client/server) → increased to `64U` (`2aae7f0`).
2. **PYNQ-Z2 16 KiB TCP echo backpressure timeout** → added static 32 KiB per-connection echo rings and `CHARON_TCP_TX_BUFFER_SIZE=32768U` (`2aae7f0`).
3. **PYNQ-Z2 TLS 1.3 X.509 verify stack peak (`33,720 B`)** exceeding initial `32 KiB` SYS stack → expanded SYS stack to `128 KiB` in `hw_qual/pynq_z2/linker.ld` (`2aae7f0`).
4. **Fragmented UDPv4 TX echo (`2500 B` / `3500 B`)** rejected due to default `udp::send_params::dont_fragment = true` → set `dont_fragment = false` in both boards' UDP echo services (`2aae7f0`, `6fca725`).
5. **STM32F746 `/cmd/dns` port parameter** hardcoded port 53 → parsed optional `port` query parameter (`6fca725`).
6. **Code-review endurance hardening** → added 10 s HTTPS session idle timeouts, binary-safe `POST /echo`, clamped `snprintf` lengths, and stale async reply handle invalidation on both boards (`ef23237`, `a0b077d`).

Full artifacts (JSON reports, `checkpoints.jsonl`, `uart.log`, Markdown summaries): `docs/evidence/physical-qual-e021422/{stm32f746-endurance-8h,pynq-z2-endurance-8h}/`.
Production source equivalence: `git diff e021422..HEAD -- src/` is empty (core protocol sources are byte-for-byte identical between endurance-qualified `e021422` and release `v0.2.0`).

---

## 7. Remaining Limitations & Environment Notes

1. **Host Kernel IPv6 Link-Local Route:** On the test host (`enp0s31f6`), `noprefixroute` omitted a kernel `fe80::/64` route without `sudo`; physical-wire IPv6 (NDP, ICMPv6 LL, unicast RA SLAAC, ULA ICMPv6, UDPv6, TCPv6) was therefore verified directly over the physical Ethernet NIC using targeted unicast `AF_PACKET` (`docker --net=host --cap-add=NET_RAW` with zero broadcast/multicast pollution) during the 22/22 qualification runs, while the 8-hour endurance loop exercised IPv4/TCP/UDP/fragmented-ICMP/HTTPS/link-bounce/pool-exhaustion.
2. **Zynq-7020 Hardware TRNG:** Zynq-7020 PS lacks a dedicated hardware TRNG peripheral; PYNQ-Z2 qualification firmware seeds Mbed TLS entropy from A9 PMU cycle counter + Global Timer + SplitMix64 (suitable for lab qualification; production deployments on hardware without TRNG require a certified external entropy source).
3. **ARM64 Cross-Compile (`rpi-arm64-release`) & Host `mosquitto`:** `aarch64-linux-gnu-g++` and `mosquitto` are not installed natively in the local host/Nix shell (MQTT M3 is verified in Docker NetLab; ARM64 cross-compile runs in CI).
4. **TLS Stack Sizing:** Full TLS 1.3 X.509 ECDSA P-256 peer certificate verification (`verify_peer=true`) requires up to ~34 KiB of call stack on Cortex-A9 (and ~7.1 KiB on Cortex-M7 with `MBEDTLS_ECP_WINDOW_SIZE=2` + `MBEDTLS_ECP_FIXED_POINT_OPTIM=0`); integrators enabling peer verification must size network task stacks accordingly.

---

## 8. Final Canonical Regression Matrix (`feat/physical-ethernet-qualification`)

Executed after integrating all physical qualification, RTOS, host infrastructure, TSan, and CMake packaging changes (`src/` core untouched except the GCC 13 ASan `fixed_vector::erase_swap` bounds guard):

| Suite | Result | Details |
| :--- | :--- | :--- |
| `host-debug` (unit, conformance, fuzz, examples, no-alloc) | **PASS (172/172)** | 0 failed (`3.65 s`) |
| `host-sanitizers` (ASan + UBSan) | **PASS (172/172)** | 0 failed (`2.78 s`) |
| `host-tsan` (ThreadSanitizer) | **PASS (172/172)** | 0 data races, 0 failed (`9.39 s`) |
| `MinSizeRel` + `charon_verify_no_alloc` + footprint | **PASS** | 19/19 archives 0 alloc/exc/RTTI (`115,120 B` Flash, `592 B` RAM) |
| Dual TLS (`Mbed TLS 3.6.3` + `wolfSSL 5.7.6`) + `check_no_alloc` | **PASS (178/178)** | 7/7 TLS tests + 19/19 archives 0 alloc/exc/RTTI |
| ARM Cortex-M4F Cross-Compile (`tools/ci/arm_build.sh`) | **PASS** | 18/18 archives 0 alloc/exc/RTTI (`66,765 B` Flash, `0 B` Static RAM) |
| NetLab Rootless Interoperability (`M1` / `M2` / `M3`) | **PASS (30/30)** | M1 `7/7`, M2 `10/10`, M3 `13/13` (1 skipped: host `mosquitto` absent) |
| Installed-Package Consumer (`tools/ci/verify_installed_package.sh`) | **PASS (1/1)** | Out-of-tree `find_package(charon REQUIRED)` with 0 external deps |
| Physical Qualification Harness Unit Tests (`test_hw_qual.py`) | **PASS (11/11)** | Host Python 3 (`3.04 s`) |

