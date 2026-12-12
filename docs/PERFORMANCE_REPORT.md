# Charon Performance Report

All numbers reported here are measured directly on host or target builds; no synthetic or estimated figures are recorded.

## 1. Measurement Methodology
- **Host microbenchmarks (`charon` vs. `lwIP 2.2.0`, `NO_SYS=1`):** Built with `-DCMAKE_BUILD_TYPE=Release -DCHARON_BUILD_BENCHMARKS=ON` (`-O3`), using Google Benchmark (`v1.9.1`) over an in-memory loopback driver with pre-seeded ARP entries and 1500 B MTU (`benchmarks/bench_charon_vs_lwip.cpp`). Both pools hold 32 slots (`charon` uses `packet_pool<1600, 32, 64>`; lwIP uses `PBUF_POOL_SIZE=32`, `PBUF_POOL_BUFSIZE=1536`, `MEM_ALIGNMENT=8`). Note that lwIP runs with `LWIP_NOASSERT=1` (internal assertions compiled out) whereas `charon` retains all runtime bounds checks.
- **ARM Cortex-M4F Thumb-2 archive footprint:** Measured via `tools/report_footprint.py --size arm-none-eabi-size` on `MinSizeRel` (`-Os`, `-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -fno-exceptions -fno-rtti`) using `arm-none-eabi-g++ 12.3.1` (`nix develop .#arm`, `nixos-24.05`) and `cmake/toolchains/arm-cortex-m4.cmake`.
- **Caller-owned instance RAM:** Measured directly via `benchmarks/charon_ram_report` (`sizeof(...)`).
- **Comparison baseline:** `lwIP 2.2.0` (`NO_SYS=1`, `benchmarks/lwip_config/lwipopts.h`).

## 2. Host Microbenchmarks: `charon` vs. `lwIP 2.2.0` (`-O3`, Google Benchmark)

Measured on x86_64 Linux (12-core host, `--benchmark_repetitions=5 --benchmark_min_time=0.1s`, **median** CPU time reported):

| Benchmark | `charon` Median | `charon` Throughput | `lwIP 2.2.0` Median | `lwIP 2.2.0` Throughput | Relative |
| :--- | ---: | ---: | ---: | ---: | :--- |
| RFC 1071 Checksum (64 B) | **7.16 ns** | **8.32 GiB/s** | 8.61 ns | 6.92 GiB/s | `charon` 1.20× faster |
| RFC 1071 Checksum (512 B) | **27.0 ns** | **17.63 GiB/s** | 28.8 ns | 16.56 GiB/s | `charon` 1.07× faster |
| RFC 1071 Checksum (1460 B) | **70.1 ns** | **19.38 GiB/s** | 72.4 ns | 18.79 GiB/s | `charon` 1.03× faster |
| Packet Pool Alloc + Free | **7.74 ns** | **129.2 M/s** | 8.57 ns | 116.6 M/s | `charon` 1.11× faster |
| Full-Stack ARP Request → Reply | 82.4 ns | 12.14 M pkt/s | **58.1 ns** | **17.23 M pkt/s** | `lwIP` 1.42× faster (24.3 ns) |
| Full-Stack ICMPv4 Echo (64 B) | 98.6 ns | 10.14 M pkt/s | **85.9 ns** | **11.64 M pkt/s** | `lwIP` 1.15× faster (12.7 ns) |
| Full-Stack UDP RX (64 B) | 71.8 ns | 13.92 M pkt/s | **61.3 ns** | **16.31 M pkt/s** | `lwIP` 1.17× faster (10.5 ns) |
| Full-Stack UDP RX (1024 B) | 112 ns | 8.52 GiB/s | **100 ns** | **9.52 GiB/s** | `lwIP` 1.12× faster (12 ns) |
| Full-Stack UDP TX (64 B) | **53.5 ns** | **18.69 M pkt/s** | 62.8 ns | 15.92 M pkt/s | `charon` 1.17× faster (9.3 ns) |
| Full-Stack UDP TX (1024 B) | **96.0 ns** | **9.94 GiB/s** | 98.3 ns | 9.70 GiB/s | `charon` 1.02× faster (2.3 ns) |
| Full-Stack TCP Echo (512 B, 2-peer) | **650 ns** | **1.47 GiB/s** | 746 ns | 1.28 GiB/s | `charon` 1.15× faster (96 ns) |
| Full-Stack TCP Echo (1024 B, 2-peer) | **768 ns** | **2.48 GiB/s** | 909 ns | 2.10 GiB/s | `charon` 1.18× faster (141 ns) |

> **Notes on full-stack numbers:** Absolute nanoseconds vary with host CPU frequency scaling and background load across separate runs (see [docs/journal/perf-arm-and-lwip-benchmarks.md](journal/perf-arm-and-lwip-benchmarks.md) for host/compiler details and run-to-run variance), so always compare `charon` against `lwIP 2.2.0` within the same `--benchmark_repetitions=5` invocation; differences vs. prior snapshots on untouched microbenchmarks (e.g., checksum and pool alloc) reflect host turbo/load state rather than code changes. On the 2-peer TCP echo benchmark, `charon`'s client sink sends an immediate pure ACK (**3.0 frames/iteration** reported via `frames_per_iter`), whereas lwIP does not run `tcp_tmr` and delays/coalesces client ACKs (**2.33–2.5 frames/iteration**); this sweep measured a 1.15–1.18× lead (earlier sweeps measured ~1.05× / near parity). On embedded Ethernet links (100 Mbps = ~148 kpkt/s max, 1 Gbps = ~1.48 Mpkt/s max), `charon` processes **10.14–18.69 Mpkt/s** (and **1.47–2.48 GiB/s** full-stack 2-peer TCP echo) on host while preserving strict bounds checking, zero raw struct casts, and zero global mutable state.

## 2b. TLS Backend Microbenchmarks: Mbed TLS 3.6.3 vs. wolfSSL 5.7.6 over `charon::tcp` (`-O3`)

Measured on x86_64 Linux (`benchmarks/bench_tls.cpp`, `--benchmark_repetitions=5`, **median** CPU time reported) running full ECDSA P-256 certificate verification and encrypted echo round-trips over two-peer `charon::tcp::tcp_layer`:

| Benchmark (2-peer `charon::tcp`) | Mbed TLS 3.6.3 Median | Mbed TLS Rate | wolfSSL 5.7.6 Median | wolfSSL Rate | Relative |
| :--- | ---: | ---: | ---: | ---: | :--- |
| Full ECDSA P-256 Handshake | 7.39 ms | 135.4 /s | **4.42 ms** | **226.2 /s** | `wolfSSL` 1.67× faster |
| Encrypted Echo (64 B) | **4.38 µs** | **27.85 MiB/s** (228.1 k/s) | 5.19 µs | 23.54 MiB/s (192.8 k/s) | `Mbed TLS` 1.18× faster |
| Encrypted Echo (1024 B) | **15.56 µs** | **125.52 MiB/s** (64.3 k/s) | 32.81 µs | 59.53 MiB/s (30.5 k/s) | `Mbed TLS` 2.11× faster |
| Encrypted Echo (4096 B) | **60.51 µs** | **129.11 MiB/s** (16.5 k/s) | 128.54 µs | 60.78 MiB/s (7.8 k/s) | `Mbed TLS` 2.12× faster |

> **Notes:** Both libraries were built with their default CMake release configurations (`-O3`). wolfSSL's SP-math ECC P-256 implementation drives 1.67× faster full handshakes, while Mbed TLS enables x86_64 AES-NI by default for ~2.1× higher bulk record throughput (wolfSSL defaults to portable C AES unless `WOLFSSL_AESNI` is enabled). Both adapters (`charon::tls_mbedtls` and `charon::tls_wolfssl`) also pass cross-backend interoperability tests (`mbedtls_session` ↔ `wolfssl_session`).

## 3. ARM Cortex-M4F Thumb-2 Static Archive Footprint (`MinSizeRel`, `-Os`)

Measured directly with `arm-none-eabi-size` (`arm-none-eabi-g++ 12.3.1`, `-ffunction-sections -fdata-sections`). `libcharon_pal_linux.a` is excluded on bare-metal ARM builds; final linked firmware images apply `--gc-sections` dead-code elimination.

| Library Archive | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`.text+.data`) | Static RAM (`.data+.bss`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `libcharon_core.a` | 360 | 0 | 0 | 360 | 0 |
| `libcharon_netif.a` | 472 | 0 | 0 | 472 | 0 |
| `libcharon_eth.a` | 1,248 | 0 | 0 | 1,248 | 0 |
| `libcharon_arp.a` | 3,148 | 0 | 0 | 3,148 | 0 |
| `libcharon_ipv4.a` | 3,948 | 0 | 0 | 3,948 | 0 |
| `libcharon_icmp.a` | 1,052 | 0 | 0 | 1,052 | 0 |
| `libcharon_udp.a` | 3,582 | 0 | 0 | 3,582 | 0 |
| `libcharon_acd.a` | 1,230 | 0 | 0 | 1,230 | 0 |
| `libcharon_dhcp.a` | 3,706 | 0 | 0 | 3,706 | 0 |
| `libcharon_dns.a` | 3,838 | 0 | 0 | 3,838 | 0 |
| `libcharon_tcp.a` | 16,527 | 0 | 0 | 16,527 | 0 |
| `libcharon_ipv6.a` | 2,422 | 0 | 0 | 2,422 | 0 |
| `libcharon_icmpv6.a` | 5,898 | 0 | 0 | 5,898 | 0 |
| `libcharon_igmp.a` | 1,476 | 0 | 0 | 1,476 | 0 |
| `libcharon_sntp.a` | 1,600 | 0 | 0 | 1,600 | 0 |
| `libcharon_http.a` | 2,613 | 0 | 0 | 2,613 | 0 |
| `libcharon_mqtt.a` | 6,280 | 0 | 0 | 6,280 | 0 |
| `libcharon_mdns.a` | 4,645 | 0 | 0 | 4,645 | 0 |
| **Total (18 archives, ARM Cortex-M4F `-Os`)** | **64,045** | **0** | **0** | **64,045** | **0** |

## 4. Why Library Static RAM is `0 B` — Caller-Owned Instance RAM (`sizeof`)

Unlike lwIP (which allocates global pools such as `memp_memory[]` and `ram_heap[]` inside library `.bss`), `charon` contains **zero global mutable state**. All protocol tables and packet pools live inside caller-owned C++ instances (typically `static` objects in the firmware composition root). Exact sizes measured via `benchmarks/charon_ram_report` (64-bit host; 32-bit ARM Cortex-M4 pointer fields are smaller):

| Component | `sizeof` (B, 64-bit) | Notes |
| :--- | ---: | :--- |
| `core::packet_pool<1600, 16, 64>` | 26,368 | 16 × 1600 B Ethernet frame buffers |
| `core::timer_scheduler<32>` | 1,296 | 32-slot fixed timer wheel |
| `netif::network_interface` | 136 | Dual-stack interface state |
| `eth::ethernet_layer` | 176 | Ethernet II + 802.1Q VLAN |
| `arp::arp_layer` | 904 | 16-entry ARP cache + pending TX queue |
| `ipv4::ipv4_layer` | 224 | IPv4 + RFC 815 reassembly slots |
| `icmp::icmp_layer` | 64 | ICMPv4 Echo + error handling |
| `udp::udp_layer` | 192 | UDP port binding table |
| `tcp::tcp_layer` | 34,408 | Full RFC 9293 PCB pool & reassembly |
| `ipv6::ipv6_layer` | 184 | IPv6 core + extension header walker |
| `icmpv6::icmpv6_layer` | 1,000 | NDP 16-entry LRU cache + SLAAC/DAD |
| `acd::acd_client` | 144 | RFC 5227 conflict detection |
| `dhcp::dhcp_client` | 224 | RFC 2131 DHCPv4 client |
| `dns::dns_resolver` | 3,744 | RFC 1035 DNS client |
| `igmp::igmp_layer` | 272 | RFC 2236 IGMPv2 host |
| `sntp::sntp_client` | 128 | RFC 4330 SNTPv4 client |
| **Typical IPv4+UDP+TCP Stack (16-pkt pool)** | **63,768** | **All caller-owned, zero hidden globals** |

## 5. Dynamic Allocation Verification
- **Authoritative forbidden symbol list:** `tools/check_no_alloc.py` (`FORBIDDEN_SYMBOLS`, covering C heap functions, Itanium C++ ABI LP64 `m` and ILP32 `j` allocating `operator new`/`delete` variants, and exception/RTTI runtime hooks).
- **ARM Cortex-M4F (`arm-none-eabi-nm`):** `charon_verify_no_alloc` (runs automatically as part of `ALL` on cross builds) verified **0 forbidden symbols** across all 16 bare-metal archives.
- **Host x86_64 (`nm`):** `charon_verify_no_alloc` verified **0 forbidden symbols** across all 19 static libraries (plus 2 TLS backend archives).

## 6. Physical Embedded Ethernet Performance (100 Mbps Hardware)

Measured directly over physical Ethernet (`tools/hw_qual/run_benchmarks.py`, candidate `e021422`) with caches enabled and zero dynamic heap allocation. Observed maximum RTTs are empirical benchmark samples and **not** formal WCET guarantees. Full methodology, cycle breakdowns, RTOS footprints, and 8-hour endurance data are in [PHYSICAL_QUALIFICATION_REPORT.md](PHYSICAL_QUALIFICATION_REPORT.md).

| Metric (Physical 100BASE-TX Full-Duplex Ethernet) | NUCLEO-F746ZG (216 MHz Cortex-M7) | PYNQ-Z2 (650 MHz Cortex-A9) |
| :--- | ---: | ---: |
| TCP Echo Directional Throughput (TX / RX) | **49.29 / 49.29 Mbps** | **94.85 / 94.84 Mbps** |
| TCP Echo Aggregate Full-Duplex (TX + RX) | **98.58 Mbps** | **189.69 Mbps** |
| UDP Echo 64 B / 1400 B Directional RX (0% loss @ 1400 B) | 33,350 PPS / **88.18 Mbps** | 72,950 PPS / **88.08 Mbps** |
| Observed RTT p50 / p99 (UDP 64 B — not WCET) | 0.107 ms / 0.207 ms | 0.107 ms / 0.173 ms |
| Observed RTT p50 / p99 (TCP 64 B — not WCET) | 0.126 ms / 0.152 ms | 0.111 ms / 0.154 ms |
| Avg Packet Processing / Cache / DMA RX Cost | 8,936 / 274 / 1,997 cyc | 13,239 / 528 / 3,216 cyc |
| General-Purpose Heap Allocations (`_sbrk`) | **0** | **0** |

