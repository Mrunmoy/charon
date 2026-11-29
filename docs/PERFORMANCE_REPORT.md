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
| RFC 1071 Checksum (64 B) | **7.41 ns** | **8.05 GiB/s** | 8.52 ns | 7.00 GiB/s | `charon` 1.15× faster |
| RFC 1071 Checksum (512 B) | **22.1 ns** | **21.55 GiB/s** | 29.0 ns | 16.42 GiB/s | `charon` 1.31× faster |
| RFC 1071 Checksum (1460 B) | **51.2 ns** | **26.54 GiB/s** | 75.0 ns | 18.13 GiB/s | `charon` 1.46× faster |
| Packet Pool Alloc + Free | **7.78 ns** | **128.5 M/s** | 10.4 ns | 96.3 M/s | `charon` 1.34× faster |
| Full-Stack ARP Request → Reply | 104 ns | 9.62 M pkt/s | **57.7 ns** | **17.32 M pkt/s** | `lwIP` 1.80× faster (46 ns) |
| Full-Stack ICMPv4 Echo (64 B) | 123 ns | 8.11 M pkt/s | **101 ns** | **9.94 M pkt/s** | `lwIP` 1.22× faster (22 ns) |
| Full-Stack UDP RX (64 B) | 75.8 ns | 13.19 M pkt/s | **67.6 ns** | **14.78 M pkt/s** | `lwIP` 1.12× faster (8.2 ns) |
| Full-Stack UDP RX (1024 B) | 135 ns | 7.09 GiB/s | **107 ns** | **8.89 GiB/s** | `lwIP` 1.26× faster (28 ns) |
| Full-Stack UDP TX (64 B) | **63.7 ns** | **15.69 M pkt/s** | 81.2 ns | 12.32 M pkt/s | `charon` 1.27× faster (18 ns) |
| Full-Stack UDP TX (1024 B) | **111 ns** | **8.58 GiB/s** | 130 ns | 7.36 GiB/s | `charon` 1.17× faster (19 ns) |
| Full-Stack TCP Echo (512 B, 2-peer) | 760 ns | 1.26 GiB/s | **729 ns** | **1.31 GiB/s** | `lwIP` 1.04× faster (31 ns) |
| Full-Stack TCP Echo (1024 B, 2-peer) | **853 ns** | **2.24 GiB/s** | 1009 ns | 1.89 GiB/s | `charon` 1.18× faster (lwIP noisy; ~1.05× across runs) |

> **Notes on full-stack numbers:** Absolute nanoseconds vary with host CPU frequency scaling and background load across separate runs (see [docs/journal/perf-arm-and-lwip-benchmarks.md](journal/perf-arm-and-lwip-benchmarks.md) for host/compiler details and run-to-run variance), so always compare `charon` against `lwIP 2.2.0` within the same `--benchmark_repetitions=5` invocation. On the 2-peer TCP echo benchmark, `charon`'s client sink sends an immediate pure ACK (**3.0 frames/iteration** reported via `frames_per_iter`), whereas lwIP does not run `tcp_tmr` and delays/coalesces client ACKs (**2.33–2.5 frames/iteration**); across repeated runs both stacks sit within ~5% of each other on 512 B and 1024 B (the 1009 ns lwIP 1024 B reading in this run reflects host turbo variance). On embedded Ethernet links (100 Mbps = ~148 kpkt/s max, 1 Gbps = ~1.48 Mpkt/s max), `charon` processes **8.11–15.69 Mpkt/s** (and **1.26–2.24 GiB/s** full-stack 2-peer TCP echo) on host while preserving strict bounds checking, zero raw struct casts, and zero global mutable state.

## 3. ARM Cortex-M4F Thumb-2 Static Archive Footprint (`MinSizeRel`, `-Os`)

Measured directly with `arm-none-eabi-size` (`arm-none-eabi-g++ 12.3.1`, `-ffunction-sections -fdata-sections`). `libcharon_pal_linux.a` is excluded on bare-metal ARM builds; final linked firmware images apply `--gc-sections` dead-code elimination.

| Library Archive | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`.text+.data`) | Static RAM (`.data+.bss`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `libcharon_core.a` | 360 | 0 | 0 | 360 | 0 |
| `libcharon_netif.a` | 796 | 0 | 0 | 796 | 0 |
| `libcharon_eth.a` | 1,248 | 0 | 0 | 1,248 | 0 |
| `libcharon_arp.a` | 3,108 | 0 | 0 | 3,108 | 0 |
| `libcharon_ipv4.a` | 1,674 | 0 | 0 | 1,674 | 0 |
| `libcharon_icmp.a` | 1,052 | 0 | 0 | 1,052 | 0 |
| `libcharon_udp.a` | 1,744 | 0 | 0 | 1,744 | 0 |
| `libcharon_acd.a` | 1,178 | 0 | 0 | 1,178 | 0 |
| `libcharon_dhcp.a` | 3,706 | 0 | 0 | 3,706 | 0 |
| `libcharon_dns.a` | 3,838 | 0 | 0 | 3,838 | 0 |
| `libcharon_tcp.a` | 8,289 | 0 | 0 | 8,289 | 0 |
| `libcharon_ipv6.a` | 2,422 | 0 | 0 | 2,422 | 0 |
| `libcharon_icmpv6.a` | 5,898 | 0 | 0 | 5,898 | 0 |
| `libcharon_igmp.a` | 1,476 | 0 | 0 | 1,476 | 0 |
| `libcharon_sntp.a` | 1,600 | 0 | 0 | 1,600 | 0 |
| `libcharon_http.a` | 2,613 | 0 | 0 | 2,613 | 0 |
| **Total (16 archives, ARM Cortex-M4F `-Os`)** | **41,002** | **0** | **0** | **41,002** | **0** |

## 4. Why Library Static RAM is `0 B` — Caller-Owned Instance RAM (`sizeof`)

Unlike lwIP (which allocates global pools such as `memp_memory[]` and `ram_heap[]` inside library `.bss`), `charon` contains **zero global mutable state**. All protocol tables and packet pools live inside caller-owned C++ instances (typically `static` objects in the firmware composition root). Exact sizes measured via `benchmarks/charon_ram_report` (64-bit host; 32-bit ARM Cortex-M4 pointer fields are smaller):

| Component | `sizeof` (B, 64-bit) | Notes |
| :--- | ---: | :--- |
| `core::packet_pool<1600, 16, 64>` | 26,368 | 16 × 1600 B Ethernet frame buffers |
| `core::timer_scheduler<32>` | 1,296 | 32-slot fixed timer wheel |
| `netif::network_interface` | 128 | Dual-stack interface state |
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
| **Typical IPv4+UDP+TCP Stack (16-pkt pool)** | **63,760** | **All caller-owned, zero hidden globals** |

## 5. Dynamic Allocation Verification
- **Authoritative forbidden symbol list:** `tools/check_no_alloc.py` (`FORBIDDEN_SYMBOLS`, covering C heap functions, Itanium C++ ABI LP64 `m` and ILP32 `j` allocating `operator new`/`delete` variants, and exception/RTTI runtime hooks).
- **ARM Cortex-M4F (`arm-none-eabi-nm`):** `charon_verify_no_alloc` (runs automatically as part of `ALL` on cross builds) verified **0 forbidden symbols** across all 16 bare-metal archives.
- **Host x86_64 (`nm`):** `charon_verify_no_alloc` verified **0 forbidden symbols** across all 17 static libraries.
