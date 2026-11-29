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
| RFC 1071 Checksum (64 B) | **6.66 ns** | **8.95 GiB/s** | 8.70 ns | 6.85 GiB/s | `charon` 1.31× faster |
| RFC 1071 Checksum (512 B) | **26.6 ns** | **17.91 GiB/s** | 34.3 ns | 13.91 GiB/s | `charon` 1.29× faster |
| RFC 1071 Checksum (1460 B) | **70.8 ns** | **19.19 GiB/s** | 76.8 ns | 17.71 GiB/s | `charon` 1.08× faster |
| Packet Pool Alloc + Free | **10.0 ns** | **99.7 M/s** | 10.7 ns | 93.5 M/s | `charon` 1.07× faster |
| Full-Stack ARP Request → Reply | 108 ns | 9.23 M pkt/s | **63.5 ns** | **15.74 M pkt/s** | `lwIP` 1.70× faster (44 ns) |
| Full-Stack ICMPv4 Echo (64 B) | 127 ns | 7.86 M pkt/s | **92.1 ns** | **10.85 M pkt/s** | `lwIP` 1.38× faster (35 ns) |
| Full-Stack UDP RX (64 B) | 76.7 ns | 13.03 M pkt/s | **64.4 ns** | **15.52 M pkt/s** | `lwIP` 1.19× faster (12 ns) |
| Full-Stack UDP RX (1024 B) | 117 ns | 8.13 GiB/s | **103 ns** | **9.23 GiB/s** | `lwIP` 1.14× faster (14 ns) |
| Full-Stack UDP TX (64 B) | **65.6 ns** | **15.25 M pkt/s** | 77.3 ns | 12.94 M pkt/s | `charon` 1.18× faster (12 ns) |
| Full-Stack UDP TX (1024 B) | 107 ns | 8.93 GiB/s | **103 ns** | **9.25 GiB/s** | `lwIP` 1.04× faster (4.0 ns) |
| Full-Stack TCP Echo (512 B, 2-peer) | **698 ns** | **1.37 GiB/s** | 738 ns | 1.29 GiB/s | `charon` 1.06× faster (40 ns) |
| Full-Stack TCP Echo (1024 B, 2-peer) | **832 ns** | **2.29 GiB/s** | 870 ns | 2.19 GiB/s | `charon` 1.05× faster (38 ns) |

> **Notes on full-stack numbers:** Absolute nanoseconds vary with host CPU frequency scaling and background load across separate runs (see [docs/journal/perf-arm-and-lwip-benchmarks.md](journal/perf-arm-and-lwip-benchmarks.md) for host/compiler details and run-to-run variance), so always compare `charon` against `lwIP 2.2.0` within the same `--benchmark_repetitions=5` invocation. On the 2-peer TCP echo benchmark, `charon`'s client sink sends an immediate pure ACK (**3.0 frames/iteration** reported via `frames_per_iter`), whereas lwIP does not run `tcp_tmr` and delays/coalesces client ACKs (**2.33–2.5 frames/iteration**), making `charon`'s 1.05–1.06× TCP lead conservative. On embedded Ethernet links (100 Mbps = ~148 kpkt/s max, 1 Gbps = ~1.48 Mpkt/s max), `charon` processes **7.86–15.25 Mpkt/s** (and **1.37–2.29 GiB/s** full-stack 2-peer TCP echo) on host while preserving strict bounds checking, zero raw struct casts, and zero global mutable state.

## 3. ARM Cortex-M4F Thumb-2 Static Archive Footprint (`MinSizeRel`, `-Os`)

Measured directly with `arm-none-eabi-size` (`arm-none-eabi-g++ 12.3.1`, `-ffunction-sections -fdata-sections`). `libcharon_pal_linux.a` is excluded on bare-metal ARM builds; final linked firmware images apply `--gc-sections` dead-code elimination.

| Library Archive | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`.text+.data`) | Static RAM (`.data+.bss`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `libcharon_core.a` | 360 | 0 | 0 | 360 | 0 |
| `libcharon_netif.a` | 796 | 0 | 0 | 796 | 0 |
| `libcharon_eth.a` | 1,256 | 0 | 0 | 1,256 | 0 |
| `libcharon_arp.a` | 3,648 | 0 | 0 | 3,648 | 0 |
| `libcharon_ipv4.a` | 1,762 | 0 | 0 | 1,762 | 0 |
| `libcharon_icmp.a` | 1,056 | 0 | 0 | 1,056 | 0 |
| `libcharon_udp.a` | 1,812 | 0 | 0 | 1,812 | 0 |
| `libcharon_acd.a` | 1,178 | 0 | 0 | 1,178 | 0 |
| `libcharon_dhcp.a` | 3,706 | 0 | 0 | 3,706 | 0 |
| `libcharon_dns.a` | 3,838 | 0 | 0 | 3,838 | 0 |
| `libcharon_tcp.a` | 8,289 | 0 | 0 | 8,289 | 0 |
| `libcharon_ipv6.a` | 2,422 | 0 | 0 | 2,422 | 0 |
| `libcharon_icmpv6.a` | 5,898 | 0 | 0 | 5,898 | 0 |
| `libcharon_igmp.a` | 1,476 | 0 | 0 | 1,476 | 0 |
| `libcharon_sntp.a` | 1,600 | 0 | 0 | 1,600 | 0 |
| `libcharon_http.a` | 2,613 | 0 | 0 | 2,613 | 0 |
| **Total (16 archives, ARM Cortex-M4F `-Os`)** | **41,710** | **0** | **0** | **41,710** | **0** |

## 4. Why Library Static RAM is `0 B` — Caller-Owned Instance RAM (`sizeof`)

Unlike lwIP (which allocates global pools such as `memp_memory[]` and `ram_heap[]` inside library `.bss`), `charon` contains **zero global mutable state**. All protocol tables and packet pools live inside caller-owned C++ instances (typically `static` objects in the firmware composition root). Exact sizes measured via `benchmarks/charon_ram_report` (64-bit host; 32-bit ARM Cortex-M4 pointer fields are smaller):

| Component | `sizeof` (B, 64-bit) | Notes |
| :--- | ---: | :--- |
| `core::packet_pool<1600, 16, 64>` | 26,368 | 16 × 1600 B Ethernet frame buffers |
| `core::timer_scheduler<32>` | 1,296 | 32-slot fixed timer wheel |
| `netif::network_interface` | 128 | Dual-stack interface state |
| `eth::ethernet_layer` | 168 | Ethernet II + 802.1Q VLAN |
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
| **Typical IPv4+UDP+TCP Stack (16-pkt pool)** | **63,752** | **All caller-owned, zero hidden globals** |

## 5. Dynamic Allocation Verification
- **Authoritative forbidden symbol list:** `tools/check_no_alloc.py` (`FORBIDDEN_SYMBOLS`, covering C heap functions, Itanium C++ ABI LP64 `m` and ILP32 `j` allocating `operator new`/`delete` variants, and exception/RTTI runtime hooks).
- **ARM Cortex-M4F (`arm-none-eabi-nm`):** `charon_verify_no_alloc` (runs automatically as part of `ALL` on cross builds) verified **0 forbidden symbols** across all 16 bare-metal archives.
- **Host x86_64 (`nm`):** `charon_verify_no_alloc` verified **0 forbidden symbols** across all 17 static libraries.
