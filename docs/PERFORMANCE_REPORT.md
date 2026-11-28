# Charon Performance Report

All numbers reported here are measured directly on host or target builds; no synthetic or estimated figures are recorded.

## 1. Measurement Methodology
- Host microbenchmarks (throughput, per-packet latency, checksum speed, pool lease/release cost) run with `host-release` (`-O3`).
- Embedded ARM Cortex-M4F Thumb-2 archive footprint measured via `tools/report_footprint.py --size arm-none-eabi-size` on `MinSizeRel` (`-Os`, `-mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -fno-exceptions -fno-rtti`) using `arm-none-eabi-g++ 12.3.1` (`nix develop`, `nixos-24.05`) and `cmake/toolchains/arm-cortex-m4.cmake`.
- Host x86_64 static archive footprint measured via `tools/report_footprint.py` (`size`) on `MinSizeRel` (`-Os`, `-fno-exceptions -fno-rtti`, `-DCHARON_BUILD_TESTS=OFF`).
- Comparison baseline: `ms-os` lwIP 2.2.0 (`NO_SYS=1`).

## 2. ARM Cortex-M4F Thumb-2 Static Archive Footprint (`MinSizeRel`, `-Os`)

Measured directly with `arm-none-eabi-size` (`arm-none-eabi-g++ 12.3.1`, `-ffunction-sections -fdata-sections`). Note that `libcharon_pal_linux.a` is excluded on bare-metal ARM builds; final linked firmware images apply `--gc-sections` dead-code elimination.

| Library Archive | `.text` (B) | `.data` (B) | `.bss` (B) | Flash (`.text+.data`) | Static RAM (`.data+.bss`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `libcharon_core.a` | 578 | 0 | 0 | 578 | 0 |
| `libcharon_netif.a` | 896 | 0 | 0 | 896 | 0 |
| `libcharon_eth.a` | 1,410 | 0 | 0 | 1,410 | 0 |
| `libcharon_arp.a` | 3,540 | 0 | 0 | 3,540 | 0 |
| `libcharon_ipv4.a` | 2,096 | 0 | 0 | 2,096 | 0 |
| `libcharon_icmp.a` | 1,140 | 0 | 0 | 1,140 | 0 |
| `libcharon_udp.a` | 1,558 | 0 | 0 | 1,558 | 0 |
| `libcharon_acd.a` | 1,188 | 0 | 0 | 1,188 | 0 |
| `libcharon_dhcp.a` | 3,694 | 0 | 0 | 3,694 | 0 |
| `libcharon_dns.a` | 3,846 | 0 | 0 | 3,846 | 0 |
| `libcharon_tcp.a` | 8,227 | 0 | 0 | 8,227 | 0 |
| `libcharon_ipv6.a` | 2,412 | 0 | 0 | 2,412 | 0 |
| `libcharon_icmpv6.a` | 5,992 | 0 | 0 | 5,992 | 0 |
| `libcharon_igmp.a` | 1,488 | 0 | 0 | 1,488 | 0 |
| `libcharon_sntp.a` | 1,612 | 0 | 0 | 1,612 | 0 |
| `libcharon_http.a` | 2,613 | 0 | 0 | 2,613 | 0 |
| **Total (16 archives, ARM Cortex-M4F `-Os`)** | **42,290** | **0** | **0** | **42,290** | **0** |

## 3. Host x86_64 Static Archive Footprint (`MinSizeRel`, `-Os`)

| Library Archive | `.text` (B) | `.data` (B) | `.bss` (B) | `.text+.data` (B) | Static RAM (B) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `libcharon_core.a` | 1,385 | 0 | 0 | 1,385 | 0 |
| `libcharon_pal_linux.a` | 1,131 | 112 | 0 | 1,243 | 112 |
| `libcharon_netif.a` | 1,948 | 0 | 0 | 1,948 | 0 |
| `libcharon_eth.a` | 2,929 | 0 | 0 | 2,929 | 0 |
| `libcharon_arp.a` | 6,716 | 24 | 0 | 6,740 | 24 |
| `libcharon_ipv4.a` | 3,948 | 24 | 0 | 3,972 | 24 |
| `libcharon_icmp.a` | 2,296 | 24 | 0 | 2,320 | 24 |
| `libcharon_udp.a` | 3,153 | 24 | 0 | 3,177 | 24 |
| `libcharon_acd.a` | 2,239 | 24 | 0 | 2,263 | 24 |
| `libcharon_dhcp.a` | 6,367 | 24 | 0 | 6,391 | 24 |
| `libcharon_dns.a` | 6,488 | 24 | 0 | 6,512 | 24 |
| `libcharon_tcp.a` | 14,661 | 24 | 0 | 14,685 | 24 |
| `libcharon_ipv6.a` | 4,519 | 24 | 0 | 4,543 | 24 |
| `libcharon_icmpv6.a` | 10,637 | 72 | 0 | 10,709 | 72 |
| `libcharon_igmp.a` | 2,849 | 56 | 0 | 2,905 | 56 |
| `libcharon_sntp.a` | 2,863 | 24 | 0 | 2,887 | 24 |
| `libcharon_http.a` | 4,495 | 0 | 0 | 4,495 | 0 |
| **Total (17 archives, unlinked x86_64)** | **78,624** | **480** | **0** | **79,104** | **480** |

## 4. Dynamic Allocation Verification
- **Authoritative forbidden symbol list:** `tools/check_no_alloc.py` (`FORBIDDEN_SYMBOLS`, covering C heap functions, Itanium C++ ABI LP64 `m` and ILP32 `j` allocating `operator new`/`delete` variants, and exception/RTTI runtime hooks).
- **ARM Cortex-M4F (`arm-none-eabi-nm`):** `charon_verify_no_alloc` verified **0 forbidden symbols** across all 16 bare-metal archives.
- **Host x86_64 (`nm`):** `charon_verify_no_alloc` verified **0 forbidden symbols** across all 17 static libraries.
- All packet pools, reassembly buffers, neighbor caches, TCP PCBs, and timer tables are caller-owned fixed-capacity static storage.

## 5. Linked Target Benchmarks (Pending `ms-os` Integration)

| Benchmark | Profile | Result | Notes |
| :--- | :--- | :--- | :--- |
| ARM Cortex-M4F linked image size (`--gc-sections`) | `ms-os` target build | *Pending `ms-os` integration* | Unlinked archive total measured at 42,290 B above |
| lwIP 2.2.0 (`NO_SYS=1`) comparison | `ms-os` target build | *Pending `ms-os` integration* | PAL adapter ready at `charon/pal/msos_adapter.hpp` |
