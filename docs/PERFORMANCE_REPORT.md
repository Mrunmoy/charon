# Charon Performance Report

All numbers reported here are measured directly on host or target builds; no synthetic or estimated figures are recorded.

## 1. Measurement Methodology
- Host microbenchmarks (throughput, per-packet latency, checksum speed, pool lease/release cost) run with `host-release` (`-O3`).
- Host static archive footprint measured via `tools/report_footprint.py` (`size`) on `MinSizeRel` (`-Os`, `-fno-exceptions -fno-rtti`, `-DCHARON_BUILD_TESTS=OFF`) static libraries (`x86_64` ELF objects).
- Embedded flash/RAM footprint will be measured from `arm-none-eabi-size` and linker `.map` files once built with `cmake/toolchains/arm-cortex-m4.cmake` (`arm-none-eabi-g++` is not installed on the current host runner).
- Comparison baseline: `ms-os` lwIP 2.2.0 (`NO_SYS=1`).

## 2. Host x86_64 Static Archive Footprint (`MinSizeRel`, `-Os`)

> **Note:** The figures below are measured on **x86_64** static archives (`libcharon_*.a`). x86_64 code density differs significantly from ARM Thumb-2, and dead-code elimination (`--gc-sections`) only applies at final link time. Linked Cortex-M4F flash budgets will be added here once measured directly with `arm-none-eabi-size`.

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

## 3. Dynamic Allocation Verification
- `charon_verify_no_alloc` (`tools/check_no_alloc.py`): **0 forbidden symbols** (`malloc`, `calloc`, `realloc`, `free`, `operator new`, `operator delete`, `__cxa_throw`, `__cxa_allocate_exception`) across all 17 static libraries.
- All packet pools, reassembly buffers, neighbor caches, TCP PCBs, and timer tables are caller-owned fixed-capacity static storage.

## 4. Target Benchmarks (Pending Hardware / ARM Toolchain)

| Benchmark | Profile | Result | Notes |
| :--- | :--- | :--- | :--- |
| ARM Cortex-M4F linked image size | `arm-cortex-m4.cmake` (`-Os`, `--gc-sections`) | *Pending `arm-none-eabi-g++` host install* | Toolchain file ready at `cmake/toolchains/arm-cortex-m4.cmake` |
| lwIP 2.2.0 (`NO_SYS=1`) comparison | `ms-os` target build | *Pending `ms-os` integration* | PAL adapter ready at `charon/pal/msos_adapter.hpp` |
