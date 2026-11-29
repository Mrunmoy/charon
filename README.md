# charon

[![CI](https://github.com/Mrunmoy/charon/actions/workflows/ci.yml/badge.svg)](https://github.com/Mrunmoy/charon/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20-blue)
![Zero Heap Alloc](https://img.shields.io/badge/heap%20alloc-0%20bytes-brightgreen)
![ARM Cortex-M4F Flash](https://img.shields.io/badge/ARM%20Cortex--M4F%20Flash-40.0%20KiB-informational)
![Sanitizers](https://img.shields.io/badge/sanitizers-ASan%20%2B%20UBSan-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

Native modern C++20 embedded networking stack designed for bare-metal microcontrollers, RTOS environments (including `ms-os`), and Linux host simulation.

## Design Pillars

- **Zero dynamic allocation:** No heap usage anywhere in library code, verified automatically in CI for both x86_64 and 32-bit ARM via symbol table inspection ([`tools/check_no_alloc.py`](tools/check_no_alloc.py)).
- **Freestanding-ready C++20:** Compiles cleanly with `-fno-exceptions`, `-fno-rtti`, and `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror`.
- **SOLID & Event-Driven:** Dependency injection, non-blocking single-owner state machines, bounded caller-owned static pools (zero hidden globals), and explicit error propagation.
- **Hardware-Free TDD & Fuzzing:** 106 unit, integration, and fuzz tests running under Debug + ASan/UBSan with deterministic mock clocks, entropy, and virtual-wire impairment drivers.

## Performance & Footprint Snapshot

Full measured tables (all 16 ARM Cortex-M4F archives, caller-owned instance `sizeof` RAM budget, and Google Benchmark methodology) live in **[docs/PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md)**, **[docs/journal/perf-arm-and-lwip-benchmarks.md](docs/journal/perf-arm-and-lwip-benchmarks.md)**, and **[docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)**. Live footprint tables are also published to GitHub Actions Job Summaries on every CI run.

| Metric (5-run median, `-O3`) | `charon` | `lwIP 2.2.0` (`NO_SYS=1`) | Relative |
| :--- | ---: | ---: | :--- |
| **ARM Cortex-M4F Flash** (`-Os`, 16 dual-stack libs) | **41,002 B (40.0 KiB)** | — | Measured via `arm-none-eabi-size` |
| **ARM Cortex-M4F Library Static RAM** (`.data + .bss`) | **0 B** *(caller-owned)* | Global pools in `.bss` | Host x86_64 PIE adds 480 B `.data` |
| **Packet Pool Alloc + Free** | **7.73 ns (129.3 M/s)** | 9.71 ns (103.0 M/s) | `charon` 1.26× faster |
| **RFC 1071 Checksum (512 B / 1460 B)** | **20.8 / 48.8 ns** | 29.4 / 73.7 ns | `charon` 1.41× / 1.51× faster |
| **Full-Stack TCP Echo (512 B / 1024 B)** | **731 / 830 ns** | 1006 / 897 ns | `charon` 1.38× / 1.08× faster |
| **UDP TX (64 B / 1024 B)** | **56.1** / 110 ns | 69.8 / **105 ns** | `charon` 1.24× faster (64 B) / `lwIP` 1.05× (1024 B) |
| **UDP RX (64 B / 1024 B)** | 86.4 / 131 ns | **66.4 / 106 ns** | `lwIP` 1.30× / 1.24× faster |
| **ICMPv4 Echo 64 B (full stack)** | 117 ns (8.54 M pkt/s) | **99.8 ns (10.02 M pkt/s)** | `lwIP` 1.17× faster (17 ns) |
| **ARP Request → Reply (full stack)** | 89.4 ns (11.19 M pkt/s) | **58.1 ns (17.21 M pkt/s)** | `lwIP` 1.54× faster (31 ns) |

## Architecture Overview

```mermaid
flowchart TD
    app["Application (HTTP/1.1, SNTPv4, DHCPv4, DNS, TLS seam)"]
    transport["Transport (UDP, TCP — RFC 9293 + RFC 5961)"]
    network["Network (IPv4, ICMPv4, IGMPv2, IPv6, ICMPv6/NDP/SLAAC)"]
    link["Link (Ethernet II + 802.1Q VLAN, ARP, ACD, Netif)"]
    core["Core (result, byte_order, checksum, packet_pool, event_bus, timer_scheduler)"]
    pal["PAL (monotonic_clock, entropy_source, frame_driver, Linux TAP, ms-os adapter)"]

    app --> transport --> network --> link --> core --> pal
```

## Quick Start

Enter the reproducible Nix dev shell (provides `gcc-arm-embedded`, `cmake`, `ninja`, `clang`, `clang-tools`, `gdb`, `python3`):

```bash
nix develop
```

Build and run all tests (Debug and ASan + UBSan):

```bash
cmake --preset host-debug && cmake --build --preset host-debug && ctest --preset host-debug --output-on-failure
cmake --preset host-sanitizers && cmake --build --preset host-sanitizers && ctest --preset host-sanitizers --output-on-failure
```

Cross-compile for ARM Cortex-M4F, verify zero dynamic allocation, and report Thumb-2 footprint:

```bash
nix develop .#arm --command bash tools/ci/arm_build.sh build/arm-m4
```

Run the `charon` vs. `lwIP 2.2.0` Google Benchmark suite and caller-owned RAM report:

```bash
cmake -S . -B build/bench -G Ninja -DCMAKE_BUILD_TYPE=Release -DCHARON_BUILD_TESTS=OFF -DCHARON_BUILD_EXAMPLES=OFF -DCHARON_BUILD_BENCHMARKS=ON
cmake --build build/bench --target charon_ram_report bench_charon_vs_lwip
./build/bench/benchmarks/charon_ram_report
./build/bench/benchmarks/bench_charon_vs_lwip
```

## Authoritative RFC References

Raw RFC texts are not committed to Git. Use `tools/fetch_rfcs.py` to populate `references/` locally, or follow the official links below (full index in [docs/RFC_MANIFEST.md](docs/RFC_MANIFEST.md)):

- **General:** [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122.txt), [RFC 1123](https://www.rfc-editor.org/rfc/rfc1123.txt), [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.txt), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.txt)
- **Checksum:** [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.txt)
- **Ethernet, VLAN & ARP:** [RFC 894](https://www.rfc-editor.org/rfc/rfc894.txt), [RFC 826](https://www.rfc-editor.org/rfc/rfc826.txt), [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.txt), [RFC 2464](https://www.rfc-editor.org/rfc/rfc2464.txt)
- **IPv4, ICMPv4 & IGMP:** [RFC 791](https://www.rfc-editor.org/rfc/rfc791.txt), [RFC 792](https://www.rfc-editor.org/rfc/rfc792.txt), [RFC 815](https://www.rfc-editor.org/rfc/rfc815.txt), [RFC 2236](https://www.rfc-editor.org/rfc/rfc2236.txt), [RFC 6864](https://www.rfc-editor.org/rfc/rfc6864.txt)
- **UDP:** [RFC 768](https://www.rfc-editor.org/rfc/rfc768.txt), [RFC 8085](https://www.rfc-editor.org/rfc/rfc8085.txt)
- **TCP:** [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.txt), [RFC 5681](https://www.rfc-editor.org/rfc/rfc5681.txt), [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.txt), [RFC 6582](https://www.rfc-editor.org/rfc/rfc6582.txt), [RFC 5961](https://www.rfc-editor.org/rfc/rfc5961.txt)
- **DHCP, DNS, SNTP & HTTP:** [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.txt), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.txt), [RFC 4330](https://www.rfc-editor.org/rfc/rfc4330.txt), [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.txt), [RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.txt)
- **IPv6 & NDP:** [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.txt), [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291.txt), [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.txt), [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.txt), [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862.txt), [RFC 5095](https://www.rfc-editor.org/rfc/rfc5095.txt), [RFC 6946](https://www.rfc-editor.org/rfc/rfc6946.txt)

## Documentation

- [Performance Report (`charon` vs. `lwIP 2.2.0` + ARM Cortex-M4F Footprint)](docs/PERFORMANCE_REPORT.md)
- [Security Review & Fuzzing Coverage](docs/SECURITY_REVIEW.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Design Decisions](docs/DESIGN_DECISIONS.md)
- [Coding Standard](docs/CODING_STANDARD.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md) & [Progress](docs/PROGRESS.md)
- [RFC Manifest](docs/RFC_MANIFEST.md) & [RFC Traceability](docs/RFC_TRACEABILITY.md)

## License

MIT License — Copyright (c) 2026 Mrunmoy.
