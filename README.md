<p align="center">
  <img src="assets/banner.png" alt="Charon — Native C++20 Embedded Networking Stack" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Mrunmoy/charon/actions/workflows/ci.yml"><img src="https://github.com/Mrunmoy/charon/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/Mrunmoy/charon/releases"><img src="https://img.shields.io/github/v/release/Mrunmoy/charon?label=release" alt="Release"></a>
  <img src="https://img.shields.io/badge/C%2B%2B-20-blue" alt="C++20">
  <img src="https://img.shields.io/badge/heap%20alloc-0%20bytes-brightgreen" alt="Zero Heap Alloc">
  <img src="https://img.shields.io/badge/ARM%20Cortex--M4F%20Flash-65.2%20KiB-informational" alt="ARM Cortex-M4F Flash">
  <img src="https://img.shields.io/badge/sanitizers-ASan%20%2B%20UBSan-brightgreen" alt="Sanitizers">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License: MIT"></a>
</p>

<p align="center">
  Native modern C++20 embedded networking stack designed for bare-metal microcontrollers, RTOS environments, and Linux host simulation.
</p>

## Design Pillars

- **Zero dynamic allocation:** No heap usage anywhere in core `charon` protocol libraries, verified automatically in CI for both x86_64 and 32-bit ARM via symbol table inspection ([`tools/check_no_alloc.py`](tools/check_no_alloc.py)). Optional third-party TLS backends (Mbed TLS / wolfSSL) use fixed-size adapter rings and support static-memory arenas (`MBEDTLS_MEMORY_BUFFER_ALLOC_C` / `WOLFSSL_STATIC_MEMORY`) when deployed on bare-metal targets.
- **Freestanding-ready C++20:** Compiles cleanly with `-fno-exceptions`, `-fno-rtti`, and `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror`.
- **SOLID & Event-Driven:** Dependency injection, non-blocking single-owner state machines, bounded caller-owned static pools (zero hidden globals), and explicit error propagation.
- **Hardware-Free TDD, Conformance & Fuzzing:** 158 unit, integration, RFC conformance, cross-backend TLS, and fuzz tests running under Debug + ASan/UBSan with deterministic mock clocks, entropy, and virtual-wire impairment drivers.

## Performance & Footprint Snapshot

Full measured tables (all 18 ARM Cortex-M4F archives, caller-owned instance `sizeof` RAM budget, Mbed TLS vs. wolfSSL benchmarks, and Google Benchmark methodology) live in **[docs/PERFORMANCE_REPORT.md](docs/PERFORMANCE_REPORT.md)**, **[docs/journal/perf-arm-and-lwip-benchmarks.md](docs/journal/perf-arm-and-lwip-benchmarks.md)**, and **[docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md)**. Live footprint tables are also published to GitHub Actions Job Summaries on every CI run.

| Metric (5-run median, `-O3`) | `charon` | `lwIP 2.2.0` (`NO_SYS=1`) | Relative |
| :--- | ---: | ---: | :--- |
| **ARM Cortex-M4F Flash** (`-Os`, 18 dual-stack libs) | **64,045 B (62.5 KiB)** | — | Measured via `arm-none-eabi-size` |
| **ARM Cortex-M4F Library Static RAM** (`.data + .bss`) | **0 B** *(caller-owned)* | Global pools in `.bss` | Zero hidden globals |
| **Packet Pool Alloc + Free** | **7.74 ns (129.2 M/s)** | 8.57 ns (116.6 M/s) | `charon` 1.11× faster |
| **RFC 1071 Checksum (512 B / 1460 B)** | **27.0 / 70.1 ns** | 28.8 / 72.4 ns | `charon` 1.07× / 1.03× faster |
| **Full-Stack TCP Echo (512 B / 1024 B)** | **650 / 768 ns** | 746 / 909 ns | `charon` 1.15× / 1.18× faster *(this run; ~1.05–1.18× across runs)* |
| **UDP TX (64 B / 1024 B)** | **53.5 / 96.0 ns** | 62.8 / 98.3 ns | `charon` 1.17× / 1.02× faster |
| **UDP RX (64 B / 1024 B)** | 71.8 / 112 ns | **61.3 / 100 ns** | `lwIP` 1.17× (10.5 ns) / 1.12× (12 ns) |
| **ICMPv4 Echo 64 B (full stack)** | 98.6 ns (10.14 M pkt/s) | **85.9 ns (11.64 M pkt/s)** | `lwIP` 1.15× faster (12.7 ns) |
| **ARP Request → Reply (full stack)** | 82.4 ns (12.14 M pkt/s) | **58.1 ns (17.23 M pkt/s)** | `lwIP` 1.42× faster (24.3 ns) |

### Physical Embedded Ethernet Qualification

Charon's production stack is physically qualified over real 100BASE-TX Ethernet controllers on **NUCLEO-F746ZG** (STM32F746ZG Cortex-M7 @ 216 MHz; bare-metal + finite FreeRTOS, ThreadX, and Zephyr qualification) and **PYNQ-Z2** (Zynq-7020 Cortex-A9 @ 650 MHz; bare-metal GEM0) with caches enabled, hardware DMA rings, dual-stack IPv4/IPv6, and Mbed TLS 3.6 (TLS 1.2/1.3 backed by caller-provided static arenas, `0` general-purpose heap allocations): **22/22** protocol & wire-level tests passing on both targets, peak TCP echo throughput of **49.29 Mbps/dir (`98.58 Mbps` aggregate full-duplex)** on STM32F746ZG and **94.85 Mbps/dir (`189.69 Mbps` aggregate full-duplex)** on PYNQ-Z2, and concurrent **8-hour (`28,800 s`) bare-metal physical endurance campaigns** passing on both targets with **0 integrity errors, 0 resource leaks, 0 heap allocations, and 0 DMA ownership errors**. See **[docs/PHYSICAL_QUALIFICATION_REPORT.md](docs/PHYSICAL_QUALIFICATION_REPORT.md)** for full evidence.


## Architecture Overview

```mermaid
flowchart TD
    app["Application (HTTP/1.1, MQTT 3.1.1, mDNS/DNS-SD, SNTPv4, DHCPv4, DNS, TLS: Mbed TLS / wolfSSL)"]
    transport["Transport (Dual-Stack UDPv4/v6, TCPv4/v6 — RFC 9293 + RFC 5961)"]
    network["Network (IPv4 + RFC 815 Frag/Reassembly, ICMPv4, IGMPv2, IPv6, ICMPv6/NDP/SLAAC)"]
    link["Link (Ethernet II + 802.1Q VLAN, ARP, ACD, Netif)"]
    core["Core (result, byte_order, checksum, packet_pool, event_bus, timer_scheduler)"]
    pal["PAL (monotonic_clock, entropy_source, frame_driver, Linux TAP, RTOS adapter)"]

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

Build and run the optional **Mbed TLS 3.6** and **wolfSSL 5.7** backends (including cross-backend interoperability tests and benchmarks):

```bash
cmake -S . -B build/host-tls -G Ninja -DCMAKE_BUILD_TYPE=Release -DCHARON_ENABLE_MBEDTLS=ON -DCHARON_ENABLE_WOLFSSL=ON -DCHARON_BUILD_BENCHMARKS=ON
cmake --build build/host-tls --target test_tls_mbedtls test_tls_wolfssl test_tls_interop bench_tls
ctest --test-dir build/host-tls -R "tls_" --output-on-failure
./build/host-tls/benchmarks/bench_tls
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

Or use the convenience scripts for local verification and releases:

```bash
./tools/build.sh                  # host-debug, host-sanitizers, MinSizeRel no-alloc, ARM Cortex-M4F
./tools/build.sh format           # clang-format + static hygiene check
./tools/build.sh netlab           # NetLab M1, M2, and 20-device scale suites
./tools/release.sh package        # build & package release tarballs locally into dist/
./tools/release.sh trigger        # trigger a GitHub Release on main (auto-bumps patch SemVer)
```

## Using Charon in Your Project

### 1. Add via CMake `FetchContent` (or Git Submodule)

```cmake
include(FetchContent)
set(CHARON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_LINUX_ADAPTER OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_NETLAB OFF CACHE BOOL "" FORCE)

# Optional compile-time sizing knobs (propagated PUBLIC):
# set(CHARON_IPV4_REASSEMBLY_MAX_SIZE "4096U" CACHE STRING "")
# set(CHARON_TCP_MAX_CONNECTIONS "16U" CACHE STRING "")
# set(CHARON_TCP_TX_BUFFER_SIZE "8192U" CACHE STRING "")
# set(CHARON_TCP_RX_WINDOW_SIZE "8192U" CACHE STRING "")

FetchContent_Declare(
    charon
    GIT_REPOSITORY https://github.com/Mrunmoy/charon.git
    GIT_TAG v0.1.0
)
FetchContent_MakeAvailable(charon)

# Link only the protocol layers your firmware uses:
target_link_libraries(my_firmware PRIVATE
    charon::core charon::pal charon::netif charon::eth charon::arp
    charon::ipv4 charon::icmp charon::udp charon::tcp
    # Optional: charon::dhcp charon::dns charon::sntp charon::http
    #           charon::mqtt charon::mdns charon::igmp charon::ipv6
)
```

Or download a prebuilt release tarball (`linux-x86_64`, `arm-cortex-m4`, or `linux-aarch64`) from [GitHub Releases](https://github.com/Mrunmoy/charon/releases) and verify `sha256sum -c SHA256SUMS.txt`.

### 2. Minimal C++20 Wiring & Poll Loop

Implement three small PAL interfaces for your board (`charon::pal::frame_driver`, `charon::pal::monotonic_clock`, and `charon::pal::entropy_source`), then wire the layers on a single network task/loop:

```cpp
#include "charon/arp/arp_layer.hpp"
#include "charon/core/event_bus.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv4/reassembly.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp_layer.hpp"

// Caller-owned static storage (0 B heap, 0 B hidden globals):
constexpr size_t k_buf_size = charon::ipv4::fragment_reassembler::k_max_datagram_size + 64U;
charon::core::packet_pool<k_buf_size, 64U, 64U> pool;
charon::core::event_bus<8U, 32U> bus;
charon::netif::network_interface nif(0U, {my_driver, pool, bus});

charon::eth::ethernet_layer eth;
charon::arp::arp_layer arp({eth, bus, my_clock});
charon::ipv4::ipv4_layer ipv4({eth, arp});
charon::ipv4::fragment_reassembler reassembler(my_clock);
charon::icmp::icmp_layer icmp(ipv4);
charon::udp::udp_layer udp(ipv4);
charon::tcp::tcp_layer tcp({ipv4, my_clock, &my_entropy});

// Setup (propagate/handle all [[nodiscard]] error returns):
ipv4.set_reassembler(&reassembler);
const bool ok =
    eth.register_handler(charon::eth::ethertype::arp, arp) == charon::core::error::ok &&
    eth.register_handler(charon::eth::ethertype::ipv4, ipv4) == charon::core::error::ok &&
    ipv4.register_handler(charon::ipv4::protocol::icmp, icmp) == charon::core::error::ok &&
    ipv4.register_handler(charon::ipv4::protocol::udp, udp) == charon::core::error::ok &&
    ipv4.register_handler(charon::ipv4::protocol::tcp, tcp) == charon::core::error::ok &&
    nif.set_ipv4_config({
        charon::netif::ipv4_address::from_octets(192, 168, 1, 50),
        charon::netif::ipv4_address::from_octets(255, 255, 255, 0),
        charon::netif::ipv4_address::from_octets(192, 168, 1, 1),
    }) == charon::core::error::ok;

// Single-threaded event loop (called on RX IRQ wakeup or 5-10 ms tick):
while (ok && running) {
    while (auto rx = nif.poll_rx()) {
        if (eth.on_rx(nif, std::move(rx.value())) != charon::core::error::ok) { ++rx_errs; }
    }
    reassembler.expire_timeouts();
    if (arp.service(nif) != charon::core::error::ok) { ++arp_errs; }
    if (tcp.service(nif) != charon::core::error::ok) { ++tcp_errs; }
    bus.dispatch();
}
```

Browse all **15 self-contained, zero-allocation runnable examples** in [`examples/README.md`](examples/README.md) (bare-metal PAL skeleton, ACD, DHCP→DNS→SNTP, mDNS, UDP/IGMP multicast, TCP backpressure & reconnect, HTTP server/client, MQTT, TLS boundary, IPv6/TCPv6, full IoT device reference app, and Linux TAP), or see [`netlab/device/charon_device.cpp`](netlab/device/charon_device.cpp) for the NetLab live-TAP harness.

## Testing & Validation

Charon is continuously validated across five independent tiers (all runnable locally via `./tools/build.sh` and `netlab/run.py`):

| Tier | Scope & Harness | Key Verified Results |
| :--- | :--- | :--- |
| **1. Unit, RFC Conformance & Fuzz** | 158 GoogleTest suites + 10,000-input wire-parser fuzzing under Debug and **ASan + UBSan** (`./tools/build.sh debug`, `./tools/build.sh sanitizers`) | **158/158 PASS**, 0 sanitizer findings, 0 dynamic-allocation / exception / RTTI symbols (`tools/check_no_alloc.py`) |
| **2. NetLab Linux Kernel Interop & Faults** | Live `charon_device` over Linux TAP/bridge (`M1`, `M2`, `M3` in `netlab/run.py`) against Linux kernel TCP/IP, `dnsmasq`, `mosquitto`, `nginx`, `chrony`, `avahi`, `radvd`, and `tc/netem` (loss, reorder, duplicate, 1.2s blackholes, link flaps, small-window stalls) | **M1 7/7**, **M2 10/10**, **M3 9/9 PASS**; dual TLS backends (Mbed TLS 3.6 & wolfSSL 5.7) verified |
| **3. Scale & Fair `lwIP 2.2.0` Comparison** | `M5` multi-device scale (up to 200 concurrent devices) and `M6` head-to-head comparison + bidirectional direct `charon` ↔ `lwIP 2.2.0` interop (`netlab/run.py --suite compare`) | **200 concurrent devices** up in `0.15s` (`~3.7–4.3 MiB` RSS/dev, 0 leaks); `tc/netem` loss/reorder TCP `3.07–4.06 Mbps` (matching/beating `lwIP 2.2.0` `3.24–3.33 Mbps`) |
| **4. 24-Hour 50-Device Continuous Soak** | `M7` soak (`netlab/run.py --suite soak --devices 50 --duration 24h`) with independent watchdog and **27,745** injected `tc/netem` fault windows | **2.02 TB** TCP (`423.47M` conns) + **1.69B** UDP datagrams verified, **0 corruptions**, **0 clean-window errors**, **0 RSS drift**, **0 pool/TCB leaks**, TCP p50 `0.544 ms` / p99 `1.332 ms` |
| **5. Real ARM Hardware Validation** | Native ARM64 (Raspberry Pi 3B+, Cortex-A53) & 32-bit ARMv7 (Raspberry Pi 2B, Cortex-A7) NetLab suites + direct Pi 3B+ ↔ Pi 2B physical-Ethernet 64 KiB TCP interop; ARM Cortex-M4F (`-Os`) cross-build | **0 mismatches**, **0 leaks** across physical Ethernet (`88 ms` 64 KiB round-trip); ARM Cortex-M4F `66.8 KiB` Flash / **`0 B`** library static RAM |

## Embedded Integration Checklist

When integrating Charon into a bare-metal or RTOS application (see `netlab/device/charon_device.cpp` for a complete reference wiring):

1. **IPv4 Fragment Reassembly (RFC 815):**
   - Own a `charon::ipv4::fragment_reassembler` whose lifetime exceeds `ipv4_layer`, attach it via `ipv4.set_reassembler(&reassembler)`, and call `reassembler.expire_timeouts()` on every poll/service tick. When unattached (`nullptr`), fragmented IPv4 datagrams (such as `ping -s 3000`) are dropped and counted in `ipv4_stats::rx_fragments_dropped`.
   - `CHARON_IPV4_REASSEMBLY_MAX_SIZE` (CMake `PUBLIC` cache option) defaults to `1500U` when cross-compiling to keep static RAM small (`4 * 1500 B`) and `4096U` on host builds. Set `-DCHARON_IPV4_REASSEMBLY_MAX_SIZE=4096U` on embedded targets that need oversized fragmented ICMP echo (`ping -s 3000`), and size `charon::core::packet_pool` buffers to at least `fragment_reassembler::k_max_datagram_size + 64` bytes.
2. **Wall-Time Monotonic Clock (`charon::pal::monotonic_clock`):**
   - `now_ms()` **must** track real wall-clock milliseconds monotonically (accumulate fractional sub-millisecond remainders from a hardware timer). **Never** synthesize a fallback millisecond increment on sub-ms polls — accelerating stack time silently expires ARP neighbor entries (`arp_stats::cache_expirations`), IPv4 reassembly slots (`reassembly_stats::reassembly_timeouts`), and TCP RTO/TIME-WAIT timers.
3. **Compile-Time TCP Capacity & Window Tuning (CMake `PUBLIC` Cache Options):**
   - `CHARON_TCP_MAX_CONNECTIONS` (default `8U`, RAM-guard range `[2, 64]` — each TCB reserves `CHARON_TCP_TX_BUFFER_SIZE` bytes of TX ring storage, ~`8 KiB`/TCB at defaults, so `16U` uses ~`128 KiB` and `32U` uses ~`256 KiB` per `tcp_layer` instance).
   - `CHARON_TCP_TX_BUFFER_SIZE` (default `8192U`), `CHARON_TCP_RX_WINDOW_SIZE` (default `8192U`), `CHARON_TCP_OOO_SLOTS` (default `4U`, range `[0, 16]`).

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
- [Mbed TLS Security Assessment & Advisory Verification (v0.2.1)](docs/SECURITY_ADVISORIES.md)
- [Proposed v0.3.0 TLS Integration Improvements](docs/V0_3_0_TLS_INTEGRATION_PROPOSAL.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Design Decisions](docs/DESIGN_DECISIONS.md)
- [Coding Standard](docs/CODING_STANDARD.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md) & [Progress](docs/PROGRESS.md)
- [RFC Manifest](docs/RFC_MANIFEST.md) & [RFC Traceability](docs/RFC_TRACEABILITY.md)

## License

MIT License — Copyright (c) 2026 Mrunmoy.
