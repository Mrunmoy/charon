# Post-M8 — ARM Cortex-M4F Nix Cross-Compile, lwIP 2.2.0 Benchmarks & Hot-Path Optimizations

## Overview

Following Milestone 8, PRs #17–#20 added reproducible ARM Cortex-M4F cross-compilation via Nix, a self-contained Google Benchmark comparison against `lwIP 2.2.0` (`NO_SYS=1`), an empirical `-flto` bottleneck investigation, and a round of zero-compromise hot-path optimizations that boosted throughput while shrinking ARM Thumb-2 flash size.

```mermaid
flowchart LR
    NIX["Nix Flake (nixos-24.05)\ngcc-arm-embedded 12.3.1"] --> ARM["ARM Cortex-M4F -Os\n41,730 B Flash / 0 B Static RAM"]
    BENCH["Google Benchmark v1.9.1\ncharon vs lwIP 2.2.0 (NO_SYS=1)"] --> OPT["Hot-Path Optimizations\n(Checksum, In-Place ICMP, Inline Buffer, ARP Cache)"]
    OPT --> CI["CI: Debug + ASan/UBSan + Benchmarks + ARM"]
```

## Key Changes

- **Nix ARM Cortex-M4F Toolchain & ILP32 Verifier (PR #17):**
  - Added `flake.nix` (`devShells.default` for development/fuzzing/TAP debugging and `devShells.arm` for CI) + `tools/ci/arm_build.sh`.
  - Extended `tools/check_no_alloc.py` with ILP32 (`j`) `size_t` C++ ABI new/delete and exception symbols, added `tools/test_check_no_alloc.py` to CTest, and made `charon_verify_no_alloc` part of `ALL` on cross builds.
- **`charon` vs. `lwIP 2.2.0` Benchmark Suite & RAM Transparency (PR #18):**
  - Added `benchmarks/bench_charon_vs_lwip.cpp` (fetching Google Benchmark `v1.9.1` and `lwIP 2.2.0` cleanly via `FetchContent`) and `benchmarks/charon_ram_report.cpp` (`sizeof` table explaining why library static RAM is `0 B` on ARM while caller-owned instance RAM is `63,712 B` for an IPv4+UDP+TCP stack with 16-packet pool).
  - Replaced the per-word branching checksum loop in `src/core/checksum.cpp` with a branchless 32-bit `memcpy` word accumulator (RFC 1071 §2(B)), yielding an immediate 12× speedup on 1460 B buffers.
- **Hot-Path Optimizations Without Compromising SOLID / Event-Driven Design (PRs #19–#20):**
  - Upgraded `checksum_accumulator::add_bytes` to a 2-accumulator counted 8-byte loop + direct even-aligned `add_u16`/`add_u32` fast paths (**1.35–1.41× faster than lwIP 2.2.0** on 512 B and 1460 B payloads, 5-run medians).
  - Extracted RFC 1624 Eq. 3 `core::checksum_adjust` and implemented zero-copy in-place ICMPv4 Echo Replies in `icmp_layer` when headroom suffices (cutting ICMP Echo latency roughly in half).
  - Inlined `packet_buffer` hot observers/modifiers (`data`, `length`, `headroom`, `tailroom`, `reset`, `prepend`, `append`, `pull`, `trim`) in `packet_buffer.hpp`, eliminating 8–12 cross-TU calls per packet.
  - Replaced redundant `byte_reader`/`byte_writer` field checks after upfront length validation in `ipv4/header.cpp`, `eth/frame.cpp`, and `icmp/packet.cpp` with named-offset fixed-extent spans.
  - Cached driver MAC/MTU at `network_interface` construction and added a re-validated O(1) `m_last_hit` lookup hint in `arp_layer` (zero extra RAM — fits inside existing struct padding).
  - Total ARM Cortex-M4F Thumb-2 flash across all 16 bare-metal libraries **shrank from `42,368 B` to `41,730 B` (`40.8 KiB`)**, with **0 B** static RAM, **0** forbidden symbols, and **98/98** tests passing under Debug + ASan/UBSan.

## Investigation Notes (`-flto` & Static Polymorphism)

An empirical `-flto` experiment confirmed that the remaining ~1.4× gap on tiny 64 B full-stack packets versus lwIP (`LWIP_NOASSERT=1`) comes primarily from:
1. Runtime-registered handler tables (`m_handlers`, `m_endpoints`) holding base-class pointers that cannot be statically devirtualized.
2. Full bounds-checked struct decode/encode (zero raw struct punning) and per-layer stats/RFC validation checks.
3. Virtual `packet_allocator` indirection on pool acquire/release.

Keeping the clean runtime-polymorphic SOLID architecture was chosen over moving the entire stack into header-only templates, since host throughput already reaches **3.31–5.15 Mpkt/s** (far beyond embedded 100 Mbps / 1 Gbps wire rates) while keeping compile times fast and ARM flash under `41 KiB`.

## Inline Checksum & O(1) L2/L3 Handler Fast Paths (PR #22)

### Environment & Build Flags
- **Host:** Linux x86_64, `Intel(R) Core(TM) i7-8700K CPU @ 3.70GHz` (12 logical CPUs, up to 4.70 GHz turbo, CPU frequency scaling enabled).
- **Host compiler & flags:** `g++ 11.4.0` (Ubuntu 22.04), `-DCMAKE_BUILD_TYPE=Release -DCHARON_BUILD_BENCHMARKS=ON` (`-O3 -DNDEBUG -std=c++20 -fno-exceptions -fno-rtti`).
- **ARM compiler & flags:** `arm-none-eabi-g++ 12.3.1` (`nix develop .#arm`, `nixos-24.05`), `-Os -mcpu=cortex-m4 -mthumb -mfpu=fpv4-sp-d16 -mfloat-abi=hard -fno-exceptions -fno-rtti -ffunction-sections -fdata-sections`.
- **Benchmark invocation:** `./build/bench/benchmarks/bench_charon_vs_lwip --benchmark_repetitions=5 --benchmark_report_aggregates_only=true --benchmark_min_time=0.1s`.

### Changes & Measured Impact
- **Inline `core::checksum_accumulator` (`add_u16`, `add_u32`, `finalize`):** Moved the hot scalar accumulation methods into `checksum.hpp` (keeping per-call one's-complement folding via `detail::fold_to_u16` so unbounded streaming calls can never overflow `uint32_t`). Eliminated 5–8 cross-TU calls per IPv4/UDP packet.
- **Fixed-extent `core::verify_checksum_20`:** Added an inline 20-byte header verifier used by `ipv4::parse_header` for standard option-free IPv4 headers.
- **O(1) L2/L3 handler fast paths:** Added cached pointers for IPv4 in `eth::ethernet_layer` (`m_ipv4_handler`) and ICMP/TCP/UDP in `ipv4::ipv4_layer` (unified through `cached_slot()`), plus unicast-first ordering in `ipv4_layer::accept_destination`.
- **Results & run-to-run variance:** On the same host under lower background load and higher turbo clock than the PR #20 run, both `charon` and `lwIP 2.2.0` measured faster in absolute nanoseconds (e.g., lwIP's 1460 B checksum moved from 142 ns to 51.9 ns while `charon` moved from 101 ns to 54.0 ns). Comparing within the same 5-run invocation, `charon` reached **142 ns (7.06 M pkt/s)** on full-stack ICMPv4 Echo (within 36 ns of lwIP's 106 ns), **78.5 / 137 ns** on UDP TX 64 B / 1024 B (within 11–21 ns of lwIP), **129 ns** on UDP RX 1024 B (within 27 ns of lwIP), and **7.98 ns** on Packet Pool alloc+free (**1.30× faster than lwIP**), at **42,134 B (`41.1 KiB`)** ARM Cortex-M4F flash and **0 B** static RAM with **102/102** tests passing.

## Netif Inlining, Seeded Checksums & O(1) UDP Lookup — 40.7 KiB ARM Flash (PR #23)

### Changes
- **Inlined trivial `netif::network_interface` observers & `transmit()`** (`network_interface.hpp`): Eliminated 11 cross-TU calls per ICMPv4 Echo and 6–8 per UDP RX/TX while shrinking ARM Cortex-M4F flash by **464 B** (`42,134 B` → **`41,670 B` / `40.7 KiB`**).
- **Architecture-specialized checksum loop & `core::internet_checksum_seeded`** (`checksum.hpp`, `checksum.cpp`): Kept the 32-bit-load / dual-64-bit-accumulator loop on 64-bit hosts (`if constexpr (sizeof(size_t) == 8U)`) while using a compact dual-32-bit-accumulator ≤ 64 KiB block loop on 32-bit targets (ARM Cortex-M4F), and added public `core::finalize_word_sum` and `core::internet_checksum_seeded` helpers.
- **Single-fold IPv4 header checksum & header-seeded UDP RX/TX** (`ipv4/header.cpp`, `udp/header.cpp`): Replaced 8 sequential folds in `ipv4::write_header` with a single 9-word `uint32_t` sum + `core::finalize_word_sum`, and factored a file-local `pseudo_header_sum` in `udp/header.cpp` so already-in-register UDP header words are folded into the checksum seed on both TX and RX without re-reading the 8-byte header from memory.
- **Const-correct O(1) `udp_layer::find_observer` & ICMP echo-first dispatch** (`udp_layer.hpp`, `udp_layer.cpp`, `icmp_layer.cpp`): Tracked `m_bound_count`, `m_exact_ip_count`, `m_active_limit`, and `m_single_idx` (+8 B in `sizeof(udp_layer)` → 192 B) for O(1) single-endpoint lookup and wildcard-only short-circuiting while keeping `find_observer` strictly `const noexcept`; moved `echo_request`/`echo_reply` checks ahead of the 5 deprecated ICMP type checks.

### Measured Impact (same host/compilers as PR #22, 5-run CPU medians)
- **Packet Pool Alloc + Free:** `charon 7.81 ns` vs `lwIP 10.1 ns` — **`charon` 1.29× faster**.
- **RFC 1071 Checksum (512 B / 1460 B):** `charon 20.2 / 50.4 ns` vs `lwIP 24.7 / 49.7 ns` — **`charon` 1.22× faster on 512 B**, **within 0.7 ns (1.4%) on 1460 B**.
- **Full-Stack UDP TX (64 B / 1024 B):** `charon 79.0 / 114 ns` vs `lwIP 61.2 / 104 ns` — within **10 ns (10%) on 1024 B** (down from 18% in PR #22).
- **Full-Stack UDP RX (64 B / 1024 B):** `charon 86.6 / 150 ns` vs `lwIP 78.6 / 96.6 ns` — within **8.0 ns (10%) on 64 B** (down from 49% in PR #22).
- **Full-Stack ICMPv4 Echo (64 B):** `charon 118 ns (8.51 M pkt/s)` vs `lwIP 83.0 ns` — down from `142 ns` in PR #22.
- **ARM Cortex-M4F Flash:** **`41,670 B` (`40.7 KiB`)**, **0 B** static RAM, **0** forbidden symbols across 16 archives, **104/104** tests passing under Debug + ASan/UBSan.

## Full-Stack ARP & TCP Benchmarks vs. lwIP 2.2.0 + TCP/ARP Hot-Path Wins (PR #24)

### Changes
- **Head-to-head ARP & TCP Echo benchmarks** (`benchmarks/bench_charon_vs_lwip.cpp`): Added `bench_arp_reply_{charon,lwip}` (ARP Request → Reply over Ethernet) and `bench_tcp_echo_{charon,lwip}` (2-peer full-stack Eth+IPv4+ARP+TCP echo at 512 B and 1024 B over a zero-allocation static frame queue).
- **2-chunk `std::memcpy` TCP TX ring copy** (`src/tcp/tcp_layer.cpp`): Replaced the byte-by-byte modulo copy loop in `tcp_layer::send` with a 2-chunk `std::memcpy`.
- **Piggybacked TCP ACK suppression** (`src/tcp/tcp_layer.cpp`): Tracked `conn->snd_nxt` across `on_tcp_data` and `flush_tx` so when an outbound data/FIN segment already carries `k_flag_ack` with the updated `conn->rcv_nxt`, the redundant standalone pure ACK segment is suppressed.
- **Seeded TCP checksum & option fast path** (`src/tcp/header.cpp`): Switched `tcp::compute_ipv4_checksum` to `core::internet_checksum_seeded` and guarded option serialization behind `if (opt_len > 0U)`.
- **Zero-copy in-place ARP Reply** (`src/arp/arp_layer.cpp`): Reused the inbound packet lease in-place for ARP replies when `headroom() >= eth::k_header_size && length() >= k_packet_size`, eliminating the second pool acquire/free.

### Measured Impact (same host/compilers as PR #22, 5-run CPU medians)
- **Full-Stack TCP Echo (512 B / 1024 B):** Dropped from `1,557 / 2,500 ns` down to **`698 / 832 ns`** (**2.2–3.0× faster**), beating `lwIP 2.2.0` (`738 / 870 ns`) by **1.06× / 1.05×** (**1.37 / 2.29 GiB/s** bidirectional full-stack throughput).
- **RFC 1071 Checksum (64 / 512 / 1460 B):** `charon` **`6.66 / 26.6 / 70.8 ns`** vs `lwIP` `8.70 / 34.3 / 76.8 ns` — **`charon` 1.31× / 1.29× / 1.08× faster**.
- **Packet Pool Alloc + Free:** `charon` **`10.0 ns`** vs `lwIP` `10.7 ns` — **`charon` 1.07× faster**.
- **Full-Stack UDP TX (64 B / 1024 B):** `charon` **`65.6` / 107 ns** vs `lwIP` `77.3` / **103 ns** (`charon` **1.18× faster** on 64 B, within 4 ns on 1024 B).
- **Full-Stack ARP Request → Reply:** `charon 108 ns (9.23 M pkt/s)` vs `lwIP 63.5 ns`.
- **ARM Cortex-M4F Flash:** **`41,710 B` (`40.7 KiB`)**, **0 B** static RAM, **0** forbidden symbols across 16 archives, **106/106** tests passing under Debug + ASan/UBSan.

## Single-Caller Inline Codecs & O(1) Ethernet ARP Dispatch (PR #25)

### Changes
- **Single-check fixed-extent ARP codec** (`src/arp/include/charon/arp/packet.hpp`, `src/arp/packet.cpp`): Replaced 18 per-field `byte_reader`/`byte_writer` checks across `arp::parse_packet` and `arp::write_packet` with single upfront `< k_packet_size` guards and named-offset `std::span<const uint8_t, k_packet_size>` / `std::span<uint8_t, k_packet_size>` accesses.
- **O(1) Ethernet ARP handler cache** (`src/eth/include/charon/eth/ethernet_layer.hpp`, `src/eth/ethernet_layer.cpp`, `src/eth/tests/test_eth.cpp`): Added `m_arp_handler` alongside `m_ipv4_handler` unified through `cached_slot(uint16_t)` (non-const and `const` overloads, +8 B in `sizeof(eth::ethernet_layer)` → 176 B) and extended cache register/unregister/re-register unit test coverage to ARP.
- **Inlined single-caller hot-path codecs** (`eth/frame.hpp`, `ipv4/header.hpp`, `udp/header.hpp`, `icmp/packet.hpp`, `arp/packet.hpp`): Moved single-caller wire codecs (`eth::parse_header`/`write_header`, `ipv4::parse_header`/`write_header`, `udp::parse_header`/`write_segment_header`, `icmp::parse_header`, `arp::parse_packet`) inline into their public headers, consolidated shared wire-offset constants into `detail::` namespaces, and deleted the now-unneeded `src/eth/frame.cpp` and `src/ipv4/header.cpp` translation units. Multi-caller helpers (`arp::write_packet`, `icmp::write_message_header`, `udp::compute_ipv4_checksum`) remain out-of-line.

### Measured Impact (same host/compilers as PR #22, 5-run CPU medians)
- **ARM Cortex-M4F Flash:** Shrank by **708 B** from `41,710 B` (`40.7 KiB`) down to **`41,002 B` (`40.0 KiB`)** (`libcharon_arp.a` -540 B, `libcharon_ipv4.a` -88 B, `libcharon_udp.a` -68 B, `libcharon_eth.a` -8 B, `libcharon_icmp.a` -4 B), **0 B** static RAM, **0** forbidden symbols across 16 archives, **106/106** tests passing under Debug + ASan/UBSan.
- **Full-Stack UDP RX (64 B):** `charon 75.8 ns (13.19 M pkt/s)` vs `lwIP 67.6 ns` — within **8.2 ns (1.12×)**.
- **Full-Stack UDP TX (64 B / 1024 B):** `charon` **`63.7 / 111 ns`** vs `lwIP` `81.2 / 130 ns` (**`charon` 1.27× / 1.17× faster**).
- **Full-Stack ICMPv4 Echo (64 B):** `charon 123 ns (8.11 M pkt/s)` vs `lwIP 101 ns` (**1.22×**, down from 1.38× in PR #24).
- **Full-Stack ARP Request → Reply:** `charon 104 ns (9.62 M pkt/s)` vs `lwIP 57.7 ns` (note: earlier quiet runs measured `89.4 ns` vs `58.1 ns`; host turbo scaling introduces ~10–15 ns run-to-run variance).
- **Full-Stack TCP Echo (512 B / 1024 B):** `charon 760 / 853 ns` vs `lwIP 729 / 1009 ns` — near parity (~1.05× across repeated runs; the `1009 ns` lwIP 1024 B reading reflects host frequency-scaling noise rather than a PR #25 speedup).

## Inline `network_interface::poll_rx()` & `arp::write_packet()` (PR #26)

### Changes
- **Inlined `netif::network_interface::poll_rx()`** (`src/netif/include/charon/netif/network_interface.hpp`, `src/netif/network_interface.cpp`): Mirroring `transmit()`, moved `poll_rx()` inline into the header, returned `lease` directly via NRVO instead of moving `packet_lease` out and back into a second `core::result`, and marked cold error paths `[[unlikely]]`.
- **Inlined `arp::write_packet()`** (`src/arp/include/charon/arp/packet.hpp`, `src/arp/CMakeLists.txt`, `src/arp/README.md`): Moved `arp::write_packet()` inline alongside `arp::parse_packet()` using the shared `charon::arp::detail` offsets and deleted the now-unneeded `src/arp/packet.cpp` translation unit.

### Measured Impact (same host/compilers as PR #22, single 5-run CPU median sweep)
- **ARM Cortex-M4F Flash:** Shrank another **232 B** from `41,002 B` (`40.0 KiB`) down to **`40,770 B` (`39.8 KiB`)** (`libcharon_netif.a` -324 B, `libcharon_arp.a` +40 B, `libcharon_acd.a` +52 B), breaking under **40 KiB** across all 16 dual-stack archives with **0 B** static RAM and **0** forbidden symbols.
- **Note on attribution & variance:** Within-run CV was `< 1.3%` on RX/TX/TCP in this sweep, but host turbo/load shifts between separate sweeps still move absolute baselines by ~10–15 ns (e.g., untouched checksum and pool microbenchmarks also shifted). Within-sweep relative ratios vs. `lwIP 2.2.0` on this build:
- **Full-Stack ICMPv4 Echo (64 B):** **`98.6 ns` (`10.14 M pkt/s`)** vs `lwIP 85.9 ns` — within **12.7 ns (1.15×)**.
- **Full-Stack ARP Request → Reply:** **`82.4 ns` (`12.14 M pkt/s`)** vs `lwIP 58.1 ns` — within **24.3 ns (1.42×)**.
- **Full-Stack UDP RX (64 B / 1024 B):** **`71.8 ns` (`13.92 M pkt/s`) / `112 ns` (`8.52 GiB/s`)** vs `lwIP 61.3 / 100 ns` — within **10.5 ns (1.17×) / 12 ns (1.12×)**.
- **Full-Stack UDP TX (64 B / 1024 B):** **`53.5 ns` (`18.69 M pkt/s`) / `96.0 ns` (`9.94 GiB/s`)** vs `lwIP 62.8 / 98.3 ns` — **`charon` 1.17× / 1.02× faster** on both sizes.
- **Full-Stack TCP Echo (512 B / 1024 B, 2-peer):** **`650 ns` (`1.47 GiB/s`) / `768 ns` (`2.48 GiB/s`)** vs `lwIP 746 / 909 ns` — **`charon` 1.15× / 1.18× faster** in this sweep (earlier sweeps measured ~1.05× / near parity).
