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
