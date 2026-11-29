# Milestone 8 — Hardening, Fuzzing & RTOS Integration

## Overview

Milestone 8 closes the v1.0 roadmap by adding continuous parser fuzzing, the generic RTOS/bare-metal C-ABI PAL adapter, an ARM Cortex-M4F cross-compilation toolchain file, and the final performance and security review reports.

```mermaid
flowchart LR
    RTOS["RTOS / Bare-Metal HAL\n(MAC Driver / SysTick / TRNG)"] --> PAL["pal::rtos\n(rtos_frame_driver, rtos_clock, rtos_entropy)"]
    PAL --> CHARON["charon Dual-Stack Engine\n(79.1 KiB x86_64 .text / 480 B .data at M8)"]
    FUZZ["fuzz/test_fuzz_parsers\n(10,000 mutated inputs x 12 parsers)"] --> CI["CI: Debug + ASan/UBSan + check_no_alloc"]
```

## Key Deliverables

- **`fuzz/test_fuzz_parsers.cpp`:** Deterministic 10,000-iteration fuzz suite exercising all 12 wire parsers (`eth`, `arp`, `ipv4`, `udp`, `tcp`, `dhcp`, `dns`, `ipv6`, `icmpv6`, `igmp`, `sntp`, `http`) under ASan + UBSan on every CI run.
- **`src/pal/include/charon/pal/rtos_adapter.hpp`:** Header-only, zero-allocation C-ABI adapters (`rtos_frame_driver`, `rtos_clock`, `rtos_entropy`) ready for drop-in integration with any RTOS or bare-metal HAL.
- **`cmake/toolchains/arm-cortex-m4.cmake`:** Ready-to-use `arm-none-eabi` Cortex-M4F toolchain file.
- **`docs/PERFORMANCE_REPORT.md` & `docs/SECURITY_REVIEW.md`:** Complete footprint breakdown and threat-model audit.
