# Milestone 8 — Hardening, Fuzzing & `ms-os` Integration

## Overview

Milestone 8 closes the v1.0 roadmap by adding continuous parser fuzzing, the `ms-os` / RTOS PAL adapter, an ARM Cortex-M4F cross-compilation toolchain file, and the final performance and security review reports.

```mermaid
flowchart LR
    MSOS["ms-os RTOS HAL\n(IFrameDriver / SysTick / TRNG)"] --> PAL["pal::msos\n(rtos_frame_driver, rtos_clock, rtos_entropy)"]
    PAL --> CHARON["charon Dual-Stack Engine\n(79.1 KiB flash / 480 B static RAM)"]
    FUZZ["fuzz/test_fuzz_parsers\n(10,000 mutated inputs x 12 parsers)"] --> CI["CI: Debug + ASan/UBSan + check_no_alloc"]
```

## Key Deliverables

- **`fuzz/test_fuzz_parsers.cpp`:** Deterministic 10,000-iteration fuzz suite exercising all 12 wire parsers (`eth`, `arp`, `ipv4`, `udp`, `tcp`, `dhcp`, `dns`, `ipv6`, `icmpv6`, `igmp`, `sntp`, `http`) under ASan + UBSan on every CI run.
- **`src/pal/include/charon/pal/msos_adapter.hpp`:** Header-only, zero-allocation C-ABI adapters (`rtos_frame_driver`, `rtos_clock`, `rtos_entropy`) ready for direct drop-in integration with `ms-os`.
- **`cmake/toolchains/arm-cortex-m4.cmake`:** Ready-to-use `arm-none-eabi` Cortex-M4F toolchain file.
- **`docs/PERFORMANCE_REPORT.md` & `docs/SECURITY_REVIEW.md`:** Complete footprint breakdown and threat-model audit.
