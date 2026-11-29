# `charon::pal`

Platform Abstraction Layer isolating protocol modules from OS, RTOS, and MCU hardware APIs.

## Interfaces

- `monotonic_clock.hpp` — Millisecond monotonic timebase.
- `entropy_source.hpp` — Cryptographic/protocol randomness source.
- `frame_driver.hpp` — Layer-2 frame TX/RX, MAC, MTU, link state, and offload capabilities.
- `rtos_adapter.hpp` — Header-only zero-allocation C-ABI adapters (`rtos_frame_driver`, `rtos_clock`, `rtos_entropy`) for RTOS and bare-metal HALs.
- `logger.hpp` — Allocation-free diagnostic logger interface.
- `critical_section.hpp` — Critical section and RAII `critical_guard`.

## Adapters

- `mock_platform.hpp` — Deterministic clock, PRNG entropy, and virtual-wire frame driver with loss/corruption/duplication hooks for TDD.
- `linux_platform.hpp` / `linux_platform.cpp` (`charon::pal::linux`) — `CLOCK_MONOTONIC`, `getrandom(2)`, and non-blocking `/dev/net/tun` TAP driver.

## References

- [Architecture](../../docs/ARCHITECTURE.md)
- [Dev Journal](../../docs/journal/m1-core-infrastructure.md)
