# charon

Native modern C++20 embedded networking stack designed for bare-metal microcontrollers, RTOS environments (including `ms-os`), and Linux host simulation.

## Design Pillars

- **Zero dynamic allocation:** No heap usage anywhere in library code, verified automatically in CI via symbol table inspection (`tools/check_no_alloc.py`).
- **Freestanding-ready C++20:** Compiles cleanly with `-fno-exceptions`, `-fno-rtti`, and `-Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Wshadow -Werror`.
- **SOLID & Event-Driven:** Dependency injection, non-blocking single-owner state machines, bounded static pools, and explicit error propagation.
- **Hardware-Free TDD:** Co-located GoogleTest suites with deterministic mock clocks, entropy, and virtual-wire impairment drivers.

## Architecture Overview

```mermaid
flowchart TD
    app["Application / Socket Facade"]
    transport["Transport (UDP, TCP)"]
    network["Network (IPv4, ICMPv4, IPv6, NDP)"]
    link["Link (Ethernet, ARP, Netif)"]
    core["Core (result, byte_order, checksum, static pools, event_bus, timer_scheduler)"]
    pal["PAL (monotonic_clock, entropy_source, frame_driver, logger, critical_section)"]

    app --> transport --> network --> link --> core --> pal
```

## Quick Start

Enter the Nix dev shell (optional if tools are already installed):

```bash
nix develop
```

Build and run tests:

```bash
cmake --preset host-debug
cmake --build --preset host-debug
ctest --preset host-debug --output-on-failure
```

Run with AddressSanitizer and UndefinedBehaviorSanitizer:

```bash
cmake --preset host-sanitizers
cmake --build --preset host-sanitizers
ctest --preset host-sanitizers --output-on-failure
```

Disable tests (or toggle a single module):

```bash
cmake -S . -B build/lib-only -G Ninja -DCHARON_BUILD_TESTS=OFF
cmake -S . -B build/core-only -G Ninja -DCHARON_BUILD_TESTS=OFF -DCHARON_BUILD_TESTS_CORE=ON
```

## Authoritative RFC References

Raw RFC texts are not committed to Git. Use `tools/fetch_rfcs.py` to populate `references/` locally, or follow the official links below (full index in [docs/RFC_MANIFEST.md](docs/RFC_MANIFEST.md)):

- **General:** [RFC 1122](https://www.rfc-editor.org/rfc/rfc1122.txt), [RFC 1123](https://www.rfc-editor.org/rfc/rfc1123.txt), [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119.txt), [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.txt)
- **Checksum:** [RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.txt)
- **Ethernet & ARP:** [RFC 894](https://www.rfc-editor.org/rfc/rfc894.txt), [RFC 826](https://www.rfc-editor.org/rfc/rfc826.txt), [RFC 5227](https://www.rfc-editor.org/rfc/rfc5227.txt), [RFC 2464](https://www.rfc-editor.org/rfc/rfc2464.txt)
- **IPv4 & ICMPv4:** [RFC 791](https://www.rfc-editor.org/rfc/rfc791.txt), [RFC 792](https://www.rfc-editor.org/rfc/rfc792.txt), [RFC 919](https://www.rfc-editor.org/rfc/rfc919.txt), [RFC 922](https://www.rfc-editor.org/rfc/rfc922.txt), [RFC 6864](https://www.rfc-editor.org/rfc/rfc6864.txt)
- **UDP:** [RFC 768](https://www.rfc-editor.org/rfc/rfc768.txt), [RFC 8085](https://www.rfc-editor.org/rfc/rfc8085.txt)
- **TCP:** [RFC 9293](https://www.rfc-editor.org/rfc/rfc9293.txt), [RFC 5681](https://www.rfc-editor.org/rfc/rfc5681.txt), [RFC 6298](https://www.rfc-editor.org/rfc/rfc6298.txt), [RFC 7323](https://www.rfc-editor.org/rfc/rfc7323.txt), [RFC 2018](https://www.rfc-editor.org/rfc/rfc2018.txt), [RFC 6675](https://www.rfc-editor.org/rfc/rfc6675.txt), [RFC 6582](https://www.rfc-editor.org/rfc/rfc6582.txt), [RFC 5961](https://www.rfc-editor.org/rfc/rfc5961.txt)
- **DHCP & DNS:** [RFC 2131](https://www.rfc-editor.org/rfc/rfc2131.txt), [RFC 2132](https://www.rfc-editor.org/rfc/rfc2132.txt), [RFC 9915](https://www.rfc-editor.org/rfc/rfc9915.txt), [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034.txt), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.txt), [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891.txt)
- **IPv6 & Multicast:** [RFC 8200](https://www.rfc-editor.org/rfc/rfc8200.txt), [RFC 4443](https://www.rfc-editor.org/rfc/rfc4443.txt), [RFC 4861](https://www.rfc-editor.org/rfc/rfc4861.txt), [RFC 4862](https://www.rfc-editor.org/rfc/rfc4862.txt), [RFC 9776](https://www.rfc-editor.org/rfc/rfc9776.txt), [RFC 9777](https://www.rfc-editor.org/rfc/rfc9777.txt)

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Design Decisions](docs/DESIGN_DECISIONS.md)
- [Coding Standard](docs/CODING_STANDARD.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [RFC Manifest](docs/RFC_MANIFEST.md) & [RFC Traceability](docs/RFC_TRACEABILITY.md)
- [Development Journal — M1 Core Infrastructure](docs/journal/m1-core-infrastructure.md)

## License

MIT License — Copyright (c) 2026 Mrunmoy.
