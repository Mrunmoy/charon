# Charon Design Decisions (ADR Log)

## ADR-001: C++20 Standard with `-fno-exceptions` and `-fno-rtti`
- **Decision:** Target **C++20** (`cxx_std_20`) across all library and test targets, with `-fno-exceptions -fno-rtti` enforced on all library targets.
- **Rationale:** Installed host compilers (GCC 11.4, Clang 14.0) and `ms-os`'s ARM toolchain (`arm-none-eabi-g++` 12.3.rel1) fully support C++20 (`std::span`, `concepts`, `std::endian`, `std::bit_cast`, `consteval`, designated initializers), whereas C++23 library types (`std::expected`, `std::byteswap`) are unavailable in GCC 11.4 `libstdc++`.
- **Consequence:** Provide a lightweight, allocation-free `charon::core::result<T>` type and `charon::core::byte_order` helpers in C++20.

## ADR-002: Zero Dynamic Memory Allocation with Automated Verification
- **Decision:** Prohibit all heap allocations anywhere in `charon` library code, including initialization. Enforce via `tools/check_no_alloc.py` scanning compiled `.a` symbol tables as part of CTest.
- **Rationale:** Embedded RTOS and bare-metal systems require deterministic RAM budgets and immunity to heap fragmentation.
- **Consequence:** All pools, queues, protocol tables, subscribers, and timers have compile-time capacities and explicit exhaustion errors.

## ADR-003: HelixDrift Coding Standard & STL-Style Naming
- **Decision:** Adopt HelixDrift's `CODING_STANDARD.md`, `.clang-format` (Allman, 4 spaces, 100 cols), and `.clang-tidy` (`snake_case` types/methods, `m_` members, `k_` constants, `CamelCase` template parameters), rooted in `namespace charon` under the MIT license.
- **Rationale:** Keeps codebases consistent across the author's embedded C++ projects and enforces strict const-correctness, `[[nodiscard]]`, and zero non-const globals mechanically.

## ADR-004: Safe Bounds-Checked Packet Parsing (No Packed-Struct Type Punning)
- **Decision:** Never cast raw `uint8_t*` packet buffers to `__attribute__((packed))` C++ structs. Parse and serialize headers explicitly via `byte_reader` / `byte_writer` over `std::span<const uint8_t>` / `std::span<uint8_t>`.
- **Rationale:** Eliminates undefined behavior, strict-aliasing violations, unaligned-access faults on Cortex-M (`-mno-unaligned-access` in `ms-os`), and host endianness assumptions.

## ADR-005: Single-Owner Event-Driven Reactor Core
- **Decision:** Protocol modules are non-blocking, single-owner state machines driven by `service()` and externally supplied `pal::monotonic_clock`. Concurrency is confined to ISR-to-core boundaries (SPSC ring buffers / critical sections).
- **Rationale:** Eliminates lock-ordering deadlocks, works identically in bare-metal superloops, RTOS `netd` threads (`ms-os`), Linux TAP processes, and deterministic unit tests.

## ADR-006: `pal::entropy_source` Handling for Hardware Without TRNG
- **Decision:** Require an injected `pal::entropy_source` for TCP ISN, DHCP XID, DNS TXID, and ephemeral ports. Provide a deterministic mock source for tests only; document that platforms lacking a hardware TRNG (such as `ms-os` Zynq-7000 where `hal::rngRead` returns `kNoSys`) must supply a platform-seeded CSPRNG and explicitly acknowledge the entropy assumption.

## ADR-007: `ms-os` Compatibility Seam
- **Decision:** Align `charon::pal::frame_driver` with `ms-os`'s `IFrameDriver` (`send_frame`, `recv_frame`, `link_up`, `mac_address`) and design the stack facade to adapt cleanly behind `ms-os`'s `INetEngine`.
- **Rationale:** Allows drop-in replacement of `LwipEngine` in `ms-os` without rewriting `NetService`, `EngineSocketBackend`, or `NetdService`.
