# Dev Journal — Milestone 1: Core Infrastructure

**Applicable RFC:** [RFC 1071 — Computing the Internet Checksum](https://www.rfc-editor.org/rfc/rfc1071.txt)

## Goals

Build the allocation-free, exception-free, RTTI-free foundation (`charon::core`, `charon::pal`, `charon::netif`) that every protocol layer depends on, verified end-to-end with co-located GoogleTest suites, sanitizers, and static symbol inspection.

## Packet Lifecycle & Ownership

```mermaid
sequenceDiagram
    participant Pool as packet_pool (static)
    participant Nif as network_interface
    participant Drv as pal::frame_driver
    participant Layer as Upper Layer

    Nif->>Pool: acquire_packet(headroom=0)
    Pool-->>Nif: packet_lease
    Nif->>Drv: recv_frame(tail_span)
    Drv-->>Nif: bytes_read
    Nif->>Layer: move packet_lease
    Layer->>Pool: ~packet_lease() -> release_raw()
```

## Key Engineering Notes

### 1. Eliminating Hidden `operator delete` (`_ZdlPvm`) in `-fno-rtti` Libraries
During our first `check_no_alloc.py` run, `libcharon_pal_linux.a` failed with an undefined reference to `_ZdlPvm` despite zero heap allocations in code. The culprit was `public virtual ~interface() = default;` on PAL interfaces, which forces the Itanium ABI to emit a deleting destructor (`D0`) in the vtable. Switching all non-owning abstract interfaces (`monotonic_clock`, `entropy_source`, `frame_driver`, `logger`, `critical_section`, `packet_allocator`, `pool_releaser`, `event_observer`, `event_publisher`, `timer_service`) to `protected: ~interface() noexcept = default;` eliminated both the deleting destructor symbol and polymorphic-`delete` misuse at compile time.

### 2. UBSan Compatibility with `-fno-rtti`
Enabling `-fsanitize=address,undefined` on host tests failed to link against `-fno-rtti` static libraries because UBSan's `vptr` sanitizer requires `typeinfo` symbols. Adding `-fno-sanitize=vptr` keeps full ASan + UBSan coverage (bounds, overflow, null deref, alignment, shift, lifetime) while preserving strict `-fno-rtti` on library targets.

### 3. Error Propagation Discipline
Every fallible operation returns `[[nodiscard]] error` or `[[nodiscard]] result<T>`. Errors trickle up without unnecessary translation and are never discarded with `(void)` casts.

## Verification Results
- `host-debug`: 17/17 tests passed.
- `host-sanitizers` (ASan + UBSan): 17/17 tests passed.
- `charon_no_dynamic_allocation`: Passed across all static archives.
- `clang-format --dry-run --Werror`: Clean.
