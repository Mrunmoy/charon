# `charon::core`

Allocation-free, exception-free core primitives shared by every protocol layer.

## Components

- `error.hpp` / `result.hpp` — Strongly typed error codes and `result<T>` without exceptions.
- `byte_order.hpp` — Fixed-extent big-endian helpers, `byte_reader`, and `byte_writer`.
- `checksum.hpp` — Streaming and one-shot Internet checksum ([RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.txt)).
- `ring_buffer.hpp`, `fixed_vector.hpp`, `object_pool.hpp` — Bounded static containers and RAII object leasing.
- `packet_buffer.hpp` — Cache-line aligned `packet_pool` with headroom/tailroom and move-only `packet_lease`.
- `event_bus.hpp` — Non-recursive static pub/sub bus with generational subscription handles.
- `timer_scheduler.hpp` — Wraparound-safe static timer scheduler with generational handles.

## References

- [RFC 1071 — Computing the Internet Checksum](https://www.rfc-editor.org/rfc/rfc1071.txt)
- [Dev Journal](../../docs/journal/m1-core-infrastructure.md)
