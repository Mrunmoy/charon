# `charon::sntp`

Zero-allocation RFC 4330 SNTPv4 wire codec and UDP client.

## RFC References

- [RFC 4330 — Simple Network Time Protocol (SNTP) Version 4](https://www.rfc-editor.org/rfc/rfc4330)

## Key Components

- [`sntp_client.hpp`](include/charon/sntp/sntp_client.hpp):
  - `ntp_timestamp` (64-bit NTP Era 0/1 fixed-point <-> Unix milliseconds conversion, 1970–2104).
  - `parse_packet()` / `write_packet()` (48-byte SNTPv4 codec).
  - `sntp_client`: RAII ephemeral UDP port binding, originate timestamp nonce (entropy-backed when `entropy_source` is supplied; increments `entropy_failures` and falls back to monotonic-clock mixing otherwise), RFC 4330 §5 round-trip delay `(T4 - T1) - (T3 - T2)`, Kiss-o'-Death (`stratum == 0`) detection, `leap_indicator == 3` rejection, retry/timeout timer, and `sntp_observer` callbacks.
