# `charon::sntp`

Zero-allocation RFC 4330 SNTPv4 wire codec and UDP client.

## RFC References

- [RFC 4330 — Simple Network Time Protocol (SNTP) Version 4](https://www.rfc-editor.org/rfc/rfc4330)

## Key Components

- [`sntp_client.hpp`](include/charon/sntp/sntp_client.hpp):
  - `ntp_timestamp` (64-bit NTP fixed-point <-> Unix milliseconds conversion).
  - `parse_packet()` / `write_packet()` (48-byte SNTPv4 codec).
  - `sntp_client`: ephemeral UDP port binding, entropy-randomized originate timestamp nonce (anti-spoofing), Kiss-o'-Death (`stratum == 0`) detection, `leap_indicator == 3` rejection, retry/timeout timer, and `sntp_observer` callbacks.
