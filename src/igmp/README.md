# `charon::igmp`

Zero-allocation RFC 2236 IGMPv2 wire codec and multicast host group membership engine.

## RFC References

- [RFC 2236 — Internet Group Management Protocol, Version 2](https://www.rfc-editor.org/rfc/rfc2236)
- [RFC 1112 — Host Extensions for IP Multicasting](https://www.rfc-editor.org/rfc/rfc1112)

## Key Components

- [`igmp_layer.hpp`](include/charon/igmp/igmp_layer.hpp):
  - `parse_message()` / `write_message()` with RFC 1071 ones'-complement checksum validation.
  - `igmp_layer`: 8-slot static multicast group membership table (`join_group`, `leave_group`, `is_member`), unsolicited report + repeat timer, General and Group-Specific Query handling (`max_resp_time` in 1/10s units with entropy jitter), RFC 2236 §3 report suppression & `last_reporter` tracking, and `TTL = 1` Leave Group transmission to `224.0.0.2`.
