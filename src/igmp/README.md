# `charon::igmp`

Zero-allocation RFC 2236 IGMPv2 wire codec and multicast host group membership engine.

## RFC References

- [RFC 2236 — Internet Group Management Protocol, Version 2](https://www.rfc-editor.org/rfc/rfc2236)
- [RFC 1112 — Host Extensions for IP Multicasting](https://www.rfc-editor.org/rfc/rfc1112)

## Key Components

- [`igmp_layer.hpp`](include/charon/igmp/igmp_layer.hpp):
  - `parse_message()` / `write_message()` with RFC 1071 ones'-complement checksum validation.
  - `igmp_layer`: 8-slot static multicast group membership table (`join_group`, `leave_group`, `is_member`), unsolicited report + repeat timer, General and Group-Specific Query handling (`max_resp_time` in 1/10s units with entropy jitter), RFC 2236 §3 report suppression & `last_reporter` tracking, and `TTL = 1` Leave Group transmission to `224.0.0.2`.

## Known Limitations

- **IPv4 Router Alert Option (RFC 2113):** `charon::ipv4` currently emits fixed 20-byte IPv4 headers without IP options, so outbound IGMPv2 Reports and Leaves omit the 4-byte Router Alert option (`0x94 0x04 0x00 0x00`).
- **IGMPv1 Router Present Timer (RFC 2236 §4):** Queries with `max_resp_time == 0` use the 10-second default response window, but the 400-second v1-router-present Leave suppression timer is deferred.
