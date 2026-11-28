# Milestone 7 (1/2) — IEEE 802.1Q VLAN Tagging & IGMPv2

## Architecture

```mermaid
flowchart LR
    L2["eth::ethernet_layer\n(IEEE 802.1Q 0x8100 TCI)"] --> L3["ipv4::ipv4_layer\n(01:00:5e:... multicast MAC)"]
    L3 -->|Protocol 2| IGMP["igmp::igmp_layer\n(RFC 2236 Host State Machine)"]
```

## Key Design Decisions

- **Backward-Compatible 802.1Q Tagging:** `eth::frame_header` and `eth::tx_params` gain optional `has_vlan` + `vlan_tag` (`vid`, `pcp`, `dei`) fields defaulted to `false`. Untagged frames keep a 14-byte header; tagged frames use 18 bytes and reject reserved VID `4095`.
- **RFC 2236 IGMPv2 Host State Machine:** Tracks up to 8 joined groups per stack with `224.0.0.1` implicitly joined, sends unsolicited Membership Reports with `TTL = 1`, suppresses pending reports when another host reports first (clearing `last_reporter`), and only transmits Leave Group to `224.0.0.2` when we were the last reporter.
