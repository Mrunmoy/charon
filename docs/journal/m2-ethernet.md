# Dev Journal — Milestone 2 (PR 1/4): Ethernet II (`charon::eth`)

**Applicable RFCs:**
- [RFC 894 — Transmission of IP Datagrams over Ethernet Networks](https://www.rfc-editor.org/rfc/rfc894.txt)
- [RFC 2464 — Transmission of IPv6 Packets over Ethernet Networks](https://www.rfc-editor.org/rfc/rfc2464.txt)

## Design

`charon::eth` separates pure wire-format framing (`frame.hpp`) from interface dispatch (`ethernet_layer.hpp`):

```mermaid
flowchart LR
    rx["netif::poll_rx()"] --> parse["parse_header()"]
    parse --> filter{"MAC Filter\n(unicast / bcast / mcast)"}
    filter -->|drop| filtered["rx_filtered++"]
    filter -->|accept| lookup{"EtherType Table\n(0x0800 / 0x0806 / 0x86DD)"}
    lookup -->|found| pull["frame.pull(14)"]
    pull --> handler["ethertype_handler::on_eth_payload()"]
    lookup -->|miss| unhandled["unsupported_protocol"]
```

## Key Decisions

- **Zero-copy TX framing:** `ethernet_layer::transmit()` prepends the 14-byte header directly into `packet_buffer` headroom and zero-pads payloads shorter than 46 bytes up to the 60-byte Ethernet II minimum (excluding 4-byte FCS).
- **802.3 rejection:** Any EtherType field `< 0x0600` is rejected with `error::unsupported_protocol` per RFC 894 / IEEE 802.3 disambiguation.
- **Error propagation:** Handler errors and underlying `network_interface::transmit()` errors trickle directly up to the caller without translation.
