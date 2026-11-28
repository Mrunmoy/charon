# Milestone 6 (1/2) — IPv6 Addressing, Header Codec & Layer

## Architecture

`charon::ipv6` adds dual-stack Layer-3 IPv6 support alongside `charon::ipv4` without introducing circular dependencies with Neighbor Discovery (`charon::ndp`):

```mermaid
flowchart LR
    ETH["eth::ethernet_layer\n(0x86DD)"] --> IPV6["ipv6::ipv6_layer"]
    IPV6 -->|lookup / resolve_or_queue| NDP["ipv6::neighbor_resolver\n(implemented by charon::ndp)"]
    IPV6 -->|Next Header 58| ICMPV6["charon::icmpv6 (M6 2/2)"]
    IPV6 -->|Next Header 17/6| L4["Upper-layer handlers"]
```

## Key Design Decisions

- **Modified EUI-64 & Multicast Mapping in `charon::netif`:** `ipv6_address` lives next to `ipv4_address` and `mac_address` so `network_interface` and all upper layers share a single strongly typed 128-bit value type.
- **DAD-Friendly Destination Filtering:** Solicited-node multicast (`ff02::1:ffXX:XXXX`) is accepted whenever `link_local` or `global` is non-unspecified—even before `*_valid` flips true—so Duplicate Address Detection (RFC 4862) can receive competing Neighbor Solicitations.
- **Extension Header Safety:** Hop-by-Hop Options are restricted to the first header only (RFC 8200 §4.1), unrecognized TLV options with action bits != `00` are rejected (RFC 8200 §4.2), Routing headers with non-zero Segments Left are rejected (RFC 5095), and Fragment headers are dropped without allocating reassembly buffers.
