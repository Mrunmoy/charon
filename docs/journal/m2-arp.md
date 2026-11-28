# Dev Journal — Milestone 2 (PR 2/4): ARP (`charon::arp`)

**Applicable RFC:** [RFC 826 — An Ethernet Address Resolution Protocol](https://www.rfc-editor.org/rfc/rfc826.txt)

## Resolution & Pending Queue Flow

```mermaid
sequenceDiagram
    participant IP as IPv4 Layer
    participant ARP as arp_layer
    participant Eth as ethernet_layer
    participant Peer as Remote Peer

    IP->>ARP: resolve(next_hop_ip)
    ARP->>Eth: broadcast ARP Request
    ARP-->>IP: error::would_block
    IP->>ARP: enqueue_pending(packet_lease)
    Peer->>Eth: unicast ARP Reply
    Eth->>ARP: on_eth_payload()
    ARP->>ARP: mark reachable + publish arp_resolved_event
    ARP->>Eth: flush pending packet_lease(s)
```

## Key Decisions

- **Bounded static state:** Fixed 16-entry cache with LRU eviction and fixed 4-slot pending TX queue; zero heap allocation.
- **Sender MAC validation:** Drops ARP packets claiming a multicast, broadcast, or all-zero `sender_mac` as `error::malformed_packet`.
- **Wraparound-safe deadlines:** All cache TTLs and retry intervals use `core::time_reached()` against the injected `pal::monotonic_clock`.
