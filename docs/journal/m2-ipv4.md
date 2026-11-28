# Dev Journal — Milestone 2 (PR 3/4): IPv4 (`charon::ipv4`)

**Applicable RFCs:**
- [RFC 791 — Internet Protocol](https://www.rfc-editor.org/rfc/rfc791.txt)
- [RFC 919](https://www.rfc-editor.org/rfc/rfc919.txt) & [RFC 922](https://www.rfc-editor.org/rfc/rfc922.txt) — Broadcast & Subnet Broadcast
- [RFC 1122 — Host Requirements](https://www.rfc-editor.org/rfc/rfc1122.txt)
- [RFC 6864 — IPv4 Identification Field](https://www.rfc-editor.org/rfc/rfc6864.txt)

## TX Routing & ARP Handoff

```mermaid
flowchart TD
    tx["ipv4_layer::transmit(nif, params, payload)"] --> check{"Broadcast or Multicast?"}
    check -->|broadcast| bcast["eth::transmit(ff:ff:ff:ff:ff:ff)"]
    check -->|multicast| mcast["eth::transmit(01:00:5E:...)"]
    check -->|unicast| route{"same_subnet(dst, mask)?"}
    route -->|yes| nh_dst["next_hop = dst"]
    route -->|no| gw{"gateway set?"}
    gw -->|no| unreach["return error::unreachable"]
    gw -->|yes| nh_gw["next_hop = gateway"]
    nh_dst --> arp["arp::resolve(nif, next_hop)"]
    nh_gw --> arp
    arp -->|MAC cached| eth["eth::transmit(mac)"]
    arp -->|would_block| pend["arp::enqueue_pending(nif, payload)"]
```

## Key Decisions

- **Trailing pad trimming:** Ethernet II frames under 60 bytes arrive zero-padded; `ipv4_layer::on_eth_payload()` calls `payload->trim(hdr.total_length)` before stripping `hdr.ihl_bytes`, guaranteeing upper layers (ICMP/UDP/TCP) see the exact IPv4 payload length.
- **Checksum enforcement:** Invalid IPv4 header checksums fail immediately with `error::bad_checksum` per RFC 1122 §3.2.1.2.
- **Fragmentation:** Incoming IPv4 fragments are detected and cleanly dropped (`rx_fragments_dropped++`, `unsupported_protocol`) until bounded static reassembly is added in a dedicated extension.
