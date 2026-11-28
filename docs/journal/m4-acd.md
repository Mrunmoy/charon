# Milestone 4 (1/3) — IPv4 Address Conflict Detection (`charon::acd`)

## Goal
Implement RFC 5227 IPv4 Address Conflict Detection as a reusable, zero-allocation state machine so DHCPv4 and static IPv4 configuration can safely probe, announce, and defend addresses on shared Ethernet links.

## State Machine

```mermaid
stateDiagram-v2
    [*] --> idle
    idle --> probing : start(nif, candidate_ip)
    probing --> conflict : SPA==target or foreign ARP Probe
    probing --> announcing : PROBE_NUM + ANNOUNCE_WAIT elapsed (emit bound)
    announcing --> defending : ANNOUNCE_NUM announcements sent
    announcing --> conflict : conflict without defense budget
    defending --> defending : conflict & DEFEND_INTERVAL ok (send defense)
    defending --> conflict : repeat conflict within DEFEND_INTERVAL
    conflict --> idle : stop()
    defending --> idle : stop()
```

## Key Design Decisions
- **Clean ARP observer seam:** Added a single optional `arp::arp_observer` hook to `charon::arp::arp_layer` so `acd_client` inspects every validated inbound ARP packet without duplicating Ethernet demux or creating a circular dependency.
- **Deterministic fallback when entropy is absent:** Uses `pal::entropy_source` for RFC 5227 probe jitter when provided, and falls back to the interval midpoint (incrementing `acd_stats::entropy_failures` on RNG errors) for deterministic embedded/test operation.
