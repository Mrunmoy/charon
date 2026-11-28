# Milestone 6 (2/2) — ICMPv6, Neighbor Discovery & SLAAC

## Architecture

`charon::icmpv6` completes Milestone 6 by implementing `ipv6::protocol_handler` (Next Header 58) and `ipv6::neighbor_resolver` in a single allocation-free state machine:

```mermaid
sequenceDiagram
    participant Host as Host (charon::icmpv6)
    participant Net as Link / Router
    Host->>Net: DAD NS (src=::, dst=ff02::1:ffXX:XXXX, no SLLAO)
    Note over Host: RetransTimer (1000 ms) with no conflict -> link_local_valid = true
    Host->>Net: Router Solicitation (dst=ff02::2, hop_limit=255, SLLAO)
    Net->>Host: Router Advertisement (src=fe80::router, PIO /64 A=1)
    Host->>Net: DAD NS for global prefix::IID (src=::)
    Note over Host: RetransTimer (1000 ms) -> global_valid = true
```

## Security & RFC Compliance Highlights

- **On-link Hop-Limit Guard (RFC 4861 §§6.1.2, 7.1.1, 7.1.2):** Every inbound NS, NA, and RA MUST arrive with `hop_limit == 255` and `code == 0`, preventing off-link NDP spoofing.
- **Zero-Length Option Guard (RFC 4861 §4.6):** Any NDP option with `Length == 0` causes immediate discard (`malformed_packet`), preventing infinite option-parsing loops.
- **DAD Integrity (RFC 4862 §5.4):** DAD NS probes use `src = ::` with no SLLAO; competing NS or NA packets for a tentative address immediately clear the tentative address and notify `icmpv6_observer::on_dad_conflict()`.
