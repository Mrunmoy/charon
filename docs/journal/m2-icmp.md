# Dev Journal — Milestone 2 (PR 4/4): ICMPv4 & End-to-End Ping (`charon::icmp`)

**Applicable RFCs:**
- [RFC 792 — Internet Control Message Protocol](https://www.rfc-editor.org/rfc/rfc792.txt)
- [RFC 1122 §3.2.2.6 — Echo Request/Reply](https://www.rfc-editor.org/rfc/rfc1122.txt)
- [RFC 6633 — Deprecation of ICMP Source Quench](https://www.rfc-editor.org/rfc/rfc6633.txt)
- [RFC 6918 — Deprecating Some ICMPv4 Message Types](https://www.rfc-editor.org/rfc/rfc6918.txt)

## End-to-End Ping Stack Flow (Milestone 2 Complete)

```mermaid
sequenceDiagram
    participant A as Peer A (icmp/ipv4/arp/eth)
    participant Wire as Virtual Wire / Linux TAP
    participant B as Peer B (eth/arp/ipv4/icmp)

    A->>Wire: Broadcast ARP Request (Who has IP_B?)
    Wire->>B: ARP Request
    B->>Wire: Unicast ARP Reply (IP_B is MAC_B)
    Wire->>A: ARP Reply -> flush pending IPv4/ICMP Echo Request
    A->>Wire: Unicast IPv4 ICMP Echo Request (id, seq, payload)
    Wire->>B: Echo Request -> verify checksum -> build Echo Reply
    B->>Wire: Unicast IPv4 ICMP Echo Reply (same id, seq, payload)
    Wire->>A: Echo Reply -> echo_reply_observer::on_echo_reply()
```

## Key Decisions

- **Amplification protection:** Broadcast and multicast Echo Requests are silently ignored per RFC 1122 §3.2.2.6.
- **Deprecated types:** Source Quench (type 4, RFC 6633) and deprecated types 15–18 (RFC 6918) are silently ignored without generating errors.
- **Linux TAP example:** Added `examples/linux_tap_ping/` demonstrating a live ping responder over `/dev/net/tun` using zero dynamic allocation inside `charon`.
