# Milestone 4 (3/3) — Async DNS Stub Resolver (`charon::dns`)

## Goal
Implement a zero-allocation, RFC-compliant asynchronous DNS stub resolver and bounded positive/negative cache over `charon::udp`, completing Milestone 4 (Network Configuration).

## Architecture

```mermaid
flowchart LR
    App["Application\n(resolve_observer)"]
    Cache["8-entry Positive & Negative\nLRU Cache (RFC 2308/4343)"]
    DNS["charon::dns::dns_resolver\n(4 pending slots, EDNS0)"]
    UDP["charon::udp::udp_layer\n(ephemeral port per query)"]

    App -- "resolve_a(host)" --> DNS
    DNS -- "hit" --> Cache
    Cache -- "sync callback" --> App
    DNS -- "miss: bind(0) + send(53)" --> UDP
    UDP -- "on_udp_datagram(port, txid, qname)" --> DNS
    DNS -- "store + async callback" --> App
```

## Key Design Decisions
- **Compression pointer security:** `decode_name()` rejects reserved label prefixes (`0x40`/`0x80`), forward/self-referential pointers (`target >= pos` per RFC 1035 §4.1.4), and chains exceeding 16 hops so malformed or adversarial packets cannot infinite-loop.
- **Anti-spoofing (RFC 5452):** Every in-flight query binds a dedicated ephemeral UDP port and generates a fresh 16-bit TXID (randomized when a cryptographic `pal::entropy_source` is injected into both `dns_resolver` and `udp_layer`); inbound responses must match `(src_port == 53, src_ip == queried_server, dst_port == local_port, id == txid, qtype == A, qname == queried_name)`.
- **Re-entrancy safe:** Pending query slots are cleared and ephemeral UDP ports unbound *before* invoking `resolve_observer::on_dns_result()`.
