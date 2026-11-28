# `charon::dns`

Zero-allocation asynchronous DNS stub resolver with bounded positive/negative LRU cache over `charon::udp`.

## Implemented RFCs
- [RFC 1034 — Domain Names: Concepts and Facilities](https://www.rfc-editor.org/rfc/rfc1034)
- [RFC 1035 — Domain Names: Implementation and Specification](https://www.rfc-editor.org/rfc/rfc1035)
- [RFC 2181 — Clarifications to the DNS Specification](https://www.rfc-editor.org/rfc/rfc2181)
- [RFC 2308 — Negative Caching of DNS Queries](https://www.rfc-editor.org/rfc/rfc2308)
- [RFC 4343 — Domain Name System (DNS) Case Insensitivity Clarification](https://www.rfc-editor.org/rfc/rfc4343)
- [RFC 6891 — Extension Mechanisms for DNS (EDNS0)](https://www.rfc-editor.org/rfc/rfc6891)

## Key Components
- [`packet.hpp`](include/charon/dns/packet.hpp): Bounds-checked RFC 1035 label encoder/decoder with compression pointer loop protection (`k_max_compression_jumps = 16`, self-reference and reserved-bit rejection), CNAME chain chasing, RFC 2181 31-bit TTL sanitization, RFC 4343 case-insensitive name matching, and RFC 6891 EDNS0 OPT pseudo-RR encoding.
- [`dns_resolver.hpp`](include/charon/dns/dns_resolver.hpp): Asynchronous A-record resolver with per-query ephemeral UDP port + 16-bit TXID matching (RFC 5452 anti-spoofing), server failover retries, and a bounded 8-entry positive + RFC 2308 negative LRU cache.
