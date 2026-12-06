# Charon RFC Compliance Report

*Summary roll-up derived from `docs/RFC_TRACEABILITY.md` and automated test runs.*

## Current Summary (Milestone 5 Complete)

| Protocol | Authoritative RFCs | Status |
|---|---|---|
| Checksum | RFC 1071 | Implemented & Tested (`src/core/checksum.cpp`, `src/core/tests/test_core.cpp`) |
| Ethernet / ARP / ACD | RFC 894, 826, 5227 | Implemented & Tested (`src/eth/`, `src/arp/`, `src/acd/`) |
| IPv4 / ICMPv4 | RFC 791, 792, 815, 919, 922, 6633, 6864, 6918 | Implemented & Tested (`src/ipv4/`, `src/icmp/`) including RFC 815 fragment reassembly |
| UDP | RFC 768, 1122 §4.1, 6056, 8085 | Implemented & Tested (`src/udp/`) |
| DHCPv4 | RFC 2131, 2132 | Implemented & Tested (`src/dhcp/`) |
| DNS | RFC 1034, 1035, 2181, 2308, 4343, 5452, 6891 | Implemented & Tested (`src/dns/`) |
| TCP | RFC 9293, 3390, 5681, 6298, 7323, 2018, 6582, 5961 | Implemented & Tested (`src/tcp/`) |
| IPv6 Core | RFC 8200, 4291, 2464, 5095, 6946 | Implemented & Tested (`src/ipv6/`, `src/netif/`; simplified scope-based source selection, not full RFC 6724) |
| ICMPv6 / NDP / SLAAC | RFC 4443, 4861, 4862 | Implemented & Tested (`src/icmpv6/`; Echo, NS/NA cache + retransmit, RS/RA, DAD/SLAAC; NUD DELAY/PROBE, RS retries, DAD random jitter, and prefix lifetime expiry deferred) |
| IPv6 PMTU / Text / Full Addr Select / DHCPv6 | RFC 8201, 5952, 6724, 9915 | Not Implemented (Scheduled M6+ / Future) |
| Multicast (IGMPv2) | RFC 2236, 1112 | Implemented & Tested (`src/igmp/`; IP Router Alert RFC 2113, v1-router-present 400s timer, IGMPv3 RFC 9776, and MLD RFC 2710/9777 deferred) |
| VLAN Tagging | IEEE 802.1Q | Implemented & Tested (`src/eth/`; single-tag 0x8100 TCI encode/decode) |
| SNTPv4 | RFC 4330 | Implemented & Tested (`src/sntp/`; unicast client, anti-spoofing nonce, KoD handling) |
| HTTP/1.1 | RFC 9110, 9112 | Implemented & Tested (`src/http/`; zero-alloc request writer & response header parser) |
| TLS Boundary | RFC 8446, 6066 | Interface Defined (`src/tls/`; pluggable mbedTLS/wolfSSL seam) |
