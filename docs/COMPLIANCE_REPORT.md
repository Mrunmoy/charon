# Charon RFC Compliance Report

*Summary roll-up derived from `docs/RFC_TRACEABILITY.md` and automated test runs.*

## Current Summary (Milestone 4 Complete)

| Protocol | Authoritative RFCs | Status |
|---|---|---|
| Checksum | RFC 1071 | Implemented & Tested (`src/core/checksum.cpp`, `src/core/tests/test_core.cpp`) |
| Ethernet / ARP / ACD | RFC 894, 826, 5227 | Implemented & Tested (`src/eth/`, `src/arp/`, `src/acd/`) |
| IPv4 / ICMPv4 | RFC 791, 792, 919, 922, 6633, 6864, 6918 | Implemented & Tested (`src/ipv4/`, `src/icmp/`) — reassembly deferred |
| UDP | RFC 768, 1122 §4.1, 6056, 8085 | Implemented & Tested (`src/udp/`) |
| DHCPv4 | RFC 2131, 2132 | Implemented & Tested (`src/dhcp/`) |
| DNS | RFC 1034, 1035, 2181, 2308, 4343, 6891 | Implemented & Tested (`src/dns/`) |
| TCP | RFC 9293, 5681, 6298, 7323, 2018, 6675, 6582, 5961 | In Progress (`src/tcp/` — seq/header/options/RTO/NewReno complete; state machine next) |
| IPv6 / NDP / SLAAC / DHCPv6 | RFC 8200, 8201, 4291, 5952, 4443, 4861, 4862, 6724, 9915 | Not Implemented (Scheduled M6) |
| Multicast (IGMP / MLD) | RFC 2236, 9776, 2710, 9777, 4604 | Not Implemented (Scheduled M6 / M7) |
