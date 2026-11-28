# Charon RFC & Standards Manifest

Generated: `2026-11-28T11:14:15Z` by `tools/fetch_rfcs.py`.

All RFCs are fetched directly from authoritative `rfc-editor.org` plain-text and JSON metadata endpoints, with verified errata indexed from `https://www.rfc-editor.org/errata.json`.

## 1. Active RFC Corpus

Total active RFCs downloaded: **74**.

| RFC | Protocol | Title | Status | Obsoletes | Updated By | Verified Errata | Applicability | Local Path |
|---|---|---|---|---|---|---|---|---|
| RFC 1122 | General | Requirements for Internet Hosts - Communication Layers | INTERNET STANDARD | — | RFC1349, RFC4379, RFC5884, RFC6093, RFC6298, RFC6633, RFC6864, RFC8029, RFC9293 | 6 (559, 618, 4446, 6468, 6469 (+1 more)) | Mandatory — host communication layer requirements | `references/rfcs/rfc1122.txt` |
| RFC 1123 | General | Requirements for Internet Hosts - Application and Support | INTERNET STANDARD | — | RFC1349, RFC2181, RFC5321, RFC5966, RFC7766, RFC9210 | 8 (558, 584, 1354, 5456, 6474 (+3 more)) | Mandatory — host application/support requirements | `references/rfcs/rfc1123.txt` |
| RFC 2119 | General | Key words for use in RFCs to Indicate Requirement Levels | BEST CURRENT PRACTICE | — | RFC8174 | 8 (495, 496, 493, 494, 498 (+3 more)) | Normative requirement keywords | `references/rfcs/rfc2119.txt` |
| RFC 8174 | General | Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words | BEST CURRENT PRACTICE | — | — | 0 | Normative keyword capitalization clarification | `references/rfcs/rfc8174.txt` |
| RFC 894 | Ethernet | A Standard for the Transmission of IP Datagrams over Ethernet Networks | INTERNET STANDARD | — | — | 2 (570, 5141) | Mandatory — IPv4 over Ethernet framing | `references/rfcs/rfc894.txt` |
| RFC 826 | ARP | An Ethernet Address Resolution Protocol: Or Converting Network Protocol Addresses to 48.bit Ethernet Address for Transmission on Ethernet Hardware | INTERNET STANDARD | — | RFC5227, RFC5494 | 1 (7909) | Mandatory — Ethernet ARP | `references/rfcs/rfc826.txt` |
| RFC 5227 | ARP / ACD | IPv4 Address Conflict Detection | PROPOSED STANDARD | — | — | 0 | Mandatory (M4) — IPv4 address conflict detection | `references/rfcs/rfc5227.txt` |
| RFC 2464 | Ethernet / IPv6 | Transmission of IPv6 Packets over Ethernet Networks | PROPOSED STANDARD | RFC1972 | RFC6085, RFC8064 | 1 (430) | Mandatory (M6) — IPv6 over Ethernet | `references/rfcs/rfc2464.txt` |
| RFC 6085 | Ethernet / IPv6 | Address Mapping of IPv6 Multicast Packets on Ethernet | PROPOSED STANDARD | — | — | 0 | Recommended (M6) — IPv6 multicast MAC mapping | `references/rfcs/rfc6085.txt` |
| RFC 8064 | IPv6 | Recommendation on Stable IPv6 Interface Identifiers | PROPOSED STANDARD | — | — | 0 | Recommended (M6) — Stable IPv6 interface identifiers | `references/rfcs/rfc8064.txt` |
| RFC 791 | IPv4 | Internet Protocol | INTERNET STANDARD | RFC760 | RFC1349, RFC2474, RFC6864 | 10 (579, 583, 716, 5037, 6184 (+5 more)) | Mandatory (M2) — IPv4 datagram format and processing | `references/rfcs/rfc791.txt` |
| RFC 792 | ICMPv4 | Internet Control Message Protocol | INTERNET STANDARD | RFC777 | RFC950, RFC4884, RFC6633, RFC6918 | 3 (577, 576, 6458) | Mandatory (M2) — ICMPv4 echo and error messages | `references/rfcs/rfc792.txt` |
| RFC 919 | IPv4 | Broadcasting Internet Datagrams | INTERNET STANDARD | — | — | 0 | Mandatory (M2) — IPv4 broadcasting | `references/rfcs/rfc919.txt` |
| RFC 922 | IPv4 | Broadcasting Internet datagrams in the presence of subnets | INTERNET STANDARD | — | — | 0 | Mandatory (M2) — Subnet broadcasting | `references/rfcs/rfc922.txt` |
| RFC 1071 | Checksum | Computing the Internet checksum | INFORMATIONAL | — | RFC1141 | 3 (560, 4918, 7711) | Mandatory (M2) — Internet checksum computation | `references/rfcs/rfc1071.txt` |
| RFC 1141 | Checksum | Incremental updating of the Internet checksum | INFORMATIONAL | — | RFC1624 | 0 | Recommended — Incremental checksum update | `references/rfcs/rfc1141.txt` |
| RFC 1624 | Checksum | Computation of the Internet Checksum via Incremental Update | INFORMATIONAL | — | — | 0 | Recommended — Incremental checksum correction | `references/rfcs/rfc1624.txt` |
| RFC 1191 | IPv4 | Path MTU discovery | DRAFT STANDARD | RFC1063 | — | 1 (9093) | Optional/M7 — IPv4 Path MTU Discovery | `references/rfcs/rfc1191.txt` |
| RFC 1812 | IPv4 | Requirements for IP Version 4 Routers | PROPOSED STANDARD | RFC1009, RFC1716 | RFC2644, RFC6633 | 3 (537, 538, 8894) | Reference (M7) — IPv4 router requirements where applicable | `references/rfcs/rfc1812.txt` |
| RFC 6864 | IPv4 | Updated Specification of the IPv4 ID Field | PROPOSED STANDARD | — | — | 0 | Mandatory (M2) — Updated IPv4 identification field semantics | `references/rfcs/rfc6864.txt` |
| RFC 1112 | IPv4 Multicast | Host extensions for IP multicasting | INTERNET STANDARD | RFC988, RFC1054 | RFC2236 | 0 | Mandatory (M7) — Host extensions for IPv4 multicast | `references/rfcs/rfc1112.txt` |
| RFC 6633 | ICMPv4 | Deprecation of ICMP Source Quench Messages | PROPOSED STANDARD | — | — | 0 | Mandatory (M2) — Deprecation of ICMP Source Quench | `references/rfcs/rfc6633.txt` |
| RFC 6918 | ICMPv4 | Formally Deprecating Some ICMPv4 Message Types | PROPOSED STANDARD | RFC1788 | — | 0 | Mandatory (M2) — Deprecated ICMPv4 message types | `references/rfcs/rfc6918.txt` |
| RFC 8200 | IPv6 | Internet Protocol, Version 6 (IPv6) Specification | INTERNET STANDARD | RFC2460 | RFC9673 | 2 (5256, 5945) | Mandatory (M6) — IPv6 core specification | `references/rfcs/rfc8200.txt` |
| RFC 9673 | IPv6 | IPv6 Hop-by-Hop Options Processing Procedures | PROPOSED STANDARD | — | — | 1 (8164) | Recommended (M6) — IPv6 Hop-by-Hop options processing | `references/rfcs/rfc9673.txt` |
| RFC 8201 | IPv6 | Path MTU Discovery for IP version 6 | INTERNET STANDARD | RFC1981 | — | 0 | Mandatory (M6) — IPv6 Path MTU Discovery | `references/rfcs/rfc8201.txt` |
| RFC 4291 | IPv6 | IP Version 6 Addressing Architecture | DRAFT STANDARD | RFC3513 | RFC5952, RFC6052, RFC7136, RFC7346, RFC7371, RFC8064 | 2 (6848, 3480) | Mandatory (M6) — IPv6 addressing architecture | `references/rfcs/rfc4291.txt` |
| RFC 5952 | IPv6 | A Recommendation for IPv6 Address Text Representation | PROPOSED STANDARD | — | — | 1 (2498) | Mandatory (M6) — IPv6 text representation | `references/rfcs/rfc5952.txt` |
| RFC 4443 | ICMPv6 | Internet Control Message Protocol (ICMPv6) for the Internet Protocol Version 6 (IPv6) Specification | INTERNET STANDARD | RFC2463 | RFC4884 | 0 | Mandatory (M6) — ICMPv6 | `references/rfcs/rfc4443.txt` |
| RFC 4861 | NDP | Neighbor Discovery for IP version 6 (IPv6) | DRAFT STANDARD | RFC2461 | RFC5942, RFC6980, RFC7048, RFC7527, RFC7559, RFC8028, RFC8319, RFC8425, RFC9131, RFC9685, RFC9762, RFC9926 | 5 (1595, 2709, 3154, 4461, 6983) | Mandatory (M6) — Neighbor Discovery for IPv6 | `references/rfcs/rfc4861.txt` |
| RFC 5942 | NDP | IPv6 Subnet Model: The Relationship between Links and Subnet Prefixes | PROPOSED STANDARD | — | — | 0 | Recommended (M6) — IPv6 subnet model | `references/rfcs/rfc5942.txt` |
| RFC 4862 | SLAAC | IPv6 Stateless Address Autoconfiguration | DRAFT STANDARD | RFC2462 | RFC7527, RFC9762 | 0 | Mandatory (M6) — IPv6 Stateless Address Autoconfiguration | `references/rfcs/rfc4862.txt` |
| RFC 7527 | NDP / SLAAC | Enhanced Duplicate Address Detection | PROPOSED STANDARD | — | — | 0 | Recommended (M6) — Enhanced Duplicate Address Detection | `references/rfcs/rfc7527.txt` |
| RFC 7217 | SLAAC | A Method for Generating Semantically Opaque Interface Identifiers with IPv6 Stateless Address Autoconfiguration (SLAAC) | PROPOSED STANDARD | — | — | 0 | Recommended (M6) — Semantically opaque IIDs | `references/rfcs/rfc7217.txt` |
| RFC 8981 | SLAAC | Temporary Address Extensions for Stateless Address Autoconfiguration in IPv6 | PROPOSED STANDARD | RFC4941 | — | 0 | Optional (M6) — Temporary address extensions | `references/rfcs/rfc8981.txt` |
| RFC 8106 | NDP / DNS | IPv6 Router Advertisement Options for DNS Configuration | PROPOSED STANDARD | RFC6106 | — | 0 | Optional (M6) — IPv6 RA options for DNS | `references/rfcs/rfc8106.txt` |
| RFC 6724 | IPv6 | Default Address Selection for Internet Protocol Version 6 (IPv6) | PROPOSED STANDARD | RFC3484 | — | 3 (3343, 3344, 6971) | Mandatory (M6) — Default address selection | `references/rfcs/rfc6724.txt` |
| RFC 768 | UDP | User Datagram Protocol | INTERNET STANDARD | — | RFC9868 | 0 | Mandatory (M3) — User Datagram Protocol | `references/rfcs/rfc768.txt` |
| RFC 8085 | UDP | UDP Usage Guidelines | BEST CURRENT PRACTICE | RFC5405 | RFC8899 | 1 (7106) | Mandatory (M3) — UDP usage guidelines | `references/rfcs/rfc8085.txt` |
| RFC 9293 | TCP | Transmission Control Protocol (TCP) | INTERNET STANDARD | RFC793, RFC879, RFC2873, RFC6093, RFC6429, RFC6528, RFC6691 | — | 4 (8126, 8167, 8171, 8710) | Mandatory (M5) — TCP core specification (obsoletes 793/6429/6528/6691) | `references/rfcs/rfc9293.txt` |
| RFC 5681 | TCP | TCP Congestion Control | DRAFT STANDARD | RFC2581 | RFC9438 | 1 (5458) | Mandatory (M5) — TCP congestion control | `references/rfcs/rfc5681.txt` |
| RFC 6298 | TCP | Computing TCP's Retransmission Timer | PROPOSED STANDARD | RFC2988 | — | 0 | Mandatory (M5) — Computing TCP retransmission timer | `references/rfcs/rfc6298.txt` |
| RFC 7323 | TCP | TCP Extensions for High Performance | PROPOSED STANDARD | RFC1323 | — | 0 | Mandatory (M5) — Window scaling and timestamps | `references/rfcs/rfc7323.txt` |
| RFC 2018 | TCP | TCP Selective Acknowledgment Options | PROPOSED STANDARD | RFC1072 | — | 1 (1610) | Mandatory (M5) — Selective acknowledgements (SACK) | `references/rfcs/rfc2018.txt` |
| RFC 6675 | TCP | A Conservative Loss Recovery Algorithm Based on Selective Acknowledgment (SACK) for TCP | PROPOSED STANDARD | RFC3517 | — | 0 | Mandatory (M5) — SACK-based loss recovery | `references/rfcs/rfc6675.txt` |
| RFC 6582 | TCP | The NewReno Modification to TCP's Fast Recovery Algorithm | PROPOSED STANDARD | RFC3782 | — | 1 (6871) | Mandatory (M5) — NewReno fast recovery | `references/rfcs/rfc6582.txt` |
| RFC 5961 | TCP | Improving TCP's Robustness to Blind In-Window Attacks | PROPOSED STANDARD | — | RFC9293 | 1 (4845) | Mandatory (M5) — Robustness against blind in-window attacks | `references/rfcs/rfc5961.txt` |
| RFC 2131 | DHCPv4 | Dynamic Host Configuration Protocol | DRAFT STANDARD | RFC1541 | RFC3396, RFC4361, RFC5494, RFC6842 | 7 (489, 490, 7369, 7367, 7368 (+2 more)) | Mandatory (M4) — DHCPv4 client | `references/rfcs/rfc2131.txt` |
| RFC 2132 | DHCPv4 | DHCP Options and BOOTP Vendor Extensions | DRAFT STANDARD | RFC1533 | RFC3442, RFC3942, RFC4361, RFC4833, RFC5494 | 2 (486, 2305) | Mandatory (M4) — DHCPv4 options | `references/rfcs/rfc2132.txt` |
| RFC 3396 | DHCPv4 | Encoding Long Options in the Dynamic Host Configuration Protocol (DHCPv4) | PROPOSED STANDARD | — | — | 0 | Mandatory (M4) — DHCPv4 option concatenation | `references/rfcs/rfc3396.txt` |
| RFC 4361 | DHCPv4 | Node-specific Client Identifiers for Dynamic Host Configuration Protocol Version Four (DHCPv4) | PROPOSED STANDARD | — | RFC5494 | 1 (3954) | Recommended (M4) — Node-specific client identifiers | `references/rfcs/rfc4361.txt` |
| RFC 6842 | DHCPv4 | Client Identifier Option in DHCP Server Replies | PROPOSED STANDARD | — | — | 0 | Recommended (M4) — Client ID in DHCP replies | `references/rfcs/rfc6842.txt` |
| RFC 9915 | DHCPv6 | Dynamic Host Configuration Protocol for IPv6 (DHCPv6) | INTERNET STANDARD | RFC8415 | — | 1 (8821) | Mandatory (M6) — DHCPv6 (STD 102, obsoletes RFC 8415) | `references/rfcs/rfc9915.txt` |
| RFC 1034 | DNS | Domain names - concepts and facilities | INTERNET STANDARD | RFC882, RFC883, RFC973 | RFC1101, RFC1183, RFC1348, RFC1876, RFC1982, RFC2065, RFC2181, RFC2308, RFC2535, RFC4033, RFC4034, RFC4035, RFC4343, RFC4592, RFC5936, RFC8020, RFC8482, RFC8767, RFC9471 | 10 (564, 565, 1074, 4740, 7111 (+5 more)) | Mandatory (M4) — DNS concepts and facilities | `references/rfcs/rfc1034.txt` |
| RFC 1035 | DNS | Domain names - implementation and specification | INTERNET STANDARD | RFC882, RFC883, RFC973 | RFC1101, RFC1183, RFC1348, RFC1876, RFC1982, RFC1995, RFC1996, RFC2065, RFC2136, RFC2137, RFC2181, RFC2308, RFC2535, RFC2673, RFC2845, RFC3425, RFC3658, RFC4033, RFC4034, RFC4035, RFC4343, RFC5936, RFC5966, RFC6604, RFC7766, RFC8482, RFC8490, RFC8767, RFC9619 | 12 (562, 563, 2130, 5728, 6264 (+7 more)) | Mandatory (M4) — DNS implementation and specification | `references/rfcs/rfc1035.txt` |
| RFC 2181 | DNS | Clarifications to the DNS Specification | PROPOSED STANDARD | — | RFC2535, RFC4033, RFC4034, RFC4035, RFC4343, RFC5452, RFC8767 | 0 | Mandatory (M4) — DNS clarifications | `references/rfcs/rfc2181.txt` |
| RFC 2308 | DNS | Negative Caching of DNS Queries (DNS NCACHE) | PROPOSED STANDARD | — | RFC4033, RFC4034, RFC4035, RFC6604, RFC8020, RFC8499, RFC9499, RFC9520 | 3 (461, 4489, 8188) | Mandatory (M4) — Negative caching | `references/rfcs/rfc2308.txt` |
| RFC 3596 | DNS | DNS Extensions to Support IP Version 6 | INTERNET STANDARD | RFC1886, RFC3152 | — | 0 | Mandatory (M6) — DNS AAAA records for IPv6 | `references/rfcs/rfc3596.txt` |
| RFC 4343 | DNS | Domain Name System (DNS) Case Insensitivity Clarification | PROPOSED STANDARD | — | RFC5890 | 1 (2647) | Mandatory (M4) — DNS case insensitivity clarification | `references/rfcs/rfc4343.txt` |
| RFC 6891 | DNS | Extension Mechanisms for DNS (EDNS(0)) | INTERNET STANDARD | RFC2671, RFC2673 | — | 1 (3604) | Mandatory (M4) — EDNS(0) | `references/rfcs/rfc6891.txt` |
| RFC 7766 | DNS | DNS Transport over TCP - Implementation Requirements | PROPOSED STANDARD | RFC5966 | RFC8490, RFC9103 | 0 | Optional (M4/M5) — DNS transport over TCP | `references/rfcs/rfc7766.txt` |
| RFC 6762 | mDNS | Multicast DNS | PROPOSED STANDARD | — | — | 0 | Optional (M7) — Multicast DNS | `references/rfcs/rfc6762.txt` |
| RFC 6763 | DNS-SD | DNS-Based Service Discovery | PROPOSED STANDARD | — | RFC8553 | 0 | Optional (M7) — DNS-Based Service Discovery | `references/rfcs/rfc6763.txt` |
| RFC 2236 | IGMP | Internet Group Management Protocol, Version 2 | PROPOSED STANDARD | — | RFC3376, RFC9776 | 2 (471, 470) | Mandatory (M7) — IGMPv2 compatibility | `references/rfcs/rfc2236.txt` |
| RFC 9776 | IGMP | Internet Group Management Protocol, Version 3 | INTERNET STANDARD | RFC3376 | — | 1 (9297) | Mandatory (M7) — IGMPv3 (STD 100, obsoletes RFC 3376) | `references/rfcs/rfc9776.txt` |
| RFC 2710 | MLD | Multicast Listener Discovery (MLD) for IPv6 | PROPOSED STANDARD | — | RFC3590, RFC3810, RFC9777 | 0 | Mandatory (M6/M7) — MLDv1 compatibility | `references/rfcs/rfc2710.txt` |
| RFC 9777 | MLD | Multicast Listener Discovery Version 2 (MLDv2) for IPv6 | INTERNET STANDARD | RFC3810 | — | 0 | Mandatory (M6/M7) — MLDv2 (STD 101, obsoletes RFC 3810) | `references/rfcs/rfc9777.txt` |
| RFC 4604 | Multicast | Using Internet Group Management Protocol Version 3 (IGMPv3) and Multicast Listener Discovery Protocol Version 2 (MLDv2) for Source-Specific Multicast | PROPOSED STANDARD | — | — | 0 | Optional (M7) — SSM semantics for IGMPv3/MLDv2 | `references/rfcs/rfc4604.txt` |
| RFC 3927 | AutoIP | Dynamic Configuration of IPv4 Link-Local Addresses | PROPOSED STANDARD | — | — | 0 | Optional (M7) — Dynamic IPv4 link-local addresses | `references/rfcs/rfc3927.txt` |
| RFC 5905 | SNTP / NTP | Network Time Protocol Version 4: Protocol and Algorithms Specification | PROPOSED STANDARD | RFC1305, RFC4330 | RFC7822, RFC8573, RFC9109, RFC9748, RFC9769 | 15 (3007, 3627, 4019, 4504, 4121 (+10 more)) | Optional (M7) — NTPv4 / SNTPv4 (obsoletes RFC 4330) | `references/rfcs/rfc5905.txt` |
| RFC 9109 | SNTP / NTP | Network Time Protocol Version 4: Port Randomization | PROPOSED STANDARD | — | — | 0 | Optional (M7) — NTPv4 port randomization | `references/rfcs/rfc9109.txt` |
| RFC 9110 | HTTP | HTTP Semantics | INTERNET STANDARD | RFC2818, RFC7230, RFC7231, RFC7232, RFC7233, RFC7235, RFC7538, RFC7615, RFC7694 | — | 6 (7109, 7105, 7138, 7306, 7419 (+1 more)) | Optional (M7) — HTTP Semantics | `references/rfcs/rfc9110.txt` |
| RFC 9112 | HTTP | HTTP/1.1 | INTERNET STANDARD | RFC7230 | RFC9931 | 2 (7744, 8284) | Optional (M7) — HTTP/1.1 | `references/rfcs/rfc9112.txt` |
| RFC 9846 | TLS | The Transport Layer Security (TLS) Protocol Version 1.3 | PROPOSED STANDARD | RFC5077, RFC5246, RFC6961, RFC7627, RFC8422, RFC8446 | — | 1 (9040) | Integration boundary (M7) — TLS 1.3 (obsoletes RFC 8446) | `references/rfcs/rfc9846.txt` |

## 2. Obsoleted Seed RFCs (Replaced by Current Standards)

| Seed RFC | Protocol | Replaced By | Notes |
|---|---|---|---|
| RFC 6429 | TCP | RFC 9293 | Zero-window / persist condition folded into RFC 9293 |
| RFC 6528 | TCP | RFC 9293 | ISN generation folded into RFC 9293 |
| RFC 6691 | TCP | RFC 9293 | MSS calculation folded into RFC 9293 |
| RFC 8415 | DHCPv6 | RFC 9915 | Obsoleted by Internet Standard STD 102 (Jan 2026) |
| RFC 3376 | IGMPv3 | RFC 9776 | Obsoleted by Internet Standard STD 100 (Mar 2025) |
| RFC 3810 | MLDv2 | RFC 9777 | Obsoleted by Internet Standard STD 101 (Mar 2025) |
| RFC 4330 | SNTP | RFC 5905 | SNTPv4 incorporated into NTPv4 RFC 5905 Section 14 |
| RFC 8446 | TLS 1.3 | RFC 9846 | Obsoleted by updated TLS 1.3 specification (Jul 2026) |

## 3. Non-RFC Standards & Restricted Normative Dependencies

| Standard | Protocol | Title | Status | Applicability | Local Availability |
|---|---|---|---|---|---|
| IEEE Std 802.3-2022 | Ethernet | IEEE Standard for Ethernet | Restricted IEEE Standard (available via IEEE GET Program) | Mandatory (M2) — Ethernet II frame format, FCS, MAC addressing | Unavailable in repo (copyrighted; do not redistribute) |
| IEEE Std 802.1Q-2022 | VLAN | IEEE Standard for Local and Metropolitan Area Networks—Bridges and Bridged Networks | Restricted IEEE Standard (available via IEEE GET Program) | Optional (M7) — 802.1Q VLAN tagging (TPID 0x8100, TCI) | Unavailable in repo (copyrighted; do not redistribute) |
| OASIS MQTT v3.1.1 | MQTT | MQTT Version 3.1.1 | OASIS Open Standard (Oct 2014) | Optional (M7) — Embedded MQTT client | External open HTML specification |
| OASIS MQTT v5.0 | MQTT | MQTT Version 5.0 | OASIS Open Standard (Mar 2019) | Optional (M7) — Embedded MQTT v5 client | External open HTML specification |

## 4. Verification & Checksums

Full SHA-256 checksums, source URLs, byte sizes, and complete verified errata records are stored in `references/manifest.json`.
