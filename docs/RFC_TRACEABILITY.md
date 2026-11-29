# Charon RFC Requirements Traceability Matrix

Normative keywords follow RFC 2119 and RFC 8174 (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`, `MAY`).

## Compliance Status Legend
- **Implemented & Tested:** Code implemented and verified by automated tests.
- **Implemented (Untested):** Code exists, verification pending.
- **Partially Implemented:** Subset implemented; gap documented.
- **Not Implemented:** Planned for an upcoming milestone.
- **Not Applicable:** Does not apply to embedded host profile.
- **Blocked:** Normative dependency unavailable (e.g., restricted IEEE text).
- **Deferred:** Optional capability intentionally deferred.

## Traceability Matrix

| Requirement ID | RFC | Section | Level | Requirement | Implementation | Test | Status |
|---|---|---|---|---|---|---|---|
| `CKSUM-001` | RFC 1071 | 1, 4 | MUST | Compute 16-bit one's complement of the one's complement sum of 16-bit words (network byte order) | `src/core/checksum.cpp` | `src/core/tests/test_core.cpp` (`core_checksum.*`) | Implemented & Tested |
| `CKSUM-002` | RFC 1071 | 1 | MUST | Handle odd-length payloads by zero-padding the trailing octet during accumulation | `src/core/checksum.cpp` | `src/core/tests/test_core.cpp` (`core_checksum.odd_length_buffer`) | Implemented & Tested |
| `ETH-001` | RFC 894 | 2 | MUST | Encapsulate IPv4 datagrams in Ethernet II frames with EtherType `0x0800` and max payload 1500 octets | `src/eth/frame.cpp`, `src/eth/ethernet_layer.cpp` | `src/eth/tests/test_eth.cpp` | Implemented & Tested |
| `ARP-001` | RFC 826 | Packet Reception | MUST | Validate hardware type Ethernet (`1`), protocol type IPv4 (`0x0800`), hlen `6`, plen `4` | `src/arp/packet.cpp` | `src/arp/tests/test_arp.cpp` (`arp_packet.round_trip_and_validation`) | Implemented & Tested |
| `ARP-002` | RFC 826 | Packet Reception | MUST | Reply to ARP requests targeting a local interface IPv4 address | `src/arp/arp_layer.cpp` | `src/arp/tests/test_arp.cpp` (`arp_layer.two_peer_resolution_and_pending_tx_flush`) | Implemented & Tested |
| `ACD-001` | RFC 5227 | 2.1.1, 2.3 | MUST | Send ARP Probes (`SPA=0.0.0.0`, `THA=0`) before claiming an IPv4 address and ARP Announcements upon claiming | `src/acd/acd_client.cpp` | `src/acd/tests/test_acd.cpp` (`acd_client.clean_probe_announce_defend_lifecycle`) | Implemented & Tested |
| `ACD-002` | RFC 5227 | 2.1.1, 2.4 | MUST | Detect active-owner and simultaneous-probe conflicts and defend at most once per `DEFEND_INTERVAL` before retreating | `src/acd/acd_client.cpp` | `src/acd/tests/test_acd.cpp` (`acd_client.detects_conflict_over_wire_during_probing`, `acd_client.defends_once_per_interval_and_handles_announcing_conflict`) | Implemented & Tested |
| `ACD-003` | RFC 5227 | 2.1.1 | MUST | Rate-limit probe attempts to `RATE_LIMIT_INTERVAL` after `MAX_CONFLICTS` consecutive conflicts | `src/acd/acd_client.cpp` | `src/acd/tests/test_acd.cpp` (`acd_client.rate_limits_probing_after_max_conflicts`) | Implemented & Tested |
| `IP4-001` | RFC 791 | 3.1 | MUST | Validate IPv4 version (`4`), IHL (`>= 5`), total length (`>= IHL*4` and `<= frame`), and header checksum | `src/ipv4/header.cpp` | `src/ipv4/tests/test_ipv4.cpp` (`ipv4_header.round_trip_checksum_and_validation`) | Implemented & Tested |
| `IP4-002` | RFC 1122 | 3.2.1.2 | MUST | Silently discard IPv4 datagrams with invalid header checksum | `src/ipv4/header.cpp`, `src/ipv4/ipv4_layer.cpp` | `src/ipv4/tests/test_ipv4.cpp` (`ipv4_header.round_trip_checksum_and_validation`) | Implemented & Tested |
| `ICMP4-001` | RFC 792 | Echo | MUST | Reply to valid ICMP Echo Request with Echo Reply preserving identifier, sequence, and payload | `src/icmp/icmp_layer.cpp` | `src/icmp/tests/test_icmp.cpp` (`icmp_layer.end_to_end_two_peer_arp_and_ping_round_trip`) | Implemented & Tested |
| `ICMP4-002` | RFC 6633 | 3 | MUST NOT | Do not send ICMP Source Quench messages and silently ignore received ones | `src/icmp/icmp_layer.cpp` | `src/icmp/tests/test_icmp.cpp` (`icmp_layer.ignores_source_quench_and_broadcast_echo_requests`) | Implemented & Tested |
| `UDP-001` | RFC 768 | Format | MUST | Validate UDP length (`>= 8` and `<= IP payload`) and non-zero checksum over IPv4 pseudo-header | `src/udp/header.cpp`, `src/udp/udp_layer.cpp` | `src/udp/tests/test_udp.cpp` (`udp_header.*`, `udp_layer.*`) | Implemented & Tested |
| `UDP-002` | RFC 768 | Fields | MUST | Encode a computed UDP checksum of `0x0000` as `0xFFFF` on transmit | `src/udp/header.cpp` | `src/udp/tests/test_udp.cpp` (`udp_header.round_trip_checksum_zero_mapping_and_validation`) | Implemented & Tested |
| `DHCP4-001` | RFC 2131, 2132 | 4.1, 4.4 | MUST | Perform DISCOVER/OFFER/REQUEST/ACK acquisition, validate magic cookie & TLV bounds, and support Option 52 overload | `src/dhcp/message.cpp`, `src/dhcp/dhcp_client.cpp` | `src/dhcp/tests/test_dhcp.cpp` (`dhcp_message.*`, `dhcp_client.full_dora_renewal_rebinding_and_expiry_over_wire`) | Implemented & Tested |
| `DHCP4-002` | RFC 2131 | 4.4.5 | MUST | Transition BOUND -> RENEWING at T1 (0.5*lease), REBINDING at T2 (0.875*lease), and release/clear IP on expiry or DHCPNAK | `src/dhcp/dhcp_client.cpp` | `src/dhcp/tests/test_dhcp.cpp` (`dhcp_client.full_dora_renewal_rebinding_and_expiry_over_wire`, `dhcp_client.handles_nak_decline_release_and_retry_backoff`) | Implemented & Tested |
| `DNS-001` | RFC 1035, 2181, 6891 | 4.1.4, 8 | MUST | Guard DNS label compression against loops/OOB pointers, sanitize 31-bit TTLs, chase CNAME chains, and advertise EDNS0 OPT | `src/dns/packet.cpp` | `src/dns/tests/test_dns.cpp` (`dns_packet.name_codec_compression_loop_guard_and_cname_chain`) | Implemented & Tested |
| `DNS-002` | RFC 1034, 2308, 4343 | 3.1, 5 | MUST | Match responses on (port, TXID, server, case-insensitive QNAME) and cache positive A records and negative NXDOMAIN replies | `src/dns/dns_resolver.cpp` | `src/dns/tests/test_dns.cpp` (`dns_resolver.*`) | Implemented & Tested |
| `TCP-001` | RFC 9293 | 3.1, 3.3.2 | MUST | Implement TCP header/options codec, 32-bit modulo-2^32 sequence arithmetic, and full state machine | `src/tcp/include/charon/tcp/seq.hpp`, `src/tcp/header.cpp`, `src/tcp/tcp_layer.cpp` | `src/tcp/tests/test_tcp_codec.cpp`, `src/tcp/tests/test_tcp_engine.cpp` | Implemented & Tested |
| `TCP-002` | RFC 6298 | 2, 3 | MUST | Compute SRTT, RTTVAR, and RTO per Jacobson/Karels with Karn's algorithm | `src/tcp/rtt.cpp`, `src/tcp/tcp_layer.cpp` | `src/tcp/tests/test_tcp_codec.cpp`, `src/tcp/tests/test_tcp_engine.cpp` | Implemented & Tested |
| `TCP-003` | RFC 5681, 6582 | 3 | MUST | Implement Slow Start, Congestion Avoidance, Fast Retransmit, and NewReno Fast Recovery | `src/tcp/congestion.cpp`, `src/tcp/tcp_layer.cpp` | `src/tcp/tests/test_tcp_codec.cpp`, `src/tcp/tests/test_tcp_engine.cpp` | Implemented & Tested |
| `TCP-004` | RFC 5961 | 3.2, 4.2 | MUST | Mitigate blind in-window RST and SYN attacks with exact-sequence checks and challenge ACKs | `src/tcp/tcp_layer.cpp` | `src/tcp/tests/test_tcp_engine.cpp` (`tcp_engine.rfc5961_blind_rst_and_syn_challenge_acks_and_exact_rst`) | Implemented & Tested |
| `IPV6-001` | RFC 8200, 4291 | 3, 4, 8.1 | MUST | Parse/serialize 40-byte IPv6 header, walk extension headers safely, reject multicast source, and compute RFC 8200 pseudo-header | `src/netif/include/charon/netif/address.hpp`, `src/ipv6/header.cpp`, `src/ipv6/ipv6_layer.cpp` | `src/ipv6/tests/test_ipv6_header.cpp`, `src/ipv6/tests/test_ipv6_layer.cpp` | Implemented & Tested |
| `IPV6-002` | RFC 2464, 4291 | 7, App. A | MUST | Derive Modified EUI-64 link-local addresses, solicited-node multicast (`ff02::1:ffXX:XXXX`), and `33:33:...` multicast MACs | `src/netif/include/charon/netif/address.hpp`, `src/ipv6/ipv6_layer.cpp` | `src/ipv6/tests/test_ipv6_header.cpp`, `src/ipv6/tests/test_ipv6_layer.cpp` | Implemented & Tested |
| `ICMPV6-001` | RFC 4443 | 2.3, 4 | MUST | Compute/verify mandatory ICMPv6 checksum over IPv6 pseudo-header and reply to valid Echo Requests | `src/icmpv6/message.cpp`, `src/icmpv6/icmpv6_layer.cpp` | `src/icmpv6/tests/test_icmpv6.cpp` (`icmpv6_message.*`, `icmpv6_layer.*`) | Implemented & Tested |
| `NDP-001` | RFC 4861 | 4.6, 7.1, 7.2 | MUST | Enforce Hop Limit == 255, reject zero-length options, resolve neighbors via NS/NA, and flush queued IPv6 packets | `src/icmpv6/message.cpp`, `src/icmpv6/icmpv6_layer.cpp` | `src/icmpv6/tests/test_icmpv6.cpp` | Implemented & Tested |
| `SLAAC-001` | RFC 4862 | 5.4, 5.5 | MUST | Run DAD before activating EUI-64 link-local and RA `/64` global addresses, clearing address on conflict | `src/icmpv6/icmpv6_layer.cpp` | `src/icmpv6/tests/test_icmpv6.cpp` (`icmpv6_layer.slaac_dad_*`, `icmpv6_layer.dad_detects_conflict_*`) | Implemented & Tested |
| `ETH-003` | IEEE 802.1Q | 9.3 | MUST | Decode/encode 4-byte 0x8100 TCI (PCP, DEI, VID 0..4094), reject reserved VID 4095, and dispatch inner EtherType | `src/eth/frame.cpp`, `src/eth/ethernet_layer.cpp` | `src/eth/tests/test_eth.cpp` (`eth_layer.vlan_8021q_tagging_round_trip_and_validation`) | Implemented & Tested |
| `IGMP-001` | RFC 2236 | 2, 3 | MUST | Validate IGMPv2 checksum & IP dst, send TTL=1 Join/Leave reports, suppress duplicate reports, and track last-reporter (Router Alert & v1-router-present timer deferred) | `src/igmp/igmp_layer.cpp` | `src/igmp/tests/test_igmp.cpp` | Partial (Core Tested) |
| `SNTP-001` | RFC 4330 | 4, 5 | MUST | Validate server mode, originate timestamp nonce, stratum (Kiss-o'-Death), and leap indicator on SNTPv4 replies | `src/sntp/sntp_client.cpp` | `src/sntp/tests/test_sntp.cpp` | Implemented & Tested |
| `HTTP-001` | RFC 9110, 9112 | 5.1, 6.3 | MUST | Reject CR/LF header injection, whitespace before colon, conflicting Content-Length, and CL+TE smuggling | `src/http/codec.cpp` | `src/http/tests/test_http.cpp`, `tests/conformance/test_conformance_ipv6_app.cpp` | Implemented & Tested |

## End-to-End RFC Conformance Suite (`tests/conformance/`)
- **`test_conformance_l2_l3.cpp`:** RFC 894, IEEE 802.3, IEEE 802.1Q, RFC 826 (ARP), RFC 791 / RFC 1122 (IPv4 options, checksum, broadcast/multicast source drops, pad trimming), RFC 792 / RFC 1122 §3.2.2.6 / RFC 6633 / RFC 6918 (ICMPv4), RFC 768 (UDP checksum 0x0000 RX & 0xFFFF TX).
- **`test_conformance_tcp.cpp`:** Packet-drill RFC 9293 (closed-port RST & no RST-to-RST, 32-bit sequence wraparound across `0xFFFFFFF0 -> 0x00000012`, out-of-order dup-ACK & duplicate suppression) and RFC 5961 (in-window blind RST & SYN challenge ACKs, exact-sequence RST).
- **`test_conformance_ipv6_app.cpp`:** RFC 8200 / 4291 / 5095 / 6946 (IPv6 loopback/multicast-src guards, RH0 drop, atomic fragment pass-through), RFC 4861 (NDP Hop Limit 255 & zero-length option guards), RFC 2131 (DHCPv4 magic cookie), RFC 1035 / 4343 (DNS loop guard & case-insensitive QNAME), RFC 4330 (SNTPv4), RFC 9110 / 9112 (HTTP/1.1 smuggling & injection guards).

*This matrix is expanded with full section-level requirements at the start of each protocol milestone.*
