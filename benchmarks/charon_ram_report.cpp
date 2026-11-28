// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

#include "charon/acd/acd_client.hpp"
#include "charon/arp/arp_layer.hpp"
#include "charon/core/packet_buffer.hpp"
#include "charon/core/timer_scheduler.hpp"
#include "charon/dhcp/dhcp_client.hpp"
#include "charon/dns/dns_resolver.hpp"
#include "charon/eth/ethernet_layer.hpp"
#include "charon/icmp/icmp_layer.hpp"
#include "charon/icmpv6/icmpv6_layer.hpp"
#include "charon/igmp/igmp_layer.hpp"
#include "charon/ipv4/ipv4_layer.hpp"
#include "charon/ipv6/ipv6_layer.hpp"
#include "charon/netif/network_interface.hpp"
#include "charon/sntp/sntp_client.hpp"
#include "charon/tcp/tcp_layer.hpp"
#include "charon/udp/udp_layer.hpp"

#include <cstdio>

int main()
{
    std::printf("### Charon Caller-Owned Instance RAM (`sizeof`, %zu-bit host)\n\n",
                sizeof(void*) * 8U);
    std::printf("| Component | `sizeof` (B) | Notes |\n");
    std::printf("| :--- | ---: | :--- |\n");
    std::printf(
        "| `core::packet_pool<1600, 16, 64>` | %zu | 16 x 1600 B Ethernet frame buffers |\n",
        sizeof(charon::core::packet_pool<1600U, 16U, 64U>));
    std::printf("| `core::timer_scheduler<32>` | %zu | 32-slot fixed timer wheel |\n",
                sizeof(charon::core::timer_scheduler<32>));
    std::printf("| `netif::network_interface` | %zu | Dual-stack interface state |\n",
                sizeof(charon::netif::network_interface));
    std::printf("| `eth::ethernet_layer` | %zu | Ethernet II + 802.1Q VLAN |\n",
                sizeof(charon::eth::ethernet_layer));
    std::printf("| `arp::arp_layer` | %zu | ARP cache + pending TX queue |\n",
                sizeof(charon::arp::arp_layer));
    std::printf("| `ipv4::ipv4_layer` | %zu | IPv4 + RFC 815 reassembly slots |\n",
                sizeof(charon::ipv4::ipv4_layer));
    std::printf("| `icmp::icmp_layer` | %zu | ICMPv4 Echo + error handling |\n",
                sizeof(charon::icmp::icmp_layer));
    std::printf("| `udp::udp_layer` | %zu | UDP port binding table |\n",
                sizeof(charon::udp::udp_layer));
    std::printf("| `tcp::tcp_layer` | %zu | Full RFC 9293 PCB pool & reassembly |\n",
                sizeof(charon::tcp::tcp_layer));
    std::printf("| `ipv6::ipv6_layer` | %zu | IPv6 core + extension header walker |\n",
                sizeof(charon::ipv6::ipv6_layer));
    std::printf("| `icmpv6::icmpv6_layer` | %zu | NDP 16-entry LRU cache + SLAAC/DAD |\n",
                sizeof(charon::icmpv6::icmpv6_layer));
    std::printf("| `acd::acd_client` | %zu | RFC 5227 conflict detection |\n",
                sizeof(charon::acd::acd_client));
    std::printf("| `dhcp::dhcp_client` | %zu | RFC 2131 DHCPv4 client |\n",
                sizeof(charon::dhcp::dhcp_client));
    std::printf("| `dns::dns_resolver` | %zu | RFC 1035 DNS client |\n",
                sizeof(charon::dns::dns_resolver));
    std::printf("| `igmp::igmp_layer` | %zu | RFC 2236 IGMPv2 host |\n",
                sizeof(charon::igmp::igmp_layer));
    std::printf("| `sntp::sntp_client` | %zu | RFC 4330 SNTPv4 client |\n",
                sizeof(charon::sntp::sntp_client));

    const size_t ipv4_tcp_stack =
        sizeof(charon::core::packet_pool<1600U, 16U, 64U>) +
        sizeof(charon::core::timer_scheduler<32>) + sizeof(charon::netif::network_interface) +
        sizeof(charon::eth::ethernet_layer) + sizeof(charon::arp::arp_layer) +
        sizeof(charon::ipv4::ipv4_layer) + sizeof(charon::icmp::icmp_layer) +
        sizeof(charon::udp::udp_layer) + sizeof(charon::tcp::tcp_layer);
    std::printf(
        "| **Typical IPv4+UDP+TCP Stack (16-pkt pool)** | **%zu** | **Zero hidden globals** |\n",
        ipv4_tcp_stack);
    return 0;
}
