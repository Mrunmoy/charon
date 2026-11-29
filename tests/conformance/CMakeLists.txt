# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_conformance_l2_l3
    SOURCES
        test_conformance_l2_l3.cpp
    DEPS
        charon::arp
        charon::core
        charon::eth
        charon::icmp
        charon::ipv4
        charon::netif
        charon::pal
        charon::udp
)

charon_add_test_executable(test_conformance_tcp
    SOURCES
        test_conformance_tcp.cpp
    DEPS
        charon::arp
        charon::core
        charon::eth
        charon::ipv4
        charon::netif
        charon::pal
        charon::tcp
)

charon_add_test_executable(test_conformance_ipv6_app
    SOURCES
        test_conformance_ipv6_app.cpp
    DEPS
        charon::core
        charon::dhcp
        charon::dns
        charon::eth
        charon::http
        charon::icmpv6
        charon::ipv6
        charon::netif
        charon::pal
        charon::sntp
)
