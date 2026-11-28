# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_fuzz_parsers
    SOURCES
        test_fuzz_parsers.cpp
    DEPS
        charon::arp
        charon::core
        charon::dhcp
        charon::dns
        charon::eth
        charon::http
        charon::icmpv6
        charon::igmp
        charon::ipv4
        charon::ipv6
        charon::netif
        charon::sntp
        charon::tcp
        charon::udp
)
