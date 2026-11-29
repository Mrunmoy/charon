# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_mdns
    SOURCES
        test_mdns.cpp
    DEPS
        charon::arp
        charon::core
        charon::dns
        charon::eth
        charon::igmp
        charon::ipv4
        charon::mdns
        charon::netif
        charon::pal
        charon::udp
)
