# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_igmp
    SOURCES
        test_igmp.cpp
    DEPS
        charon::arp
        charon::core
        charon::eth
        charon::igmp
        charon::ipv4
        charon::netif
        charon::pal
)
