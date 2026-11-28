# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_sntp
    SOURCES
        test_sntp.cpp
    DEPS
        charon::arp
        charon::core
        charon::eth
        charon::ipv4
        charon::netif
        charon::pal
        charon::sntp
        charon::udp
)
