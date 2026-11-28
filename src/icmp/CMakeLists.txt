# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_icmp
    ALIAS charon::icmp
    SOURCES
        icmp_layer.cpp
        packet.cpp
    PUBLIC_DEPS
        charon::core
        charon::eth
        charon::ipv4
        charon::netif
)

charon_add_tests(icmp)
