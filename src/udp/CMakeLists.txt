# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_udp
    ALIAS charon::udp
    SOURCES
        header.cpp
        udp_layer.cpp
        udp6_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::ipv4
        charon::ipv6
        charon::netif
        charon::pal
    PRIVATE_DEPS
        charon::eth
)

charon_add_tests(udp)
