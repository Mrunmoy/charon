# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_udp
    ALIAS charon::udp
    SOURCES
        header.cpp
        udp_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::eth
        charon::ipv4
        charon::netif
        charon::pal
)

charon_add_tests(udp)
