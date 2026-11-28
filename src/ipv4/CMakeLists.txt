# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_ipv4
    ALIAS charon::ipv4
    SOURCES
        header.cpp
        ipv4_layer.cpp
    PUBLIC_DEPS
        charon::arp
        charon::core
        charon::eth
        charon::netif
)

charon_add_tests(ipv4)
