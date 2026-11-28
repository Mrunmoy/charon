# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_ipv6
    ALIAS charon::ipv6
    SOURCES
        header.cpp
        ipv6_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::eth
        charon::netif
)

charon_add_tests(ipv6)
