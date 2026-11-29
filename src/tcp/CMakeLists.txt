# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_tcp
    ALIAS charon::tcp
    SOURCES
        congestion.cpp
        header.cpp
        rtt.cpp
        tcp_layer.cpp
        tcp6_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::ipv4
        charon::ipv6
        charon::netif
        charon::pal
    PRIVATE_DEPS
        charon::eth
)

charon_add_tests(tcp)
