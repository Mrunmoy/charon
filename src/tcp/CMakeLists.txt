# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_tcp
    ALIAS charon::tcp
    SOURCES
        congestion.cpp
        header.cpp
        rtt.cpp
    PUBLIC_DEPS
        charon::core
        charon::ipv4
        charon::netif
)

charon_add_tests(tcp)
