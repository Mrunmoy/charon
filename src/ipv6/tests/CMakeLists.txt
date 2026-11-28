# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_ipv6_header
    SOURCES
        test_ipv6_header.cpp
    DEPS
        charon::core
        charon::ipv6
        charon::netif
)

charon_add_test_executable(test_ipv6_layer
    SOURCES
        test_ipv6_layer.cpp
    DEPS
        charon::core
        charon::eth
        charon::ipv6
        charon::netif
        charon::pal
)
