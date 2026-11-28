# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_icmpv6
    ALIAS charon::icmpv6
    SOURCES
        message.cpp
        icmpv6_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::eth
        charon::ipv6
        charon::netif
        charon::pal
)

charon_add_tests(icmpv6)
