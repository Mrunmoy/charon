# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_igmp
    ALIAS charon::igmp
    SOURCES
        igmp_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::ipv4
        charon::netif
        charon::pal
    PRIVATE_DEPS
        charon::eth
)

charon_add_tests(igmp)
