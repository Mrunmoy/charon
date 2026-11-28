# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_acd
    ALIAS charon::acd
    SOURCES
        acd_client.cpp
    PUBLIC_DEPS
        charon::arp
        charon::core
        charon::eth
        charon::netif
        charon::pal
)

charon_add_tests(acd)
