# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_arp
    ALIAS charon::arp
    SOURCES
        arp_layer.cpp
        packet.cpp
    PUBLIC_DEPS
        charon::core
        charon::eth
        charon::netif
        charon::pal
)

charon_add_tests(arp)
