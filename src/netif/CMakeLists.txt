# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_netif
    ALIAS charon::netif
    SOURCES
        network_interface.cpp
    PUBLIC_DEPS
        charon::core
        charon::pal
)

charon_add_tests(netif)
