# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_eth
    ALIAS charon::eth
    SOURCES
        ethernet_layer.cpp
        frame.cpp
    PUBLIC_DEPS
        charon::core
        charon::netif
)

charon_add_tests(eth)
