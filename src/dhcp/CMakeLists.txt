# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_dhcp
    ALIAS charon::dhcp
    SOURCES
        dhcp_client.cpp
        message.cpp
    PUBLIC_DEPS
        charon::core
        charon::netif
        charon::pal
        charon::udp
)

charon_add_tests(dhcp)
