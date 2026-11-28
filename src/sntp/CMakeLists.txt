# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_sntp
    ALIAS charon::sntp
    SOURCES
        sntp_client.cpp
    PUBLIC_DEPS
        charon::core
        charon::netif
        charon::pal
        charon::udp
)

charon_add_tests(sntp)
