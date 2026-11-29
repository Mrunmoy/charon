# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_mdns
    ALIAS charon::mdns
    SOURCES
        packet.cpp
        mdns_responder.cpp
    PUBLIC_DEPS
        charon::core
        charon::dns
        charon::igmp
        charon::netif
        charon::udp
)

charon_add_tests(mdns)
