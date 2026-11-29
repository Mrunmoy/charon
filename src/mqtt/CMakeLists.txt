# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_mqtt
    ALIAS charon::mqtt
    SOURCES
        packet.cpp
        mqtt_client.cpp
    PUBLIC_DEPS
        charon::core
        charon::netif
        charon::pal
        charon::tcp
)

charon_add_tests(mqtt)
