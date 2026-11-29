# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_mqtt
    SOURCES
        test_mqtt_packet.cpp
        test_mqtt_client.cpp
    DEPS
        charon::arp
        charon::core
        charon::eth
        charon::ipv4
        charon::mqtt
        charon::netif
        charon::pal
        charon::tcp
)
