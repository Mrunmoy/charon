# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_netif
    SOURCES
        test_netif.cpp
    DEPS
        charon::netif
)
