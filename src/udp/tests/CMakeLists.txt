# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_udp
    SOURCES
        test_udp.cpp
    DEPS
        charon::udp
)
