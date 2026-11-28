# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_ipv4
    SOURCES
        test_ipv4.cpp
    DEPS
        charon::ipv4
)
