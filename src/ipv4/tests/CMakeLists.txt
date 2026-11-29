# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_ipv4
    SOURCES
        test_ipv4.cpp
        test_ipv4_reassembly.cpp
    DEPS
        charon::ipv4
        charon::pal
)
