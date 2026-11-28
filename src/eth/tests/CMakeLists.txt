# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_eth
    SOURCES
        test_eth.cpp
    DEPS
        charon::eth
)
