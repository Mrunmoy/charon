# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_tls
    SOURCES
        test_tls.cpp
    DEPS
        charon::core
        charon::tls
)
