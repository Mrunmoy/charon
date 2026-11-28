# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_http
    SOURCES
        test_http.cpp
    DEPS
        charon::core
        charon::http
        charon::tls
)
