# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_http
    ALIAS charon::http
    SOURCES
        codec.cpp
    PUBLIC_DEPS
        charon::core
)

charon_add_tests(http)
