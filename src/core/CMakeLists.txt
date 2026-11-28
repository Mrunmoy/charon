# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_core
    ALIAS charon::core
    SOURCES
        checksum.cpp
        packet_buffer.cpp
)

charon_add_tests(core)
