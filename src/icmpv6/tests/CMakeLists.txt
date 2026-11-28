# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_icmpv6
    SOURCES
        test_icmpv6.cpp
    DEPS
        charon::core
        charon::eth
        charon::icmpv6
        charon::ipv6
        charon::netif
        charon::pal
)
