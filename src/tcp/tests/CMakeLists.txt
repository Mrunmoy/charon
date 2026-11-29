# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_test_executable(test_tcp_codec
    SOURCES
        test_tcp_codec.cpp
    DEPS
        charon::tcp
)

charon_add_test_executable(test_tcp_engine
    SOURCES
        test_tcp_engine.cpp
    DEPS
        charon::arp
        charon::eth
        charon::ipv4
        charon::tcp
)

charon_add_test_executable(test_tcp6
    SOURCES
        test_tcp6.cpp
    DEPS
        charon::eth
        charon::icmpv6
        charon::ipv6
        charon::tcp
)
