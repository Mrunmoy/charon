# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_tcp
    ALIAS charon::tcp
    SOURCES
        congestion.cpp
        header.cpp
        rtt.cpp
        tcp_layer.cpp
        tcp6_layer.cpp
    PUBLIC_DEPS
        charon::core
        charon::ipv4
        charon::ipv6
        charon::netif
        charon::pal
    PRIVATE_DEPS
        charon::eth
)

set(CHARON_TCP_MAX_CONNECTIONS "8U" CACHE STRING
    "Fixed compile-time capacity of concurrent TCP control blocks (2..64, default 8U)")
set(CHARON_TCP_TX_BUFFER_SIZE "8192U" CACHE STRING
    "Per-connection static TCP TX ring buffer size in bytes (default 8192U; +32 KiB per tcp_layer vs 4096U across 8 TCBs)")
set(CHARON_TCP_RX_WINDOW_SIZE "8192U" CACHE STRING
    "Advertised TCP receive window per connection in bytes (default 8192U)")
set(CHARON_TCP_OOO_SLOTS "4U" CACHE STRING
    "Per-connection out-of-order receive reassembly slot count (0..16, default 4U)")

target_compile_definitions(charon_tcp
    PUBLIC
        CHARON_TCP_MAX_CONNECTIONS=${CHARON_TCP_MAX_CONNECTIONS}
        CHARON_TCP_TX_BUFFER_SIZE=${CHARON_TCP_TX_BUFFER_SIZE}
        CHARON_TCP_RX_WINDOW_SIZE=${CHARON_TCP_RX_WINDOW_SIZE}
        CHARON_TCP_OOO_SLOTS=${CHARON_TCP_OOO_SLOTS}
)

charon_add_tests(tcp)
