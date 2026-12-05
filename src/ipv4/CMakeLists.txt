# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_ipv4
    ALIAS charon::ipv4
    SOURCES
        ipv4_layer.cpp
        reassembly.cpp
    PUBLIC_DEPS
        charon::arp
        charon::core
        charon::eth
        charon::netif
        charon::pal
)

set(CHARON_IPV4_REASSEMBLY_MAX_SIZE "4096U" CACHE STRING
    "Maximum IPv4 reassembled L4 payload size in bytes (default 4096U supports ping -s 3000; lower to 1500U on RAM-constrained MCUs)")
target_compile_definitions(charon_ipv4
    PUBLIC
        CHARON_IPV4_REASSEMBLY_MAX_SIZE=${CHARON_IPV4_REASSEMBLY_MAX_SIZE}
)

charon_add_tests(ipv4)
