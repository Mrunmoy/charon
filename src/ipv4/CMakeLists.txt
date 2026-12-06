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

if(NOT CMAKE_CROSSCOMPILING)
    set(CHARON_IPV4_REASSEMBLY_MAX_SIZE "4096U" CACHE STRING
        "Maximum IPv4 reassembled L4 payload size in bytes (host default 4096U; cross-compile default 1500U)")
else()
    set(CHARON_IPV4_REASSEMBLY_MAX_SIZE "1500U" CACHE STRING
        "Maximum IPv4 reassembled L4 payload size in bytes (cross-compile default 1500U; set 4096U to support ping -s 3000)")
endif()
target_compile_definitions(charon_ipv4
    PUBLIC
        CHARON_IPV4_REASSEMBLY_MAX_SIZE=${CHARON_IPV4_REASSEMBLY_MAX_SIZE}
)

charon_add_tests(ipv4)
