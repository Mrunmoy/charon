# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

add_library(charon_example_common INTERFACE)
target_include_directories(charon_example_common INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/common"
)

function(charon_add_example NAME SOURCE_FILE)
    set(TARGET_NAME "charon_example_${NAME}")
    add_executable(${TARGET_NAME} "${SOURCE_FILE}")
    target_compile_features(${TARGET_NAME} PRIVATE cxx_std_20)
    charon_apply_warnings(${TARGET_NAME})
    charon_apply_embedded_flags(${TARGET_NAME})
    target_link_libraries(${TARGET_NAME} PRIVATE ${ARGN})
    if(CHARON_BUILD_TESTS AND NOT CMAKE_CROSSCOMPILING)
        add_test(NAME "example_${NAME}" COMMAND ${TARGET_NAME})
    endif()
endfunction()

# Platform & Hardware Bring-Up
charon_add_example(baremetal_pal_skeleton
    baremetal_pal_skeleton/main.cpp
    charon::icmp
    charon::udp
)

if(TARGET charon::pal::linux)
    add_subdirectory(linux_tap_ping)
endif()

# Provisioning, Discovery & Time Sync
charon_add_example(acd_static_ip
    acd_static_ip/main.cpp
    charon_example_common
    charon::acd
    charon::udp
    charon::tcp
)

charon_add_example(dhcp_dns_sntp
    dhcp_dns_sntp/main.cpp
    charon_example_common
    charon::dhcp
    charon::dns
    charon::sntp
    charon::tcp
)

# Transport & Streaming (UDP / Multicast / TCP)
charon_add_example(udp_echo
    udp_echo/main.cpp
    charon_example_common
    charon::udp
    charon::tcp
)

charon_add_example(udp_multicast_igmp
    udp_multicast_igmp/main.cpp
    charon_example_common
    charon::igmp
    charon::udp
    charon::tcp
)

charon_add_example(tcp_echo_server
    tcp_echo_server/main.cpp
    charon_example_common
    charon::udp
    charon::tcp
)

charon_add_example(tcp_client_reconnect
    tcp_client_reconnect/main.cpp
    charon_example_common
    charon::udp
    charon::tcp
)
