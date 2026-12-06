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

# Application Protocols (Discovery, Web, IoT, Security)
charon_add_example(mdns_discovery
    mdns_discovery/main.cpp
    charon_example_common
    charon::mdns
    charon::igmp
    charon::tcp
)

charon_add_example(http_server_status
    http_server_status/main.cpp
    charon_example_common
    charon::http
    charon::udp
    charon::tcp
)

charon_add_example(http_client
    http_client/main.cpp
    charon_example_common
    charon::http
    charon::udp
    charon::tcp
)

charon_add_example(mqtt_iot_telemetry
    mqtt_iot_telemetry/main.cpp
    charon_example_common
    charon::mqtt
    charon::udp
)

charon_add_example(tls_secure_client
    tls_secure_client/main.cpp
    charon_example_common
    charon::tls
    charon::udp
    charon::tcp
)

# IPv6 & End-to-End Embedded Reference App
charon_add_example(ipv6_dual_stack
    ipv6_dual_stack/main.cpp
    charon::icmpv6
    charon::tcp
)

charon_add_example(iot_device_reference
    iot_device_reference/main.cpp
    charon_example_common
    charon::dhcp
    charon::sntp
    charon::mdns
    charon::igmp
    charon::http
    charon::mqtt
)
