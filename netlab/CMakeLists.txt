# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

add_executable(charon_device
    device/charon_device.cpp
)
target_compile_features(charon_device PRIVATE cxx_std_20)
target_include_directories(charon_device PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/device")
charon_apply_warnings(charon_device)
charon_apply_embedded_flags(charon_device)
target_link_libraries(charon_device PRIVATE
    charon::arp
    charon::core
    charon::dhcp
    charon::dns
    charon::eth
    charon::http
    charon::icmp
    charon::icmpv6
    charon::igmp
    charon::ipv4
    charon::ipv6
    charon::mdns
    charon::mqtt
    charon::netif
    charon::pal
    charon::pal::linux
    charon::sntp
    charon::tcp
    charon::udp
)

if(CHARON_ENABLE_MBEDTLS)
    target_link_libraries(charon_device PRIVATE
        charon::tls_tcp
        charon::tls_mbedtls
    )
    target_compile_definitions(charon_device PRIVATE CHARON_NETLAB_HAS_MBEDTLS=1)
endif()

if(CHARON_ENABLE_WOLFSSL)
    target_link_libraries(charon_device PRIVATE
        charon::tls_tcp
        charon::tls_wolfssl
    )
    target_compile_definitions(charon_device PRIVATE CHARON_NETLAB_HAS_WOLFSSL=1)
endif()

option(CHARON_NETLAB_ENABLE_LWIP "Build equivalent lwIP 2.2.0 reference device (lwip_device)" OFF)

set(_netlab_lwip_target "")
if(TARGET charon_bench_lwip)
    set(_netlab_lwip_target charon_bench_lwip)
elseif(CHARON_NETLAB_ENABLE_LWIP)
    include("${PROJECT_SOURCE_DIR}/cmake/charon_lwip.cmake")
    charon_add_lwip_reference(charon_netlab_lwip)
    set(_netlab_lwip_target charon_netlab_lwip)
endif()

if(_netlab_lwip_target)
    add_executable(lwip_device
        device/lwip_device.cpp
    )
    target_compile_features(lwip_device PRIVATE cxx_std_20)
    target_include_directories(lwip_device PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/device")
    charon_apply_warnings(lwip_device)
    charon_apply_embedded_flags(lwip_device)
    target_link_libraries(lwip_device PRIVATE
        ${_netlab_lwip_target}
        charon::core
        charon::pal
        charon::pal::linux
    )
endif()
