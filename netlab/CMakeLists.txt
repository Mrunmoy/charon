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
    enable_language(C)
    include(FetchContent)
    set(CHARON_LWIP_SOURCE_DIR "" CACHE PATH "Optional local path to lwIP 2.2.0 source tree")
    if(CHARON_LWIP_SOURCE_DIR)
        set(_lwip_src "${CHARON_LWIP_SOURCE_DIR}/src")
    else()
        FetchContent_Declare(
            lwip
            GIT_REPOSITORY https://github.com/lwip-tcpip/lwip.git
            GIT_TAG STABLE-2_2_0_RELEASE
            GIT_SHALLOW TRUE
            SOURCE_SUBDIR src/include
        )
        FetchContent_MakeAvailable(lwip)
        set(_lwip_src "${lwip_SOURCE_DIR}/src")
    endif()
    add_library(charon_netlab_lwip STATIC
        "${_lwip_src}/core/def.c"
        "${_lwip_src}/core/inet_chksum.c"
        "${_lwip_src}/core/init.c"
        "${_lwip_src}/core/ip.c"
        "${_lwip_src}/core/mem.c"
        "${_lwip_src}/core/memp.c"
        "${_lwip_src}/core/netif.c"
        "${_lwip_src}/core/pbuf.c"
        "${_lwip_src}/core/tcp.c"
        "${_lwip_src}/core/tcp_in.c"
        "${_lwip_src}/core/tcp_out.c"
        "${_lwip_src}/core/timeouts.c"
        "${_lwip_src}/core/udp.c"
        "${_lwip_src}/core/ipv4/etharp.c"
        "${_lwip_src}/core/ipv4/icmp.c"
        "${_lwip_src}/core/ipv4/ip4.c"
        "${_lwip_src}/core/ipv4/ip4_addr.c"
        "${_lwip_src}/core/ipv4/ip4_frag.c"
        "${_lwip_src}/netif/ethernet.c"
        "${CMAKE_SOURCE_DIR}/benchmarks/lwip_sys_now.c"
    )
    target_include_directories(charon_netlab_lwip SYSTEM PUBLIC
        "${CMAKE_SOURCE_DIR}/benchmarks/lwip_config"
        "${_lwip_src}/include"
    )
    set(_netlab_lwip_target charon_netlab_lwip)
endif()

if(_netlab_lwip_target)
    add_executable(lwip_device
        device/lwip_device.cpp
    )
    target_compile_features(lwip_device PRIVATE cxx_std_20)
    charon_apply_warnings(lwip_device)
    charon_apply_embedded_flags(lwip_device)
    target_link_libraries(lwip_device PRIVATE
        ${_netlab_lwip_target}
        charon::core
        charon::pal
        charon::pal::linux
    )
endif()
