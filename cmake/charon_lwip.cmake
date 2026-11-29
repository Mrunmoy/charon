# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Shared CMake helper for building the pinned lwIP 2.2.0 (NO_SYS=1) reference
# library used by both benchmarks/ and netlab/.

function(charon_add_lwip_reference target_name)
    if(TARGET "${target_name}")
        return()
    endif()

    enable_language(C)
    include(FetchContent)

    set(CHARON_LWIP_SOURCE_DIR "" CACHE PATH "Optional local path to lwIP 2.2.0 source tree")
    if(CHARON_LWIP_SOURCE_DIR)
        set(_lwip_src "${CHARON_LWIP_SOURCE_DIR}/src")
    else()
        # Point SOURCE_SUBDIR at a header-only directory without a CMakeLists.txt so
        # FetchContent_MakeAvailable populates lwip_SOURCE_DIR cleanly under CMP0169.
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

    add_library("${target_name}" STATIC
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
        "${PROJECT_SOURCE_DIR}/benchmarks/lwip_sys_now.c"
    )
    target_include_directories("${target_name}" SYSTEM PUBLIC
        "${PROJECT_SOURCE_DIR}/benchmarks/lwip_config"
        "${_lwip_src}/include"
    )
endfunction()
