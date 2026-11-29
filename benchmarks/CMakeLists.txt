# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Host microbenchmark suite comparing charon against lwIP 2.2.0 (NO_SYS=1) via Google Benchmark.

enable_language(C)
include(FetchContent)

# 1. Google Benchmark (header + library, no tests/docs).
set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_GTEST_TESTS OFF CACHE BOOL "" FORCE)
set(BENCHMARK_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(
    googlebenchmark
    GIT_REPOSITORY https://github.com/google/benchmark.git
    GIT_TAG v1.9.1
    GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(googlebenchmark)

# 2. lwIP 2.2.0 (NO_SYS=1) — allow local override via CHARON_LWIP_SOURCE_DIR for offline builds.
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

add_library(charon_bench_lwip STATIC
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
    "${CMAKE_CURRENT_SOURCE_DIR}/lwip_sys_now.c"
)
target_include_directories(charon_bench_lwip SYSTEM PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}/lwip_config"
    "${_lwip_src}/include"
)

add_executable(bench_charon_vs_lwip
    bench_charon_vs_lwip.cpp
)
target_compile_features(bench_charon_vs_lwip PRIVATE cxx_std_20)
charon_apply_warnings(bench_charon_vs_lwip)
target_link_libraries(bench_charon_vs_lwip PRIVATE
    benchmark::benchmark
    charon_bench_lwip
    charon::arp
    charon::core
    charon::eth
    charon::icmp
    charon::ipv4
    charon::netif
    charon::pal
    charon::tcp
    charon::udp
)

add_executable(charon_ram_report
    charon_ram_report.cpp
)
target_compile_features(charon_ram_report PRIVATE cxx_std_20)
charon_apply_warnings(charon_ram_report)
target_link_libraries(charon_ram_report PRIVATE
    charon::acd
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
    charon::netif
    charon::pal
    charon::sntp
    charon::tcp
    charon::udp
)

if(CHARON_ENABLE_MBEDTLS OR CHARON_ENABLE_WOLFSSL)
    add_executable(bench_tls
        bench_tls.cpp
    )
    target_compile_features(bench_tls PRIVATE cxx_std_20)
    charon_apply_warnings(bench_tls)
    target_link_libraries(bench_tls PRIVATE
        benchmark::benchmark
        charon::arp
        charon::core
        charon::eth
        charon::ipv4
        charon::netif
        charon::pal
        charon::tcp
        charon::tls
    )
    if(CHARON_ENABLE_MBEDTLS)
        target_compile_definitions(bench_tls PRIVATE CHARON_HAS_MBEDTLS=1)
        target_link_libraries(bench_tls PRIVATE charon::tls_mbedtls)
    endif()
    if(CHARON_ENABLE_WOLFSSL)
        target_compile_definitions(bench_tls PRIVATE CHARON_HAS_WOLFSSL=1)
        target_link_libraries(bench_tls PRIVATE charon::tls_wolfssl)
    endif()
endif()
