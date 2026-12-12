# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Out-of-tree standalone consumer verification for installed charon CMake package.

cmake_minimum_required(VERSION 3.20)

project(charon_package_consumer
    VERSION 0.1.0
    LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

find_package(charon REQUIRED)

add_executable(charon_package_consumer main.cpp)
target_compile_options(charon_package_consumer PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wconversion
    -Wsign-conversion
    -Wshadow
    -Werror
    -fno-exceptions
    -fno-rtti
)
target_link_libraries(charon_package_consumer PRIVATE
    charon::core
    charon::pal
    charon::netif
    charon::eth
    charon::arp
    charon::ipv4
    charon::icmp
    charon::udp
    charon::tcp
    charon::ipv6
    charon::icmpv6
    charon::http
    charon::mqtt
    charon::tls
    charon::tls_tcp
)
