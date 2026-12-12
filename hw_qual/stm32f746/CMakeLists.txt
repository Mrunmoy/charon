# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Opt-in bare-metal hardware qualification firmware for NUCLEO-F746ZG (STM32F746ZGT6).

cmake_minimum_required(VERSION 3.20)

project(charon_stm32f746_qual
    VERSION 0.1.0
    LANGUAGES C CXX ASM
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Configure Charon for bare-metal Cortex-M7 qualification with 4096 B IPv4 reassembly and Mbed TLS.
set(CHARON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_NETLAB OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_LINUX_ADAPTER OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_MBEDTLS ON CACHE BOOL "" FORCE)
set(CHARON_IPV4_REASSEMBLY_MAX_SIZE 4096U CACHE STRING "" FORCE)
set(CHARON_TCP_MAX_CONNECTIONS 16U CACHE STRING "" FORCE)
set(CHARON_TCP_TX_BUFFER_SIZE 2048U CACHE STRING "" FORCE)
set(CHARON_TCP_RX_WINDOW_SIZE 4096U CACHE STRING "" FORCE)

# Apply our bare-metal Mbed TLS user config before pulling in Charon + Mbed TLS.
add_compile_definitions(
    MBEDTLS_USER_CONFIG_FILE="${CMAKE_CURRENT_SOURCE_DIR}/mbedtls_user_config.h"
)

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../.." "${CMAKE_CURRENT_BINARY_DIR}/charon")

# Mbed TLS 3.6 bare-metal compile hygiene (suppress unused warnings on trimmed config).
foreach(_mbed_tgt IN ITEMS mbedcrypto mbedx509 mbedtls)
    if(TARGET ${_mbed_tgt})
        target_compile_options(${_mbed_tgt} PRIVATE -Os -Wno-unused-function -Wno-unused-parameter)
    endif()
endforeach()

add_executable(charon_stm32f746_qual.elf
    startup_stm32f746.cpp
    board_stm32f746.cpp
    stm32f7_eth_driver.cpp
    main.cpp
)

target_include_directories(charon_stm32f746_qual.elf PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/../../src/tls/tests"
)

target_compile_options(charon_stm32f746_qual.elf PRIVATE
    -O2
    -Wall
    -Wextra
    -Wpedantic
    -fno-exceptions
    -fno-rtti
    -fno-threadsafe-statics
    -ffunction-sections
    -fdata-sections
)

target_link_libraries(charon_stm32f746_qual.elf PRIVATE
    charon::core
    charon::pal
    charon::netif
    charon::eth
    charon::arp
    charon::ipv4
    charon::icmp
    charon::ipv6
    charon::icmpv6
    charon::udp
    charon::tcp
    charon::dhcp
    charon::dns
    charon::http
    charon::tls
    charon::tls_tcp
    charon::tls_mbedtls
)

target_link_options(charon_stm32f746_qual.elf PRIVATE
    -T "${CMAKE_CURRENT_SOURCE_DIR}/stm32f746zg.ld"
    -Wl,--gc-sections
    -Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/charon_stm32f746_qual.map
    -Wl,--print-memory-usage
    --specs=nano.specs
    -Wl,--no-warn-rwx-segments
)

add_custom_command(TARGET charon_stm32f746_qual.elf POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:charon_stm32f746_qual.elf>
            ${CMAKE_CURRENT_BINARY_DIR}/charon_stm32f746_qual.bin
    COMMAND ${CMAKE_SIZE} --format=berkeley $<TARGET_FILE:charon_stm32f746_qual.elf>
    COMMENT "Generating binary and reporting ELF size"
)
