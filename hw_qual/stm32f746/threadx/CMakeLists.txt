# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# STM32F746ZG Eclipse ThreadX physical Ethernet qualification firmware (zero dynamic allocation).

cmake_minimum_required(VERSION 3.20)

project(charon_stm32f746_threadx_qual
    VERSION 0.1.0
    LANGUAGES C CXX ASM
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(THREADX_ROOT "/home/mrumoy/sandbox/embedded/rtos/threadx" CACHE PATH
    "Path to Eclipse ThreadX source tree")
if(NOT EXISTS "${THREADX_ROOT}/common/inc/tx_api.h")
    message(FATAL_ERROR "Eclipse ThreadX not found at THREADX_ROOT=${THREADX_ROOT}")
endif()

set(CHARON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_NETLAB OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_LINUX_ADAPTER OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_MBEDTLS OFF CACHE BOOL "" FORCE)
set(CHARON_IPV4_REASSEMBLY_MAX_SIZE 4096U CACHE STRING "" FORCE)
set(CHARON_TCP_MAX_CONNECTIONS 16U CACHE STRING "" FORCE)
set(CHARON_TCP_TX_BUFFER_SIZE 2048U CACHE STRING "" FORCE)
set(CHARON_TCP_RX_WINDOW_SIZE 4096U CACHE STRING "" FORCE)

add_subdirectory("${CMAKE_CURRENT_SOURCE_DIR}/../../.." "${CMAKE_CURRENT_BINARY_DIR}/charon")

file(GLOB THREADX_COMMON_SRCS "${THREADX_ROOT}/common/src/*.c")
file(GLOB THREADX_PORT_ASM_SRCS "${THREADX_ROOT}/ports/cortex_m7/gnu/src/*.S")

add_library(threadx_cm7 STATIC
    ${THREADX_COMMON_SRCS}
    ${THREADX_PORT_ASM_SRCS}
)
target_include_directories(threadx_cm7 PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${THREADX_ROOT}/common/inc"
    "${THREADX_ROOT}/ports/cortex_m7/gnu/inc"
)
target_compile_definitions(threadx_cm7 PUBLIC
    TX_INCLUDE_USER_DEFINE_FILE
    TX_SINGLE_MODE_NON_SECURE=1
)
target_compile_options(threadx_cm7 PRIVATE
    -O2
    -Wno-conversion
    -Wno-sign-conversion
    -Wno-unused-parameter
    -Wno-shadow
)

add_executable(charon_stm32f746_threadx.elf
    main.cpp
    tx_initialize_low_level.S
    ../startup_stm32f746.cpp
    ../board_stm32f746.cpp
    ../stm32f7_eth_driver.cpp
)

target_include_directories(charon_stm32f746_threadx.elf PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/.."
)

target_compile_options(charon_stm32f746_threadx.elf PRIVATE
    $<$<COMPILE_LANGUAGE:CXX>:-O2 -Wall -Wextra -fno-exceptions -fno-rtti -fno-threadsafe-statics -ffunction-sections -fdata-sections>
    $<$<COMPILE_LANGUAGE:C>:-O2 -Wall -Wextra -ffunction-sections -fdata-sections>
    $<$<COMPILE_LANGUAGE:ASM>:-O2>
)

target_link_libraries(charon_stm32f746_threadx.elf PRIVATE
    threadx_cm7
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
)

target_link_options(charon_stm32f746_threadx.elf PRIVATE
    -T "${CMAKE_CURRENT_SOURCE_DIR}/../stm32f746zg.ld"
    -Wl,--gc-sections
    -Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/charon_stm32f746_threadx.map
    -Wl,--print-memory-usage
    --specs=nano.specs
    -Wl,--no-warn-rwx-segments
)

add_custom_command(TARGET charon_stm32f746_threadx.elf POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:charon_stm32f746_threadx.elf>
            ${CMAKE_CURRENT_BINARY_DIR}/charon_stm32f746_threadx.bin
    COMMAND ${CMAKE_SIZE} --format=berkeley $<TARGET_FILE:charon_stm32f746_threadx.elf>
    COMMENT "Generating ThreadX binary and reporting ELF size"
)
