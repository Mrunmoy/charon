# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# STM32F746ZG FreeRTOS physical Ethernet qualification firmware (zero dynamic allocation).

cmake_minimum_required(VERSION 3.20)

project(charon_stm32f746_freertos_qual
    VERSION 0.1.0
    LANGUAGES C CXX ASM
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(FREERTOS_SOURCE_DIR
    "/home/mrumoy/STM32Cube/Repository/STM32Cube_FW_H7_V1.13.0/Middlewares/Third_Party/FreeRTOS/Source"
    CACHE PATH "Path to FreeRTOS kernel Source directory"
)
if(NOT EXISTS "${FREERTOS_SOURCE_DIR}/tasks.c")
    message(FATAL_ERROR "FreeRTOS kernel not found at FREERTOS_SOURCE_DIR=${FREERTOS_SOURCE_DIR}")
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

add_library(freertos_cm7 STATIC
    "${FREERTOS_SOURCE_DIR}/tasks.c"
    "${FREERTOS_SOURCE_DIR}/list.c"
    "${FREERTOS_SOURCE_DIR}/queue.c"
    "${FREERTOS_SOURCE_DIR}/portable/GCC/ARM_CM7/r0p1/port.c"
)
target_include_directories(freertos_cm7 PUBLIC
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${FREERTOS_SOURCE_DIR}/include"
    "${FREERTOS_SOURCE_DIR}/portable/GCC/ARM_CM7/r0p1"
)
target_compile_options(freertos_cm7 PRIVATE -O2 -Wno-unused-parameter)

add_executable(charon_stm32f746_freertos.elf
    main.cpp
    ../startup_stm32f746.cpp
    ../board_stm32f746.cpp
    ../stm32f7_eth_driver.cpp
)

target_include_directories(charon_stm32f746_freertos.elf PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}/.."
)

target_compile_options(charon_stm32f746_freertos.elf PRIVATE
    -O2
    -Wall
    -Wextra
    -fno-exceptions
    -fno-rtti
    -fno-threadsafe-statics
    -ffunction-sections
    -fdata-sections
)

target_link_libraries(charon_stm32f746_freertos.elf PRIVATE
    freertos_cm7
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

target_link_options(charon_stm32f746_freertos.elf PRIVATE
    -T "${CMAKE_CURRENT_SOURCE_DIR}/../stm32f746zg.ld"
    -Wl,--gc-sections
    -Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/charon_stm32f746_freertos.map
    -Wl,--print-memory-usage
    --specs=nano.specs
    -Wl,--no-warn-rwx-segments
)

add_custom_command(TARGET charon_stm32f746_freertos.elf POST_BUILD
    COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:charon_stm32f746_freertos.elf>
            ${CMAKE_CURRENT_BINARY_DIR}/charon_stm32f746_freertos.bin
    COMMAND ${CMAKE_SIZE} --format=berkeley $<TARGET_FILE:charon_stm32f746_freertos.elf>
    COMMENT "Generating FreeRTOS binary and reporting ELF size"
)
