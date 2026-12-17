# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

cmake_minimum_required(VERSION 3.20)

project(charon_pynq_z2_qual
    VERSION 0.1.0
    DESCRIPTION "Charon bare-metal physical Ethernet qualification firmware for PYNQ-Z2 (Zynq-7020 GEM)"
    LANGUAGES C CXX ASM
)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Paths to Charon root and read-only Hephaestus v0.2.0 board-support installation.
get_filename_component(CHARON_ROOT_DIR "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)
set(HEPHAESTUS_ROOT "/home/mrumoy/sandbox/cpp/hephaestus" CACHE PATH
    "Path to read-only Hephaestus v0.2.0 repository")
set(HEPHAESTUS_INSTALL_DIR "${HEPHAESTUS_ROOT}/install/hephaestus-zynq7000" CACHE PATH
    "Path to prebuilt Hephaestus Zynq-7000 install prefix")

# Auto-detect local Mbed TLS 3.6.8+ source cache if present to avoid network fetches.
if(NOT DEFINED CHARON_MBEDTLS_SOURCE_DIR OR CHARON_MBEDTLS_SOURCE_DIR STREQUAL "")
    set(_pynq_mbedtls_cache "${CHARON_ROOT_DIR}/build/host-tls/_deps/mbedtls-src")
    if(EXISTS "${_pynq_mbedtls_cache}/include/mbedtls/build_info.h")
        file(STRINGS "${_pynq_mbedtls_cache}/include/mbedtls/build_info.h" _pynq_mbedtls_ver
             REGEX "^#define MBEDTLS_VERSION_STRING[ \t]+\"3\\.6\\.8\"")
        if(_pynq_mbedtls_ver)
            set(CHARON_MBEDTLS_SOURCE_DIR "${_pynq_mbedtls_cache}"
                CACHE PATH "Local Mbed TLS 3.6.8 source tree" FORCE)
        endif()
    endif()
endif()

# Configure Charon core libraries for bare-metal PYNQ-Z2 qualification.
set(CHARON_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(CHARON_BUILD_NETLAB OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_LINUX_ADAPTER OFF CACHE BOOL "" FORCE)
set(CHARON_ENABLE_MBEDTLS ON CACHE BOOL "" FORCE)
set(CHARON_ENABLE_WOLFSSL OFF CACHE BOOL "" FORCE)
set(CHARON_IPV4_REASSEMBLY_MAX_SIZE "4096U" CACHE STRING "" FORCE)
set(CHARON_TCP_MAX_CONNECTIONS "64U" CACHE STRING "" FORCE)
set(CHARON_TCP_TX_BUFFER_SIZE "32768U" CACHE STRING "" FORCE)
set(CHARON_TCP_RX_WINDOW_SIZE "32768U" CACHE STRING "" FORCE)

# Apply bare-metal Mbed TLS user config before adding Charon/Mbed TLS.
add_compile_definitions(MBEDTLS_USER_CONFIG_FILE="pynq_mbedtls_config.h")
include_directories("${CMAKE_CURRENT_SOURCE_DIR}")

# Bring in Charon core libraries.
add_subdirectory("${CHARON_ROOT_DIR}" "${CMAKE_CURRENT_BINARY_DIR}/charon")

# Consume Hephaestus v0.2.0 as an optional board-support dependency ONLY here.
list(APPEND CMAKE_FIND_ROOT_PATH "${HEPHAESTUS_INSTALL_DIR}")
find_package(hephaestus REQUIRED PATHS "${HEPHAESTUS_INSTALL_DIR}" NO_DEFAULT_PATH)

set(ZYNQ_STARTUP_DIR "${HEPHAESTUS_ROOT}/hw_tests/startup/zynq7000")
set(ZYNQ_LINKER_SCRIPT "${CMAKE_CURRENT_SOURCE_DIR}/linker.ld")

add_executable(charon_pynq_z2_qual
    main.cpp
    platform_pynq.cpp
    qual_app.cpp
    "${ZYNQ_STARTUP_DIR}/startup.s"
    "${ZYNQ_STARTUP_DIR}/system_init.cpp"
    "${ZYNQ_STARTUP_DIR}/board_pynq_z2.cpp"
)

target_include_directories(charon_pynq_z2_qual PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}"
)

target_compile_options(charon_pynq_z2_qual PRIVATE
    -Wall
    -Wextra
    -fno-exceptions
    -fno-rtti
    -fno-unwind-tables
    -ffunction-sections
    -fdata-sections
)

target_link_libraries(charon_pynq_z2_qual PRIVATE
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
    hephaestus::hal
    hephaestus::drivers
)

target_link_options(charon_pynq_z2_qual PRIVATE
    "-T${ZYNQ_LINKER_SCRIPT}"
    -Wl,--gc-sections
    -Wl,-Map=${CMAKE_CURRENT_BINARY_DIR}/charon_pynq_z2_qual.map
    --specs=nosys.specs
    --specs=nano.specs
    -nostartfiles
)

set_target_properties(charon_pynq_z2_qual PROPERTIES
    SUFFIX ".elf"
    LINK_DEPENDS "${ZYNQ_LINKER_SCRIPT}"
)

if(CMAKE_OBJCOPY)
    add_custom_command(TARGET charon_pynq_z2_qual POST_BUILD
        COMMAND ${CMAKE_OBJCOPY} -O binary $<TARGET_FILE:charon_pynq_z2_qual>
            "${CMAKE_CURRENT_BINARY_DIR}/charon_pynq_z2_qual.bin"
        COMMENT "Generating charon_pynq_z2_qual.bin"
    )
endif()

if(CMAKE_SIZE)
    add_custom_command(TARGET charon_pynq_z2_qual POST_BUILD
        COMMAND ${CMAKE_SIZE} -A $<TARGET_FILE:charon_pynq_z2_qual>
        COMMAND ${CMAKE_SIZE} $<TARGET_FILE:charon_pynq_z2_qual>
        COMMENT "Reporting ELF section sizes"
    )
endif()
