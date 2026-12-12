# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Physical NUCLEO-F746ZG (STM32F746ZG) Zephyr RTOS qualification firmware for Charon.

cmake_minimum_required(VERSION 3.20)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(charon_stm32f746_zephyr_qual LANGUAGES C CXX)

get_filename_component(CHARON_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
get_filename_component(F746_DIR "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)

target_compile_definitions(app PRIVATE
    CHARON_IPV4_REASSEMBLY_MAX_SIZE=4096U
    CHARON_TCP_MAX_CONNECTIONS=16U
    CHARON_TCP_TX_BUFFER_SIZE=2048U
    CHARON_TCP_RX_WINDOW_SIZE=4096U
)

target_include_directories(app PRIVATE
    "${F746_DIR}"
    "${CHARON_ROOT}/src/core/include"
    "${CHARON_ROOT}/src/pal/include"
    "${CHARON_ROOT}/src/netif/include"
    "${CHARON_ROOT}/src/eth/include"
    "${CHARON_ROOT}/src/arp/include"
    "${CHARON_ROOT}/src/ipv4/include"
    "${CHARON_ROOT}/src/icmp/include"
    "${CHARON_ROOT}/src/ipv6/include"
    "${CHARON_ROOT}/src/icmpv6/include"
    "${CHARON_ROOT}/src/udp/include"
    "${CHARON_ROOT}/src/tcp/include"
    "${CHARON_ROOT}/src/dhcp/include"
)

target_sources(app PRIVATE
    src/main.cpp
    "${F746_DIR}/stm32f7_eth_driver.cpp"
    "${CHARON_ROOT}/src/core/checksum.cpp"
    "${CHARON_ROOT}/src/core/packet_buffer.cpp"
    "${CHARON_ROOT}/src/netif/network_interface.cpp"
    "${CHARON_ROOT}/src/eth/ethernet_layer.cpp"
    "${CHARON_ROOT}/src/arp/arp_layer.cpp"
    "${CHARON_ROOT}/src/ipv4/ipv4_layer.cpp"
    "${CHARON_ROOT}/src/ipv4/reassembly.cpp"
    "${CHARON_ROOT}/src/icmp/packet.cpp"
    "${CHARON_ROOT}/src/icmp/icmp_layer.cpp"
    "${CHARON_ROOT}/src/ipv6/header.cpp"
    "${CHARON_ROOT}/src/ipv6/ipv6_layer.cpp"
    "${CHARON_ROOT}/src/icmpv6/message.cpp"
    "${CHARON_ROOT}/src/icmpv6/icmpv6_layer.cpp"
    "${CHARON_ROOT}/src/udp/header.cpp"
    "${CHARON_ROOT}/src/udp/udp_layer.cpp"
    "${CHARON_ROOT}/src/udp/udp6_layer.cpp"
    "${CHARON_ROOT}/src/tcp/header.cpp"
    "${CHARON_ROOT}/src/tcp/rtt.cpp"
    "${CHARON_ROOT}/src/tcp/congestion.cpp"
    "${CHARON_ROOT}/src/tcp/tcp_layer.cpp"
    "${CHARON_ROOT}/src/tcp/tcp6_layer.cpp"
    "${CHARON_ROOT}/src/dhcp/message.cpp"
    "${CHARON_ROOT}/src/dhcp/dhcp_client.cpp"
)
