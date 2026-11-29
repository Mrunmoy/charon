# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

add_executable(charon_device
    device/charon_device.cpp
)
target_compile_features(charon_device PRIVATE cxx_std_20)
charon_apply_warnings(charon_device)
charon_apply_embedded_flags(charon_device)
target_link_libraries(charon_device PRIVATE
    charon::arp
    charon::core
    charon::eth
    charon::icmp
    charon::icmpv6
    charon::ipv4
    charon::ipv6
    charon::netif
    charon::pal
    charon::pal::linux
    charon::tcp
    charon::udp
)
