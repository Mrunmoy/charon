# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

add_executable(charon_linux_tap_ping main.cpp)
target_compile_features(charon_linux_tap_ping PRIVATE cxx_std_20)
charon_apply_warnings(charon_linux_tap_ping)
charon_apply_embedded_flags(charon_linux_tap_ping)
target_link_libraries(charon_linux_tap_ping PRIVATE
    charon::icmp
    charon::pal::linux
)
