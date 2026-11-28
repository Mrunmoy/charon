# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

add_library(charon_tls INTERFACE)
add_library(charon::tls ALIAS charon_tls)
target_include_directories(charon_tls
    INTERFACE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
)
target_link_libraries(charon_tls
    INTERFACE
        charon::core
)

charon_add_tests(tls)
