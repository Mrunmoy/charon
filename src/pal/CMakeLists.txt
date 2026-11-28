# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

charon_add_module(charon_pal
    ALIAS charon::pal
    INTERFACE
    PUBLIC_DEPS charon::core
)

if(CHARON_ENABLE_LINUX_ADAPTER AND CMAKE_SYSTEM_NAME STREQUAL "Linux")
    charon_add_module(charon_pal_linux
        ALIAS charon::pal::linux
        SOURCES linux_platform.cpp
        PUBLIC_DEPS charon::pal
    )
endif()

charon_add_tests(pal)
