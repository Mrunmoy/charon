# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

set(_pal_test_deps charon::pal)
if(TARGET charon::pal::linux)
    list(APPEND _pal_test_deps charon::pal::linux)
endif()

charon_add_test_executable(test_pal
    SOURCES
        test_pal.cpp
    DEPS
        ${_pal_test_deps}
)

charon_add_test_executable(test_msos_adapter
    SOURCES
        test_msos_adapter.cpp
    DEPS
        charon::core
        charon::pal
)
