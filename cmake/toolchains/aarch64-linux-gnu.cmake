# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# CMake toolchain file for cross-compiling Charon and NetLab devices for
# 64-bit ARM Linux targets (e.g., Raspberry Pi 4/5 running Raspberry Pi OS 64-bit).

set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)

set(CMAKE_C_COMPILER aarch64-linux-gnu-gcc)
set(CMAKE_CXX_COMPILER aarch64-linux-gnu-g++)
set(CMAKE_AR aarch64-linux-gnu-ar)
set(CMAKE_RANLIB aarch64-linux-gnu-ranlib)
set(CMAKE_NM aarch64-linux-gnu-nm)
set(CMAKE_SIZE aarch64-linux-gnu-size)

set(CHARON_AARCH64_SYSROOT "" CACHE PATH "Optional target sysroot for aarch64-linux-gnu cross builds")
if(CHARON_AARCH64_SYSROOT)
    set(CMAKE_SYSROOT "${CHARON_AARCH64_SYSROOT}")
    set(CMAKE_FIND_ROOT_PATH "${CHARON_AARCH64_SYSROOT}")
    set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
    set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
    set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
    set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
else()
    set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
    set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY BOTH)
    set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE BOTH)
    set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE BOTH)
endif()
