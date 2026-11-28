#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Configure, cross-compile, and verify charon for ARM Cortex-M4F.

set -euo pipefail

BUILD_DIR="${1:-build/arm-m4}"

cmake -S . -B "${BUILD_DIR}" -G Ninja \
    -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/arm-cortex-m4.cmake \
    -DCMAKE_BUILD_TYPE=MinSizeRel \
    -DCHARON_BUILD_EXAMPLES=OFF

cmake --build "${BUILD_DIR}"
cmake --build "${BUILD_DIR}" --target charon_verify_no_alloc
cmake --build "${BUILD_DIR}" --target charon_report_footprint
