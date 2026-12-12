#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Install charon to a temporary prefix and configure, build, and run the
# out-of-tree standalone package consumer test using find_package(charon REQUIRED).

set -euo pipefail

BUILD_ROOT="${1:-build/package-verify}"
rm -rf "${BUILD_ROOT}"
mkdir -p "${BUILD_ROOT}"
BUILD_ROOT="$(cd "${BUILD_ROOT}" && pwd)"

CHARON_BUILD_DIR="${BUILD_ROOT}/charon-build"
INSTALL_PREFIX="${BUILD_ROOT}/install-prefix"
CONSUMER_BUILD_DIR="${BUILD_ROOT}/consumer-build"

cmake -S . -B "${CHARON_BUILD_DIR}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCHARON_BUILD_TESTS=OFF \
    -DCHARON_BUILD_EXAMPLES=OFF \
    -DCHARON_BUILD_BENCHMARKS=OFF \
    -DCHARON_BUILD_NETLAB=OFF \
    -DCHARON_INSTALL=ON

cmake --build "${CHARON_BUILD_DIR}"
cmake --install "${CHARON_BUILD_DIR}" --prefix "${INSTALL_PREFIX}"

cmake -S tests/package_consumer -B "${CONSUMER_BUILD_DIR}" -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="${INSTALL_PREFIX}"

cmake --build "${CONSUMER_BUILD_DIR}"
"${CONSUMER_BUILD_DIR}/charon_package_consumer"
