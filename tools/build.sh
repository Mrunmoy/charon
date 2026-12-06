#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Convenience build, test, format, and verification runner for Charon.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

usage() {
    cat <<'EOF'
Usage: ./tools/build.sh [command]

Commands:
  all (default)   Run host-debug, host-sanitizers, MinSizeRel no-alloc, and ARM Cortex-M4F builds
  debug           Configure, build, and test host-debug preset
  sanitizers      Configure, build, and test host-sanitizers preset (ASan + UBSan)
  release         Build MinSizeRel (-DCHARON_BUILD_TESTS=OFF), verify no-alloc, report footprint
  arm             Cross-compile ARM Cortex-M4F (-Os), verify no-alloc, report footprint
  arm64           Cross-compile Linux aarch64 (Raspberry Pi) charon_device (requires aarch64-linux-gnu-g++)
  netlab          Run NetLab M1, M2, and M5 (20-device scale) suites against host-debug charon_device
  format          Verify clang-format and static hygiene (no relative includes)
  format-fix      Format all project C++ sources in place with clang-format
  clean           Remove build/ and dist/ directories
  -h, --help      Show this help message
EOF
}

run_in_arm_env() {
    if command -v arm-none-eabi-g++ >/dev/null 2>&1; then
        bash -euo pipefail -c "$1"
    elif command -v nix >/dev/null 2>&1; then
        nix develop .#arm --command bash -euo pipefail -c "$1"
    else
        echo "Error: arm-none-eabi-g++ not found and nix is unavailable." >&2
        exit 1
    fi
}

collect_cpp_files() {
    local dirs=("src")
    for d in examples fuzz benchmarks netlab tests; do
        [[ -d "$d" ]] && dirs+=("$d")
    done
    find "${dirs[@]}" -type f \( -name "*.hpp" -o -name "*.cpp" \) | sort
}

cmd_format() {
    echo "=== [build] Checking clang-format and static hygiene ==="
    if command -v clang-format >/dev/null 2>&1; then
        collect_cpp_files | xargs clang-format --dry-run --Werror
    elif command -v nix >/dev/null 2>&1; then
        nix develop --command bash -euo pipefail -c '
            DIRS="src"
            for d in examples fuzz benchmarks netlab tests; do [ -d "$d" ] && DIRS="$DIRS $d"; done
            find $DIRS -type f \( -name "*.hpp" -o -name "*.cpp" \) -exec clang-format --dry-run --Werror {} +
        '
    else
        echo "Error: clang-format not found and nix is unavailable." >&2
        exit 1
    fi
    local dirs=("src/")
    for d in examples fuzz benchmarks netlab tests; do
        [[ -d "$d" ]] && dirs+=("${d}/")
    done
    ! grep -rn '#include.*\.\.' "${dirs[@]}"
    echo "[build] Static hygiene passed."
}

cmd_format_fix() {
    echo "=== [build] Formatting C++ sources in place ==="
    if command -v clang-format >/dev/null 2>&1; then
        collect_cpp_files | xargs clang-format -i
    elif command -v nix >/dev/null 2>&1; then
        nix develop --command bash -euo pipefail -c '
            DIRS="src"
            for d in examples fuzz benchmarks netlab tests; do [ -d "$d" ] && DIRS="$DIRS $d"; done
            find $DIRS -type f \( -name "*.hpp" -o -name "*.cpp" \) -exec clang-format -i {} +
        '
    else
        echo "Error: clang-format not found and nix is unavailable." >&2
        exit 1
    fi
    echo "[build] Formatting complete."
}

cmd_debug() {
    echo "=== [build] host-debug ==="
    cmake --preset host-debug
    cmake --build --preset host-debug -j
    ctest --preset host-debug --output-on-failure
}

cmd_sanitizers() {
    echo "=== [build] host-sanitizers (ASan + UBSan) ==="
    cmake --preset host-sanitizers
    cmake --build --preset host-sanitizers -j
    ctest --preset host-sanitizers --output-on-failure
}

cmd_release() {
    echo "=== [build] MinSizeRel (no tests) + no-alloc + footprint ==="
    cmake -S . -B build/no-tests -G Ninja -DCMAKE_BUILD_TYPE=MinSizeRel -DCHARON_BUILD_TESTS=OFF
    cmake --build build/no-tests -j
    cmake --build build/no-tests --target charon_verify_no_alloc charon_report_footprint
}

cmd_arm() {
    echo "=== [build] ARM Cortex-M4F (-Os) + no-alloc + footprint ==="
    run_in_arm_env 'bash tools/ci/arm_build.sh build/arm-m4'
}

cmd_arm64() {
    echo "=== [build] Linux aarch64 (Raspberry Pi) charon_device ==="
    if ! command -v aarch64-linux-gnu-g++ >/dev/null 2>&1; then
        echo "Error: aarch64-linux-gnu-g++ not found (install g++-aarch64-linux-gnu)." >&2
        exit 1
    fi
    cmake -S . -B build/rpi-arm64 -G Ninja \
        -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/aarch64-linux-gnu.cmake \
        -DCMAKE_BUILD_TYPE=Release \
        -DCHARON_BUILD_TESTS=OFF \
        -DCHARON_BUILD_EXAMPLES=OFF \
        -DCHARON_BUILD_BENCHMARKS=OFF \
        -DCHARON_BUILD_NETLAB=ON \
        -DCHARON_ENABLE_LINUX_ADAPTER=ON \
        -DCHARON_IPV4_REASSEMBLY_MAX_SIZE=4096U
    cmake --build build/rpi-arm64 --target charon_device -j
}

cmd_netlab() {
    echo "=== [build] NetLab M1, M2, and M5 (20-device scale) ==="
    if [[ ! -x build/host-debug/netlab/charon_device ]]; then
        cmake --preset host-debug
        cmake --build --preset host-debug --target charon_device -j
    fi
    python3 netlab/run.py --suite m1 --device-bin build/host-debug/netlab/charon_device
    python3 netlab/run.py --suite m2 --device-bin build/host-debug/netlab/charon_device
    python3 netlab/run.py --suite scale --devices 20 --device-bin build/host-debug/netlab/charon_device
}

cmd_clean() {
    echo "=== [build] Cleaning build/ and dist/ ==="
    rm -rf build dist
}

CMD="${1:-all}"
case "${CMD}" in
    all|ci)
        cmd_debug
        cmd_sanitizers
        cmd_release
        cmd_arm
        ;;
    debug)      cmd_debug ;;
    sanitizers) cmd_sanitizers ;;
    release)    cmd_release ;;
    arm)        cmd_arm ;;
    arm64)      cmd_arm64 ;;
    netlab)     cmd_netlab ;;
    format)     cmd_format ;;
    format-fix) cmd_format_fix ;;
    clean)      cmd_clean ;;
    -h|--help)  usage ;;
    *)
        echo "Unknown command: ${CMD}" >&2
        usage >&2
        exit 1
        ;;
esac
