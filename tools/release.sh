#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
#
# Convenience release script for Charon:
#   - Trigger a GitHub Release via GitHub Actions (workflow_dispatch)
#   - Build & package all release archives locally into dist/
#   - Inspect releases and preview the next auto-incremented SemVer tag

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT_DIR}"

usage() {
    cat <<'EOF'
Usage: ./tools/release.sh <command> [options]

Commands:
  trigger [VERSION] [--prerelease] [--no-watch]
      Trigger the GitHub Actions Release workflow on main (auto-bumps patch if VERSION omitted).

  package [VERSION]
      Build and package all release tarballs + SHA256SUMS.txt locally into dist/
      (Linux x86_64, ARM Cortex-M4F, and Linux aarch64 if aarch64-linux-gnu-g++ is installed).

  next-version
      Print the next auto-bumped SemVer tag based on existing git tags.

  list
      List published GitHub Releases.

  -h, --help
      Show this help message.

Examples:
  ./tools/release.sh trigger                  # Auto-bump patch version on GitHub Actions
  ./tools/release.sh trigger v0.1.0           # Publish explicit version v0.1.0
  ./tools/release.sh trigger v0.2.0-rc.1 --prerelease
  ./tools/release.sh package                  # Build release tarballs locally into dist/
EOF
}

resolve_next_version() {
    local latest
    latest="$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -n 1 || true)"
    if [[ -z "${latest}" ]]; then
        echo "v0.1.0"
        return
    fi
    local base="${latest#v}"
    local major minor patch
    IFS='.' read -r major minor patch <<< "${base%%[-+]*}"
    echo "v${major}.${minor}.$((patch + 1))"
}

normalize_tag() {
    local raw="$1"
    [[ "${raw}" == v* ]] || raw="v${raw}"
    if ! [[ "${raw}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]]; then
        echo "Error: invalid SemVer tag '${raw}' (expected e.g. v0.1.0 or v1.0.0-rc.1)" >&2
        exit 1
    fi
    echo "${raw}"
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

cmd_trigger() {
    if ! command -v gh >/dev/null 2>&1; then
        echo "Error: GitHub CLI (gh) is required to trigger releases." >&2
        exit 1
    fi

    local version=""
    local prerelease="false"
    local watch="true"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --prerelease) prerelease="true" ;;
            --no-watch)   watch="false" ;;
            -h|--help)    usage; exit 0 ;;
            -*)
                echo "Unknown option: $1" >&2
                exit 1
                ;;
            *)
                if [[ -n "${version}" ]]; then
                    echo "Unexpected extra argument: $1" >&2
                    exit 1
                fi
                version="$(normalize_tag "$1")"
                ;;
        esac
        shift
    done

    local gh_args=(workflow run release.yml --ref main -f "prerelease=${prerelease}")
    if [[ -n "${version}" ]]; then
        gh_args+=(-f "version=${version}")
        echo "[release] Triggering GitHub Release workflow for ${version} (prerelease=${prerelease})..."
    else
        echo "[release] Triggering GitHub Release workflow with auto-bumped version (prerelease=${prerelease})..."
    fi

    gh "${gh_args[@]}"

    if [[ "${watch}" == "true" ]]; then
        sleep 4
        local run_id
        run_id="$(gh run list --workflow release.yml --event workflow_dispatch --limit 1 --json databaseId -q '.[0].databaseId')"
        echo "[release] Watching workflow run ${run_id}..."
        gh run watch "${run_id}" --exit-status
        echo "[release] Latest releases:"
        gh release list --limit 3
    fi
}

cmd_package() {
    local tag=""
    if [[ $# -ge 1 ]]; then
        tag="$(normalize_tag "$1")"
    else
        tag="$(resolve_next_version)"
    fi

    echo "=== [release] Packaging local release artifacts for ${tag} ==="
    rm -rf dist build/release-pkg
    mkdir -p dist build/release-pkg

    # 1. Host Linux x86_64 (MinSizeRel, no tests, no-alloc verified)
    cmake -S . -B build/release-pkg/x86_64 -G Ninja \
        -DCMAKE_BUILD_TYPE=MinSizeRel \
        -DCHARON_BUILD_TESTS=OFF \
        -DCHARON_BUILD_EXAMPLES=OFF \
        -DCHARON_BUILD_NETLAB=ON \
        -DCHARON_ENABLE_LINUX_ADAPTER=ON
    cmake --build build/release-pkg/x86_64 -j
    cmake --build build/release-pkg/x86_64 --target charon_verify_no_alloc
    cmake --build build/release-pkg/x86_64 --target charon_report_footprint | tee build/release-pkg/footprint-x86_64.md

    # 2. ARM Cortex-M4F (-Os, no-alloc verified)
    run_in_arm_env '
        bash tools/ci/arm_build.sh build/release-pkg/arm-m4 | tee build/release-pkg/footprint-arm-cortex-m4.md
    '

    stage_headers() {
        local dest="$1"
        mkdir -p "${dest}/include"
        while IFS= read -r inc; do
            cp -a "${inc}/." "${dest}/include/"
        done < <(find src -type d -name include | sort)
    }

    local pkg_x86="charon-${tag}-linux-x86_64"
    mkdir -p "dist/${pkg_x86}/lib" "dist/${pkg_x86}/bin"
    find build/release-pkg/x86_64/src -name 'libcharon_*.a' -exec cp {} "dist/${pkg_x86}/lib/" \;
    cp build/release-pkg/x86_64/netlab/charon_device "dist/${pkg_x86}/bin/"
    stage_headers "dist/${pkg_x86}"
    cp LICENSE README.md build/release-pkg/footprint-x86_64.md "dist/${pkg_x86}/"
    tar -C dist -czf "dist/${pkg_x86}.tar.gz" "${pkg_x86}"
    rm -rf "dist/${pkg_x86}"

    local pkg_m4="charon-${tag}-arm-cortex-m4"
    mkdir -p "dist/${pkg_m4}/lib"
    find build/release-pkg/arm-m4/src -name 'libcharon_*.a' -exec cp {} "dist/${pkg_m4}/lib/" \;
    stage_headers "dist/${pkg_m4}"
    cp LICENSE README.md build/release-pkg/footprint-arm-cortex-m4.md "dist/${pkg_m4}/"
    tar -C dist -czf "dist/${pkg_m4}.tar.gz" "${pkg_m4}"
    rm -rf "dist/${pkg_m4}"

    # 3. Optional Linux aarch64 (Raspberry Pi) bundle when cross-compiler is installed
    if command -v aarch64-linux-gnu-g++ >/dev/null 2>&1; then
        cmake -S . -B build/release-pkg/aarch64 -G Ninja \
            -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/aarch64-linux-gnu.cmake \
            -DCMAKE_BUILD_TYPE=Release \
            -DCHARON_BUILD_TESTS=OFF \
            -DCHARON_BUILD_EXAMPLES=OFF \
            -DCHARON_BUILD_BENCHMARKS=OFF \
            -DCHARON_BUILD_NETLAB=ON \
            -DCHARON_ENABLE_LINUX_ADAPTER=ON \
            -DCHARON_IPV4_REASSEMBLY_MAX_SIZE=4096U
        cmake --build build/release-pkg/aarch64 --target charon_device -j
        local pkg_a64="charon-${tag}-linux-aarch64"
        mkdir -p "dist/${pkg_a64}/lib" "dist/${pkg_a64}/bin"
        find build/release-pkg/aarch64/src -name 'libcharon_*.a' -exec cp {} "dist/${pkg_a64}/lib/" \;
        cp build/release-pkg/aarch64/netlab/charon_device "dist/${pkg_a64}/bin/"
        stage_headers "dist/${pkg_a64}"
        cp LICENSE README.md "dist/${pkg_a64}/"
        tar -C dist -czf "dist/${pkg_a64}.tar.gz" "${pkg_a64}"
        rm -rf "dist/${pkg_a64}"
    else
        echo "[release] Note: aarch64-linux-gnu-g++ not found locally; skipping linux-aarch64 tarball."
    fi

    (cd dist && sha256sum *.tar.gz > SHA256SUMS.txt)
    echo ""
    echo "=== [release] Packaged artifacts in dist/ ==="
    ls -lh dist/
    cat dist/SHA256SUMS.txt
}

CMD="${1:-}"
if [[ -z "${CMD}" ]]; then
    usage
    exit 0
fi
shift

case "${CMD}" in
    trigger)      cmd_trigger "$@" ;;
    package)      cmd_package "$@" ;;
    next-version) resolve_next_version ;;
    list)         gh release list ;;
    -h|--help)    usage ;;
    *)
        echo "Unknown command: ${CMD}" >&2
        usage >&2
        exit 1
        ;;
esac
