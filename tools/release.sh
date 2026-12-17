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

  package [VERSION] [--require-aarch64]
      Build and package all release tarballs + SHA256SUMS.txt into dist/
      (Linux x86_64, ARM Cortex-M4F, and Linux aarch64).

  next-version
      Print the next auto-bumped stable SemVer tag based on existing git tags.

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

resolve_cmake_version() {
    awk '/^project\(charon/{f=1} f && /VERSION[[:space:]]+[0-9]+\.[0-9]+\.[0-9]+/{print $2; exit}' CMakeLists.txt
}

resolve_next_version() {
    local cmake_ver
    cmake_ver="$(resolve_cmake_version || true)"
    if [[ -n "${cmake_ver}" ]] && ! git rev-parse -q --verify "refs/tags/v${cmake_ver}" >/dev/null 2>&1; then
        echo "v${cmake_ver}"
        return
    fi

    local latest
    # Filter to stable vX.Y.Z tags only so prereleases (e.g. v0.2.0-rc.1) never cause a skip.
    latest="$(git tag --list 'v*' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -n 1 || true)"
    if [[ -z "${latest}" ]]; then
        echo "v0.1.0"
        return
    fi
    local base="${latest#v}"
    local major minor patch
    IFS='.' read -r major minor patch <<< "${base}"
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

    local dispatch_ts
    dispatch_ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    local gh_args=(workflow run release.yml --ref main -f "prerelease=${prerelease}")
    if [[ -n "${version}" ]]; then
        gh_args+=(-f "version=${version}")
        echo "[release] Triggering GitHub Release workflow for ${version} (prerelease=${prerelease})..."
    else
        echo "[release] Triggering GitHub Release workflow with auto-bumped version (prerelease=${prerelease})..."
    fi

    gh "${gh_args[@]}"

    if [[ "${watch}" == "true" ]]; then
        local run_id=""
        for _ in $(seq 1 15); do
            sleep 2
            run_id="$(gh run list --workflow release.yml --event workflow_dispatch --limit 5 \
                --json databaseId,createdAt \
                -q "[.[] | select(.createdAt >= \"${dispatch_ts}\")][0].databaseId // empty")"
            if [[ -n "${run_id}" ]]; then
                break
            fi
        done
        if [[ -z "${run_id}" ]]; then
            echo "Error: timed out waiting for dispatched release.yml workflow run to appear." >&2
            exit 1
        fi
        echo "[release] Watching workflow run ${run_id}..."
        gh run watch "${run_id}" --exit-status
        echo "[release] Latest releases:"
        gh release list --limit 3
    fi
}

cmd_package() {
    local tag=""
    local require_aarch64="false"

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --require-aarch64) require_aarch64="true" ;;
            -h|--help)         usage; exit 0 ;;
            -*)
                echo "Unknown option: $1" >&2
                exit 1
                ;;
            *)
                if [[ -n "${tag}" ]]; then
                    echo "Unexpected extra argument: $1" >&2
                    exit 1
                fi
                tag="$(normalize_tag "$1")"
                ;;
        esac
        shift
    done

    if [[ -z "${tag}" ]]; then
        tag="$(resolve_next_version)"
    fi

    echo "=== [release] Packaging release artifacts for ${tag} ==="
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
    mapfile -t x86_archives < <(find build/release-pkg/x86_64/src -name 'libcharon_*.a' | sort)
    python3 tools/report_footprint.py --arch x86_64 "${x86_archives[@]}" \
        > build/release-pkg/footprint-x86_64.md

    # 2. ARM Cortex-M4F (-Os, no-alloc verified)
    run_in_arm_env '
        bash tools/ci/arm_build.sh build/release-pkg/arm-m4
        mapfile -t arm_archives < <(find build/release-pkg/arm-m4/src -name "libcharon_*.a" | sort)
        python3 tools/report_footprint.py --size arm-none-eabi-size --arch arm "${arm_archives[@]}" \
            > build/release-pkg/footprint-arm-cortex-m4.md
    '

    stage_headers() {
        local dest="$1"
        mkdir -p "${dest}/include"
        while IFS= read -r inc; do
            cp -a "${inc}/." "${dest}/include/"
        done < <(find src -type d -name include | sort)
    }

    local pkg_x86="charon-${tag}-linux-x86_64"
    mkdir -p "dist/${pkg_x86}/bin"
    cmake --install build/release-pkg/x86_64 --prefix "${ROOT_DIR}/dist/${pkg_x86}"
    cp build/release-pkg/x86_64/netlab/charon_device "dist/${pkg_x86}/bin/"
    cp LICENSE README.md build/release-pkg/footprint-x86_64.md "dist/${pkg_x86}/"
    tar -C dist -czf "dist/${pkg_x86}.tar.gz" "${pkg_x86}"
    rm -rf "dist/${pkg_x86}"

    local pkg_m4="charon-${tag}-arm-cortex-m4"
    mkdir -p "dist/${pkg_m4}"
    cmake --install build/release-pkg/arm-m4 --prefix "${ROOT_DIR}/dist/${pkg_m4}"
    cp LICENSE README.md build/release-pkg/footprint-arm-cortex-m4.md "dist/${pkg_m4}/"
    tar -C dist -czf "dist/${pkg_m4}.tar.gz" "${pkg_m4}"
    rm -rf "dist/${pkg_m4}"

    # 3. Linux aarch64 (Raspberry Pi) bundle — mandatory in CI (--require-aarch64)
    if command -v aarch64-linux-gnu-g++ >/dev/null 2>&1; then
        cmake --preset rpi-arm64-release -B build/release-pkg/aarch64
        cmake --build build/release-pkg/aarch64 -j
        local pkg_a64="charon-${tag}-linux-aarch64"
        mkdir -p "dist/${pkg_a64}/bin"
        cmake --install build/release-pkg/aarch64 --prefix "${ROOT_DIR}/dist/${pkg_a64}"
        cp build/release-pkg/aarch64/netlab/charon_device "dist/${pkg_a64}/bin/"
        cp LICENSE README.md "dist/${pkg_a64}/"
        tar -C dist -czf "dist/${pkg_a64}.tar.gz" "${pkg_a64}"
        rm -rf "dist/${pkg_a64}"
    elif [[ "${require_aarch64}" == "true" ]]; then
        echo "Error: aarch64-linux-gnu-g++ is required when --require-aarch64 is set." >&2
        exit 1
    else
        echo "[release] Note: aarch64-linux-gnu-g++ not found locally; skipping linux-aarch64 tarball."
    fi

    python3 - "${tag}" "${ROOT_DIR}" <<'PYEOF'
import hashlib, json, os, platform, subprocess, sys
from datetime import datetime, timezone

tag, root = sys.argv[1], sys.argv[2]
dist_dir = os.path.join(root, "dist")
commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
cmake_ver = subprocess.check_output(
    ["awk", "/^project\\(charon/{f=1} f && /VERSION[[:space:]]+[0-9]+\\.[0-9]+\\.[0-9]+/{print $2; exit}", "CMakeLists.txt"],
    cwd=root, text=True
).strip()

artifacts = {}
for fname in sorted(os.listdir(dist_dir)):
    if fname.endswith(".tar.gz"):
        fpath = os.path.join(dist_dir, fname)
        h = hashlib.sha256(open(fpath, "rb").read()).hexdigest()
        artifacts[fname] = {"sha256": h, "size_bytes": os.path.getsize(fpath)}

prov = {
    "schema_version": 1,
    "project": "charon",
    "release_tag": tag,
    "cmake_version": cmake_ver,
    "git_commit": commit,
    "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "builder_os": platform.platform(),
    "builder_arch": platform.machine(),
    "optional_dependencies": {
        "mbedtls": {
            "version": "3.6.8",
            "git_tag": "v3.6.8",
            "git_commit": "82e69999f91126589a28b70dd75b69fbcabe2711",
            "tarball_url": "https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2",
            "tarball_sha256": "bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b",
            "license": "Apache-2.0 OR GPL-2.0-or-later",
        }
    },
    "artifacts": artifacts,
}
with open(os.path.join(dist_dir, "PROVENANCE.json"), "w", encoding="utf-8") as f:
    json.dump(prov, f, indent=2)
    f.write("\n")
PYEOF

    (cd dist && sha256sum *.tar.gz PROVENANCE.json > SHA256SUMS.txt)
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
