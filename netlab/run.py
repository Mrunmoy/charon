#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Unified Charon NetLab runner CLI.

Executes one or more isolated NetLab suites (M1 Linux kernel interop, M2 TCP
reliability + tc/netem fault injection, M3 dual-stack IPv6 + full protocol
interop) either directly on Linux (via rootless `unshare -Unr`), inside an
isolated `--network=none` Docker container (`--no-unshare`), or by launching
the reproducible `charon-netlab` Docker image (`--docker`).
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

NETLAB_DIR = Path(__file__).resolve().parent
REPO_ROOT = NETLAB_DIR.parent
HARNESS_DIR = NETLAB_DIR / "harness"
if str(NETLAB_DIR) not in sys.path:
    sys.path.insert(0, str(NETLAB_DIR))

from report.generate_report import generate_reports  # noqa: E402

SUITES: dict[str, Path] = {
    "m1": HARNESS_DIR / "run_m1_interop.py",
    "m2": HARNESS_DIR / "run_m2_tcp_reliability.py",
    "m3": HARNESS_DIR / "run_m3_protocols.py",
    "scale": HARNESS_DIR / "run_m5_scale.py",
    "compare": HARNESS_DIR / "run_m6_compare.py",
    "soak": HARNESS_DIR / "run_m7_soak.py",
}

ALL_SUITES: list[str] = ["m1", "m2", "m3", "scale"]


def default_device_bin() -> str:
    docker_bin = Path("/opt/charon-netlab/bin/charon_device")
    if docker_bin.exists():
        return str(docker_bin)
    for candidate in [
        REPO_ROOT / "build" / "host-tls" / "netlab" / "charon_device",
        REPO_ROOT / "build" / "host-debug" / "netlab" / "charon_device",
    ]:
        if candidate.exists():
            return str(candidate)
    return str(REPO_ROOT / "build" / "host-debug" / "netlab" / "charon_device")


def default_lwip_bin() -> str:
    docker_bin = Path("/opt/charon-netlab/bin/lwip_device")
    if docker_bin.exists():
        return str(docker_bin)
    for candidate in [
        REPO_ROOT / "build" / "host-tls" / "netlab" / "lwip_device",
        REPO_ROOT / "build" / "bench" / "netlab" / "lwip_device",
        REPO_ROOT / "build" / "host-debug" / "netlab" / "lwip_device",
    ]:
        if candidate.exists():
            return str(candidate)
    return str(REPO_ROOT / "build" / "host-tls" / "netlab" / "lwip_device")


def read_manifest() -> dict[str, str]:
    manifest = Path("/opt/charon-netlab/manifest.txt")
    if not manifest.exists():
        return {}
    pkgs: dict[str, str] = {}
    for line in manifest.read_text(encoding="utf-8").splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            pkgs[k.strip()] = v.strip()
    return pkgs


def chown_artifacts_if_requested(paths: list[Path]) -> None:
    """Restore host UID/GID ownership on written artifacts when invoked from Docker."""
    uid_s = os.environ.get("CHARON_HOST_UID", "")
    gid_s = os.environ.get("CHARON_HOST_GID", "")
    if not (uid_s.isdigit() and gid_s.isdigit()):
        return
    uid, gid = int(uid_s), int(gid_s)
    for p in paths:
        if p.exists():
            try:
                os.chown(p, uid, gid)
            except OSError:
                pass


def run_in_docker(args: argparse.Namespace) -> int:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        print("ERROR: docker is not installed or not in PATH", file=sys.stderr)
        return 2

    image = args.docker_image
    if args.docker_build:
        build_cmd = [
            docker_bin,
            "build",
            "-f",
            str(NETLAB_DIR / "docker" / "Dockerfile"),
            "-t",
            image,
            str(REPO_ROOT),
        ]
        print(f"Building Docker image '{image}'...")
        rc = subprocess.run(build_cmd).returncode
        if rc != 0:
            return rc

    artifacts_dir = Path(args.artifacts_dir).resolve()
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    run_cmd = [
        docker_bin,
        "run",
        "--rm",
        "--network=none",
        "--cap-add=NET_ADMIN",
        "--cap-add=NET_RAW",
        "--device=/dev/net/tun",
        "-e",
        f"CHARON_HOST_UID={os.getuid()}",
        "-e",
        f"CHARON_HOST_GID={os.getgid()}",
        "-v",
        f"{artifacts_dir}:/artifacts",
        image,
        "--suite",
        args.suite,
        "--seed",
        str(args.seed),
        "--devices",
        str(args.devices),
        "--duration",
        args.duration,
        "--artifacts-dir",
        "/artifacts",
    ]
    return subprocess.run(run_cmd).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Charon NetLab Unified CLI")
    parser.add_argument(
        "--suite",
        choices=["m1", "m2", "m3", "scale", "compare", "soak", "all"],
        default="all",
        help="NetLab suite to execute; 'all' runs m1, m2, m3, and scale (default: all)",
    )
    parser.add_argument(
        "--device-bin",
        default=default_device_bin(),
        help="Path to charon_device executable",
    )
    parser.add_argument(
        "--lwip-bin",
        default=default_lwip_bin(),
        help="Path to lwip_device executable (used by --suite compare)",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic seed passed to suites that accept --seed (m2, scale, compare, soak)",
    )
    parser.add_argument(
        "--devices",
        type=int,
        default=20,
        help="Device population size for scale/soak suites (default: 20)",
    )
    parser.add_argument(
        "--duration",
        default="15s",
        help="Soak duration for --suite soak (e.g. 15s, 5m, 1h, 24h, or 0; default: 15s)",
    )
    parser.add_argument(
        "--artifacts-dir",
        default=str(REPO_ROOT / "build" / "netlab-artifacts"),
        help="Directory for JSON reports, summary manifest, and HTML report",
    )
    parser.add_argument(
        "--no-unshare",
        action="store_true",
        help="Run directly in current network namespace (requires CHARON_NETLAB_IN_DOCKER=1 or override)",
    )
    parser.add_argument(
        "--i-know-this-is-an-isolated-netns",
        action="store_true",
        help="Explicitly allow --no-unshare outside Docker",
    )
    parser.add_argument(
        "--docker",
        action="store_true",
        help="Execute inside the isolated charon-netlab Docker container (--network=none)",
    )
    parser.add_argument(
        "--docker-build",
        action="store_true",
        help="Rebuild the charon-netlab Docker image before running (implies --docker)",
    )
    parser.add_argument(
        "--docker-image",
        default="charon-netlab:latest",
        help="Docker image tag to build/run (default: charon-netlab:latest)",
    )
    args = parser.parse_args()

    if args.docker or args.docker_build:
        return run_in_docker(args)

    if args.no_unshare and os.environ.get("CHARON_NETLAB_IN_DOCKER") != "1":
        if not args.i_know_this_is_an_isolated_netns:
            print(
                "ERROR: --no-unshare mutates network interfaces in the current namespace and is "
                "blocked outside Docker unless --i-know-this-is-an-isolated-netns is passed.",
                file=sys.stderr,
            )
            return 2

    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device binary not found at {device_bin}", file=sys.stderr)
        return 2

    selected = list(ALL_SUITES) if args.suite == "all" else [args.suite]
    lwip_bin = Path(args.lwip_bin).resolve()
    if "compare" in selected and not lwip_bin.exists():
        print(f"ERROR: lwip_device binary not found at {lwip_bin}", file=sys.stderr)
        return 2

    artifacts_dir = Path(args.artifacts_dir).resolve()
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    suite_summaries: list[dict[str, Any]] = []
    written_files: list[Path] = []
    overall_ok = True
    t_start = time.monotonic()

    for name in selected:
        script = SUITES[name]
        report_path = artifacts_dir / f"netlab_{name}_report.json"
        # Remove any stale report from an earlier run before invoking the harness.
        report_path.unlink(missing_ok=True)

        cmd = [
            sys.executable,
            str(script),
            "--device-bin",
            str(device_bin),
            "--report-out",
            str(report_path),
        ]
        suite_seed: int | None = None
        if name in ("m2", "scale", "compare", "soak"):
            suite_seed = args.seed
            cmd += ["--seed", str(args.seed)]
        if name in ("scale", "soak"):
            cmd += ["--devices", str(args.devices)]
        if name == "soak":
            cmd += ["--duration", args.duration]
        if name == "compare":
            cmd += ["--lwip-bin", str(lwip_bin)]
        if args.no_unshare:
            cmd += ["--in-netns"]

        t0 = time.monotonic()
        rc = subprocess.run(cmd).returncode
        elapsed_s = round(time.monotonic() - t0, 2)
        suite_ok = rc == 0

        entry: dict[str, Any] = {
            "suite": name,
            "passed": suite_ok,
            "return_code": rc,
            "elapsed_s": elapsed_s,
            "report_file": report_path.name,
        }
        if suite_seed is not None:
            entry["seed"] = suite_seed

        if not report_path.exists():
            entry["report_missing"] = True
            entry["test_count"] = 0
            entry["skipped_count"] = 0
            suite_ok = False
        else:
            written_files.append(report_path)
            try:
                suite_report = json.loads(report_path.read_text(encoding="utf-8"))
                tests = suite_report.get("tests", [])
                entry["test_count"] = len(tests)
                entry["skipped_count"] = sum(1 for t in tests if t.get("skipped"))
            except (json.JSONDecodeError, OSError) as exc:
                entry["report_error"] = str(exc)
                entry["test_count"] = 0
                entry["skipped_count"] = 0
                suite_ok = False

        entry["passed"] = suite_ok
        if not suite_ok:
            overall_ok = False
        suite_summaries.append(entry)

    summary = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "in_docker": os.environ.get("CHARON_NETLAB_IN_DOCKER") == "1",
        "kernel": platform.release(),
        "arch": platform.machine(),
        "device_bin": str(device_bin),
        "elapsed_s": round(time.monotonic() - t_start, 2),
        "passed": overall_ok,
        "suites": suite_summaries,
        "package_manifest": read_manifest(),
    }
    summary_path = artifacts_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    written_files.append(summary_path)

    html_path: Path | None = None
    try:
        html_path, consolidated_path = generate_reports(artifacts_dir, repo_root=REPO_ROOT)
        written_files.extend([html_path, consolidated_path])
    except Exception as exc:  # noqa: BLE001
        print(f"WARNING: failed to generate HTML/consolidated report: {exc}", file=sys.stderr)
    chown_artifacts_if_requested(written_files)

    print("\n=== Charon NetLab Summary ===")
    for s in suite_summaries:
        st = "PASS" if s["passed"] else "FAIL"
        extra = ""
        if s.get("report_missing"):
            extra = " [report_missing]"
        elif "report_error" in s:
            extra = f" [report_error: {s['report_error']}]"
        print(
            f"  [{st}] {s['suite']}: {s['test_count']} tests "
            f"({s['skipped_count']} skipped) in {s['elapsed_s']}s{extra}"
        )
    print(f"Summary written to: {summary_path}")
    if html_path is not None:
        print(f"HTML report written to: {html_path}")
    print(f"Overall: {'PASS' if overall_ok else 'FAIL'}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
