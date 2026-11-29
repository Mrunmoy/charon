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

SUITES: dict[str, Path] = {
    "m1": HARNESS_DIR / "run_m1_interop.py",
    "m2": HARNESS_DIR / "run_m2_tcp_reliability.py",
    "m3": HARNESS_DIR / "run_m3_protocols.py",
}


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
        "-v",
        f"{artifacts_dir}:/artifacts",
        image,
        "--suite",
        args.suite,
        "--seed",
        str(args.seed),
        "--artifacts-dir",
        "/artifacts",
    ]
    return subprocess.run(run_cmd).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description="Charon NetLab Unified CLI")
    parser.add_argument(
        "--suite",
        choices=["m1", "m2", "m3", "all"],
        default="all",
        help="NetLab suite to execute (default: all)",
    )
    parser.add_argument(
        "--device-bin",
        default=default_device_bin(),
        help="Path to charon_device executable",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=42,
        help="Deterministic seed passed to fault/workload suites",
    )
    parser.add_argument(
        "--artifacts-dir",
        default=str(REPO_ROOT / "build" / "netlab-artifacts"),
        help="Directory for JSON reports and summary manifest",
    )
    parser.add_argument(
        "--no-unshare",
        action="store_true",
        help="Run directly in current network namespace (for --network=none Docker containers)",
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

    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device binary not found at {device_bin}", file=sys.stderr)
        return 2

    artifacts_dir = Path(args.artifacts_dir).resolve()
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    selected = list(SUITES.keys()) if args.suite == "all" else [args.suite]
    suite_summaries: list[dict[str, Any]] = []
    overall_ok = True
    t_start = time.monotonic()

    for name in selected:
        script = SUITES[name]
        report_path = artifacts_dir / f"netlab_{name}_report.json"
        cmd = [
            sys.executable,
            str(script),
            "--device-bin",
            str(device_bin),
            "--report-out",
            str(report_path),
        ]
        if name == "m2":
            cmd += ["--seed", str(args.seed)]
        if args.no_unshare:
            cmd += ["--in-netns"]

        t0 = time.monotonic()
        rc = subprocess.run(cmd).returncode
        elapsed_s = round(time.monotonic() - t0, 2)
        suite_ok = rc == 0
        if not suite_ok:
            overall_ok = False

        suite_report: dict[str, Any] = {}
        if report_path.exists():
            suite_report = json.loads(report_path.read_text(encoding="utf-8"))
        suite_summaries.append({
            "suite": name,
            "passed": suite_ok,
            "return_code": rc,
            "elapsed_s": elapsed_s,
            "report_file": report_path.name,
            "test_count": len(suite_report.get("tests", [])),
            "skipped_count": sum(1 for t in suite_report.get("tests", []) if t.get("skipped")),
        })

    summary = {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "in_docker": os.environ.get("CHARON_NETLAB_IN_DOCKER") == "1",
        "kernel": platform.release(),
        "arch": platform.machine(),
        "seed": args.seed,
        "device_bin": str(device_bin),
        "elapsed_s": round(time.monotonic() - t_start, 2),
        "passed": overall_ok,
        "suites": suite_summaries,
        "package_manifest": read_manifest(),
    }
    summary_path = artifacts_dir / "summary.json"
    summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print("\n=== Charon NetLab Summary ===")
    for s in suite_summaries:
        st = "PASS" if s["passed"] else "FAIL"
        print(
            f"  [{st}] {s['suite']}: {s['test_count']} tests "
            f"({s['skipped_count']} skipped) in {s['elapsed_s']}s"
        )
    print(f"Summary written to: {summary_path}")
    print(f"Overall: {'PASS' if overall_ok else 'FAIL'}")
    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
