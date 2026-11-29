#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

"""Charon NetLab Milestone 1: Independent Linux Kernel Interoperability Harness.

Runs completely isolated inside a rootless Linux user + network namespace
(`unshare -Unr`) with zero physical network access and zero sudo required.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any


LINUX_IP = "10.77.0.1"
CHARON_IP = "10.77.0.2"
CHARON_MAC = "02:43:48:00:00:01"
UDP_ECHO_PORT = 7000
TCP_ECHO_PORT = 7001
LINUX_TCP_SERVER_PORT = 7002


def deterministic_bytes(seed: int, length: int) -> bytes:
    """Generate deterministic pseudo-random bytes for payload integrity checks."""
    out = bytearray(length)
    x = seed & 0xFFFFFFFF
    for i in range(length):
        x = (x ^ ((i * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
        x ^= (x >> 16)
        x = (x * 0x7FEB352D) & 0xFFFFFFFF
        x ^= (x >> 15)
        out[i] = x & 0xFF
    return bytes(out)


def wait_for_file(path: Path, timeout_s: float = 5.0) -> bool:
    """Poll out-of-band readiness marker written by charon_device after TAP bind.

    This is host-side process-startup synchronization (outside charon's event loop)
    and is intentionally bounded by timeout_s to avoid flaky fixed sleeps.
    """
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.01)
    return False


def run_cmd(cmd: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def setup_isolated_tap(tap_name: str, linux_cidr: str) -> None:
    # Remove stale virtual interfaces from prior runs in shared --in-netns containers.
    for dev in ("veth1.100", "veth1", "veth0", tap_name, "br0"):
        del_res = run_cmd(["ip", "link", "del", dev])
        if del_res.returncode != 0 and "Cannot find device" not in del_res.stderr:
            raise RuntimeError(f"Failed to clean up '{dev}': {del_res.stderr.strip()}")
    for cmd in (
        ["ip", "link", "set", "lo", "up"],
        ["ip", "tuntap", "add", "dev", tap_name, "mode", "tap"],
        ["ip", "addr", "add", linux_cidr, "dev", tap_name],
        ["ip", "link", "set", tap_name, "up"],
    ):
        res = run_cmd(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"Command {' '.join(cmd)} failed: {res.stderr.strip()}")


def test_arp_and_icmp_ping() -> dict[str, Any]:
    t0 = time.monotonic()
    res = run_cmd(["ping", "-c", "5", "-i", "0.05", "-W", "1", CHARON_IP], timeout=10.0)
    neigh = run_cmd(["ip", "neigh", "show", CHARON_IP], timeout=5.0)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    mac_ok = CHARON_MAC in neigh.stdout.lower()
    passed = (res.returncode == 0) and mac_ok
    return {
        "name": "arp_and_icmpv4_ping_64b",
        "passed": passed,
        "elapsed_ms": round(elapsed_ms, 2),
        "arp_entry": neigh.stdout.strip(),
        "detail": res.stdout.strip().splitlines()[-1] if res.stdout.strip() else res.stderr.strip(),
    }


def test_ipv4_fragmented_ping() -> dict[str, Any]:
    t0 = time.monotonic()
    res = run_cmd(["ping", "-c", "3", "-i", "0.05", "-W", "1", "-s", "3000", CHARON_IP], timeout=10.0)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    passed = res.returncode == 0
    return {
        "name": "ipv4_fragmented_ping_3000b",
        "passed": passed,
        "elapsed_ms": round(elapsed_ms, 2),
        "detail": res.stdout.strip().splitlines()[-1] if res.stdout.strip() else res.stderr.strip(),
    }


def test_udp_echo() -> dict[str, Any]:
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    total_bytes = 0
    sizes = [64, 128, 256, 512, 1024, 1400]
    try:
        for seq in range(50):
            sz = sizes[seq % len(sizes)]
            body = deterministic_bytes(0x1000 + seq, sz - 4)
            pkt = struct.pack("!I", seq) + body
            sock.sendto(pkt, (CHARON_IP, UDP_ECHO_PORT))
            echoed, addr = sock.recvfrom(2048)
            if addr[0] != CHARON_IP or addr[1] != UDP_ECHO_PORT:
                return {
                    "name": "udp_bidirectional_payload_integrity",
                    "passed": False,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "detail": f"Unexpected peer {addr}",
                }
            if echoed != pkt:
                return {
                    "name": "udp_bidirectional_payload_integrity",
                    "passed": False,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "detail": f"Payload mismatch on seq={seq} (sent {len(pkt)} B, got {len(echoed)} B)",
                }
            total_bytes += len(pkt)
    except OSError as exc:
        return {
            "name": "udp_bidirectional_payload_integrity",
            "passed": False,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "detail": f"Socket error: {exc}",
        }
    finally:
        sock.close()

    return {
        "name": "udp_bidirectional_payload_integrity",
        "passed": True,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "datagrams": 50,
        "bytes_verified": total_bytes,
    }


def tcp_echo_once(seed: int, size: int) -> tuple[bool, str]:
    payload = deterministic_bytes(seed, size)
    expected_sha = hashlib.sha256(payload).hexdigest()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect((CHARON_IP, TCP_ECHO_PORT))
        rx_buf = bytearray()

        def sender() -> None:
            sock.sendall(payload)
            sock.shutdown(socket.SHUT_WR)

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        while len(rx_buf) < size:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rx_buf.extend(chunk)
        t.join(timeout=5.0)

        if len(rx_buf) != size:
            return False, f"Short echo: expected {size} B, got {len(rx_buf)} B"
        got_sha = hashlib.sha256(rx_buf).hexdigest()
        if got_sha != expected_sha:
            return False, f"SHA-256 mismatch ({got_sha[:12]} != {expected_sha[:12]})"
        return True, f"{size} B verified (sha256={got_sha[:12]})"
    except OSError as exc:
        return False, f"Socket error: {exc}"
    finally:
        sock.close()


def test_tcp_linux_client_to_charon_server() -> dict[str, Any]:
    t0 = time.monotonic()
    details = []
    for idx, sz in enumerate((64, 4096, 65536)):
        ok, msg = tcp_echo_once(0x2000 + idx, sz)
        details.append(msg)
        if not ok:
            return {
                "name": "tcp_linux_client_to_charon_server",
                "passed": False,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": msg,
            }
    return {
        "name": "tcp_linux_client_to_charon_server",
        "passed": True,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": "; ".join(details),
    }


def test_tcp_concurrent_connections() -> dict[str, Any]:
    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(tcp_echo_once, 0x3000 + i, 16384) for i in range(4)]
        results = [f.result() for f in futs]
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    failed = [msg for ok, msg in results if not ok]
    return {
        "name": "tcp_concurrent_connections_4x16k",
        "passed": len(failed) == 0,
        "elapsed_ms": round(elapsed_ms, 2),
        "detail": "4x16384 B concurrent streams verified" if not failed else "; ".join(failed),
    }


def test_tcp_charon_client_to_linux_server(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LINUX_IP, LINUX_TCP_SERVER_PORT))
    srv.listen(4)
    srv.settimeout(5.0)

    server_bytes = [0]
    server_err: list[str] = []

    def serve_one() -> None:
        try:
            conn, _ = srv.accept()
            conn.settimeout(5.0)
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)
                    server_bytes[0] += len(data)
            finally:
                conn.close()
        except OSError as exc:
            server_err.append(str(exc))

    th = threading.Thread(target=serve_one, daemon=True)
    th.start()

    metrics_path = tmp_dir / "client_metrics.json"
    proc = subprocess.run(
        [
            str(device_bin),
            "--tap", "tap0",
            "--mac", CHARON_MAC,
            "--ipv4", CHARON_IP,
            "--mask", "255.255.255.0",
            "--gateway", LINUX_IP,
            "--udp-echo-port", "0",
            "--tcp-echo-port", "0",
            "--tcp-client", f"{LINUX_IP}:{LINUX_TCP_SERVER_PORT}",
            "--tcp-client-bytes", "32768",
            "--seed", "12345678",
            "--duration-ms", "8000",
            "--metrics-out", str(metrics_path),
        ],
        capture_output=True,
        text=True,
        timeout=12.0,
    )
    th.join(timeout=5.0)
    srv.close()

    elapsed_ms = (time.monotonic() - t0) * 1000.0
    metrics = json.loads(metrics_path.read_text()) if metrics_path.exists() else {}
    cli = metrics.get("tcp_client", {})
    passed = (
        proc.returncode == 0
        and not server_err
        and cli.get("connected") is True
        and cli.get("done") is True
        and cli.get("failed") is False
        and cli.get("verified_bytes") == 32768
        and cli.get("mismatch_count") == 0
        and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    )
    return {
        "name": "tcp_charon_client_to_linux_server_32k",
        "passed": passed,
        "elapsed_ms": round(elapsed_ms, 2),
        "server_echoed_bytes": server_bytes[0],
        "client_metrics": cli,
        "detail": (
            f"verified {cli.get('verified_bytes', 0)} B"
            if passed
            else f"rc={proc.returncode} err={server_err} stderr={proc.stderr.strip()} cli={cli}"
        ),
    }


def run_suite_in_netns(args: argparse.Namespace) -> int:
    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device not found at {device_bin}", file=sys.stderr)
        return 2

    setup_isolated_tap("tap0", f"{LINUX_IP}/24")

    with tempfile.TemporaryDirectory(prefix="charon-netlab-") as td:
        tmp_dir = Path(td)
        ready_file = tmp_dir / "ready"
        metrics_file = tmp_dir / "server_metrics.json"
        pcap_file = Path(args.pcap_out) if args.pcap_out else (tmp_dir / "capture.pcap")

        tcpdump_proc: subprocess.Popen[str] | None = None
        if args.pcap_out:
            tcpdump_proc = subprocess.Popen(
                ["tcpdump", "-i", "tap0", "-s", "0", "-w", str(pcap_file)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                text=True,
            )

        dev_proc = subprocess.Popen(
            [
                str(device_bin),
                "--tap", "tap0",
                "--mac", CHARON_MAC,
                "--ipv4", CHARON_IP,
                "--mask", "255.255.255.0",
                "--gateway", LINUX_IP,
                "--udp-echo-port", str(UDP_ECHO_PORT),
                "--tcp-echo-port", str(TCP_ECHO_PORT),
                "--ready-file", str(ready_file),
                "--metrics-out", str(metrics_file),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        results: list[dict[str, Any]] = []
        server_metrics: dict[str, Any] = {}
        try:
            if not wait_for_file(ready_file, timeout_s=5.0):
                raise RuntimeError("charon_device did not become ready within 5s")

            results.append(test_arp_and_icmp_ping())
            results.append(test_ipv4_fragmented_ping())
            results.append(test_udp_echo())
            results.append(test_tcp_linux_client_to_charon_server())
            results.append(test_tcp_concurrent_connections())
        finally:
            dev_proc.send_signal(signal.SIGTERM)
            try:
                dev_proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                dev_proc.kill()
                dev_proc.wait()

        if metrics_file.exists():
            server_metrics = json.loads(metrics_file.read_text())

        # Verify zero packet-pool leak and zero overflow/checksum errors on server device.
        pool_ok = (
            server_metrics.get("pool_available_end") == server_metrics.get("pool_capacity")
            and server_metrics.get("tcp_echo", {}).get("overflow_drops", 1) == 0
            and server_metrics.get("tcp_stats", {}).get("rx_bad_checksum", 1) == 0
        )
        results.append({
            "name": "server_resource_leak_and_error_check",
            "passed": pool_ok,
            "detail": (
                f"pool={server_metrics.get('pool_available_end')}/{server_metrics.get('pool_capacity')} "
                f"min_free={server_metrics.get('pool_min_available')} "
                f"bad_cksum={server_metrics.get('tcp_stats', {}).get('rx_bad_checksum')}"
            ),
        })

        # Reverse direction: Charon TCP client -> Linux TCP echo server.
        results.append(test_tcp_charon_client_to_linux_server(device_bin, tmp_dir))

        if tcpdump_proc is not None:
            tcpdump_proc.send_signal(signal.SIGTERM)
            tcpdump_proc.wait(timeout=3.0)

        all_passed = all(r["passed"] for r in results)
        report = {
            "suite": "charon_netlab_m1_linux_interop",
            "passed": all_passed,
            "tests": results,
            "server_metrics": server_metrics,
        }

        if args.report_out:
            Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n")

        print("=== Charon NetLab M1: Independent Linux Kernel Interop ===")
        for r in results:
            status = "PASS" if r["passed"] else "FAIL"
            ms = f" ({r['elapsed_ms']} ms)" if "elapsed_ms" in r else ""
            print(f"  [{status}] {r['name']}{ms}: {r.get('detail', '')}")
        print(f"Overall: {'PASS' if all_passed else 'FAIL'} ({sum(r['passed'] for r in results)}/{len(results)})")
        return 0 if all_passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Charon NetLab M1 Linux Kernel Interop Harness")
    parser.add_argument("--device-bin", required=True, help="Path to charon_device binary")
    parser.add_argument("--report-out", default="", help="Optional JSON report output path")
    parser.add_argument("--pcap-out", default="", help="Optional PCAP capture output path")
    parser.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if not args.in_netns:
        cmd = ["unshare", "-Unr", sys.executable, __file__, "--in-netns", "--device-bin", args.device_bin]
        if args.report_out:
            cmd += ["--report-out", args.report_out]
        if args.pcap_out:
            cmd += ["--pcap-out", args.pcap_out]
        return subprocess.run(cmd).returncode

    return run_suite_in_netns(args)


if __name__ == "__main__":
    sys.exit(main())
