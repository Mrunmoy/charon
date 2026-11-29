#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

"""Charon NetLab Milestone 2: TCP Reliability & tc/netem Fault Injection Suite.

Topology inside isolated rootless `unshare -Unr` network namespace:
  [Linux kernel: veth1 (10.77.1.1/24)] <--> [veth0] --(br0)-- [tap0] <--> [charon_device (10.77.1.2/24)]

This two-hop bridge topology allows independent directional tc/netem faults:
  - `tap0` egress  -> impairs Linux-to-Charon traffic
  - `veth0` egress -> impairs Charon-to-Linux traffic
"""

from __future__ import annotations

import argparse
import hashlib
import json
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

# Allow importing netlab/faults/netem.py regardless of invocation CWD.
NETLAB_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(NETLAB_ROOT))

from faults.netem import FaultController  # noqa: E402


LINUX_IP = "10.77.1.1"
CHARON_IP = "10.77.1.2"
CHARON_MAC = "02:43:48:00:00:02"
TCP_ECHO_PORT = 7001


def deterministic_bytes(seed: int, length: int) -> bytes:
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
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.01)
    return False


def run_cmd(cmd: list[str], timeout: float = 10.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def setup_isolated_bridge_topology() -> None:
    """Create isolated br0(tap0 + veth0) <-> veth1(10.77.1.1/24) inside the netns."""
    # Remove stale virtual interfaces from prior runs in shared --in-netns containers.
    for dev in ("veth1.100", "veth1", "veth0", "tap0", "br0"):
        del_res = run_cmd(["ip", "link", "del", dev])
        if del_res.returncode != 0 and "Cannot find device" not in del_res.stderr:
            raise RuntimeError(f"Failed to clean up '{dev}': {del_res.stderr.strip()}")
    for cmd in (
        ["ip", "link", "set", "lo", "up"],
        ["ip", "link", "add", "br0", "type", "bridge"],
        ["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"],
        ["ip", "tuntap", "add", "dev", "tap0", "mode", "tap"],
        ["ip", "link", "set", "veth0", "master", "br0"],
        ["ip", "link", "set", "tap0", "master", "br0"],
        ["ip", "addr", "add", f"{LINUX_IP}/24", "dev", "veth1"],
        ["ip", "link", "set", "br0", "up"],
        ["ip", "link", "set", "veth0", "up"],
        ["ip", "link", "set", "veth1", "up"],
        ["ip", "link", "set", "tap0", "up"],
    ):
        res = run_cmd(cmd)
        if res.returncode != 0:
            raise RuntimeError(f"Topology command {' '.join(cmd)} failed: {res.stderr.strip()}")


def tcp_echo_verified(
    seed: int,
    size: int,
    timeout_s: float = 15.0,
    rcvbuf: int = 0,
    stall_rx_ms: int = 0,
) -> tuple[bool, str]:
    payload = deterministic_bytes(seed, size)
    expected_sha = hashlib.sha256(payload).hexdigest()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    if rcvbuf > 0:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
    try:
        sock.connect((CHARON_IP, TCP_ECHO_PORT))
        rx_buf = bytearray()
        send_err: list[str] = []

        def sender() -> None:
            try:
                sock.sendall(payload)
                sock.shutdown(socket.SHUT_WR)
            except OSError as exc:
                send_err.append(str(exc))

        t = threading.Thread(target=sender, daemon=True)
        t.start()
        if stall_rx_ms > 0:
            time.sleep(stall_rx_ms / 1000.0)
        while len(rx_buf) < size:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rx_buf.extend(chunk)
        t.join(timeout=timeout_s)

        if send_err:
            return False, f"Send error: {send_err[0]}"
        if len(rx_buf) != size:
            return False, f"Short echo: expected {size} B, got {len(rx_buf)} B"
        got_sha = hashlib.sha256(rx_buf).hexdigest()
        if got_sha != expected_sha:
            return False, f"SHA-256 mismatch ({got_sha[:12]} != {expected_sha[:12]})"
        return True, f"{size} B verified (sha256={got_sha[:12]})"
    except OSError as exc:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            pass
        return False, f"Socket error: {exc}"
    finally:
        sock.close()


def test_rapid_short_lived_cycles() -> dict[str, Any]:
    t0 = time.monotonic()
    cycles = 60
    for i in range(cycles):
        ok, msg = tcp_echo_verified(0x4100 + i, 512, timeout_s=5.0)
        if not ok:
            return {
                "name": "tcp_rapid_short_lived_60_cycles",
                "passed": False,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": f"Failed at cycle {i}: {msg}",
            }
    return {
        "name": "tcp_rapid_short_lived_60_cycles",
        "passed": True,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"{cycles} sequential connect/echo/close cycles verified",
    }


def test_large_bidirectional_transfer() -> dict[str, Any]:
    t0 = time.monotonic()
    size = 262144  # 256 KiB
    ok, msg = tcp_echo_verified(0x4200, size, timeout_s=15.0)
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    mb_s = (size * 2 / (1024.0 * 1024.0)) / max(elapsed_ms / 1000.0, 1e-6)
    return {
        "name": "tcp_large_bidirectional_256k",
        "passed": ok,
        "elapsed_ms": round(elapsed_ms, 2),
        "throughput_mib_s": round(mb_s, 2),
        "detail": f"{msg} ({mb_s:.2f} MiB/s)" if ok else msg,
    }


def test_small_window_and_rx_stall() -> dict[str, Any]:
    t0 = time.monotonic()
    # 32 KiB is 2x charon_device's 16 KiB echo buffer and 8x Linux's 4 KiB SO_RCVBUF,
    # proving RFC 9293 zero-window flow control in both directions without drops.
    ok, msg = tcp_echo_verified(0x4300, 32768, timeout_s=15.0, rcvbuf=4096, stall_rx_ms=350)
    return {
        "name": "tcp_small_recv_window_and_rx_stall",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": msg,
    }


def test_half_close_and_rst_recovery() -> dict[str, Any]:
    t0 = time.monotonic()
    # 1. Abrupt RST via SO_LINGER(1, 0) mid-connection.
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect((CHARON_IP, TCP_ECHO_PORT))
        sock.sendall(deterministic_bytes(0x4400, 256))
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    finally:
        sock.close()

    # 2. Immediately verify a fresh connection with half-close (SHUT_WR) works cleanly.
    ok, msg = tcp_echo_verified(0x4401, 4096, timeout_s=5.0)
    return {
        "name": "tcp_half_close_and_rst_recovery",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"RST + subsequent {msg}" if ok else msg,
    }


def test_loss_reorder_duplicate_recovery(faults: FaultController) -> dict[str, Any]:
    t0 = time.monotonic()
    faults.apply_netem("tap0", delay_ms=10, jitter_ms=3, loss_pct=1.5, duplicate_pct=2.0)
    faults.apply_netem("veth0", delay_ms=10, jitter_ms=3, loss_pct=1.5, duplicate_pct=2.0, reorder_pct=5.0, reorder_corr_pct=25.0)
    try:
        ok, msg = tcp_echo_verified(0x4500, 32768, timeout_s=45.0)
    finally:
        faults.clear_netem("tap0")
        faults.clear_netem("veth0")
    return {
        "name": "tcp_loss_reorder_duplicate_32k",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": msg,
    }


def test_asymmetric_bandwidth_and_jitter(faults: FaultController) -> dict[str, Any]:
    t0 = time.monotonic()
    faults.apply_netem("tap0", delay_ms=25, jitter_ms=8, rate_kbit=2000)
    faults.apply_netem("veth0", delay_ms=10, jitter_ms=3, loss_pct=2.0, rate_kbit=500)
    try:
        ok, msg = tcp_echo_verified(0x4600, 32768, timeout_s=30.0)
    finally:
        faults.clear_netem("tap0")
        faults.clear_netem("veth0")
    return {
        "name": "tcp_asymmetric_bandwidth_jitter_32k",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": msg,
    }


def test_transient_blackhole_recovery(faults: FaultController) -> dict[str, Any]:
    t0 = time.monotonic()
    payload = deterministic_bytes(0x4700, 16384)
    expected_sha = hashlib.sha256(payload).hexdigest()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(20.0)
    send_exc: list[BaseException] = []
    try:
        sock.connect((CHARON_IP, TCP_ECHO_PORT))
        # Send first half cleanly, then inject a 1.2s silent blackhole before second half.
        half = len(payload) // 2
        sock.sendall(payload[:half])
        rx_buf = bytearray()
        while len(rx_buf) < half:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rx_buf.extend(chunk)

        faults.apply_netem("tap0", loss_pct=100.0)
        faults.apply_netem("veth0", loss_pct=100.0)
        try:
            def send_second_half() -> None:
                try:
                    sock.sendall(payload[half:])
                    sock.shutdown(socket.SHUT_WR)
                except BaseException as exc:  # noqa: BLE001
                    send_exc.append(exc)

            th = threading.Thread(target=send_second_half, daemon=True)
            th.start()
            time.sleep(1.2)
        finally:
            faults.clear_netem("tap0")
            faults.clear_netem("veth0")

        while len(rx_buf) < len(payload):
            chunk = sock.recv(4096)
            if not chunk:
                break
            rx_buf.extend(chunk)
        th.join(timeout=10.0)

        ok = (
            not send_exc
            and len(rx_buf) == len(payload)
            and hashlib.sha256(rx_buf).hexdigest() == expected_sha
        )
        if send_exc:
            detail = f"Sender thread error: {send_exc[0]}"
        elif ok:
            detail = "16384 B recovered after 1.2s 100% blackhole"
        else:
            detail = f"Got {len(rx_buf)}/{len(payload)} B"
    except OSError as exc:
        ok = False
        detail = f"Socket error: {exc}"
    finally:
        sock.close()

    return {
        "name": "tcp_transient_blackhole_1200ms_recovery",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": detail,
    }


def test_link_flap_and_reconnect(faults: FaultController) -> dict[str, Any]:
    t0 = time.monotonic()
    payload = deterministic_bytes(0x4800, 16384)
    expected_sha = hashlib.sha256(payload).hexdigest()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(15.0)
    send_exc: list[BaseException] = []
    live_ok = False
    live_msg = ""
    try:
        sock.connect((CHARON_IP, TCP_ECHO_PORT))
        half = len(payload) // 2
        sock.sendall(payload[:half])
        rx_buf = bytearray()
        while len(rx_buf) < half:
            chunk = sock.recv(4096)
            if not chunk:
                break
            rx_buf.extend(chunk)

        # Flap veth0 mid-transfer on an active TCP connection.
        faults.set_link_state("veth0", False)
        try:
            def send_rest() -> None:
                try:
                    sock.sendall(payload[half:])
                    sock.shutdown(socket.SHUT_WR)
                except BaseException as exc:  # noqa: BLE001
                    send_exc.append(exc)

            th = threading.Thread(target=send_rest, daemon=True)
            th.start()
            time.sleep(0.2)
        finally:
            faults.set_link_state("veth0", True)

        while len(rx_buf) < len(payload):
            chunk = sock.recv(4096)
            if not chunk:
                break
            rx_buf.extend(chunk)
        th.join(timeout=10.0)
        live_ok = (
            not send_exc
            and len(rx_buf) == len(payload)
            and hashlib.sha256(rx_buf).hexdigest() == expected_sha
        )
        live_msg = f"live={len(rx_buf)}/{len(payload)} B"
        if send_exc:
            live_msg += f" (send_err={send_exc[0]})"
    except OSError as exc:
        live_msg = f"live socket error: {exc}"
    finally:
        sock.close()

    reconn_ok, reconn_msg = tcp_echo_verified(0x4801, 16384, timeout_s=10.0)
    return {
        "name": "tcp_link_flap_200ms_and_reconnect",
        "passed": live_ok and reconn_ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"{live_msg}; reconnect: {reconn_msg}",
    }


def test_connection_pool_exhaustion_recovery() -> dict[str, Any]:
    t0 = time.monotonic()
    # Allow any final ACK from the preceding link-flap test to transition LAST_ACK -> CLOSED.
    time.sleep(0.05)
    # Open 10 simultaneous sockets against charon_device (8-TCB capacity: 1 listener + 7 active),
    # verify all 7 accept slots saturate and excess connections are rejected, then close all.
    sockets: list[socket.socket] = []
    connected = 0
    for _ in range(10):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect((CHARON_IP, TCP_ECHO_PORT))
            sockets.append(s)
            connected += 1
        except OSError:
            s.close()
    for s in sockets:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
    time.sleep(0.1)

    ok, msg = tcp_echo_verified(0x4900, 8192, timeout_s=5.0)
    return {
        "name": "tcp_connection_pool_exhaustion_recovery",
        "passed": ok and connected == 7,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"peak_connected={connected}/10 (expected 7), post-recovery: {msg}",
    }


def run_suite_in_netns(args: argparse.Namespace) -> int:
    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device not found at {device_bin}", file=sys.stderr)
        return 2

    setup_isolated_bridge_topology()
    faults = FaultController(seed=args.seed)

    with tempfile.TemporaryDirectory(prefix="charon-netlab-m2-") as td:
        tmp_dir = Path(td)
        ready_file = tmp_dir / "ready"
        metrics_file = tmp_dir / "metrics.json"
        device_log_file = tmp_dir / "charon_device.log"

        with device_log_file.open("w+", encoding="utf-8") as dev_log_fp:
            dev_proc = subprocess.Popen(
                [
                    str(device_bin),
                    "--tap", "tap0",
                    "--mac", CHARON_MAC,
                    "--ipv4", CHARON_IP,
                    "--mask", "255.255.255.0",
                    "--gateway", LINUX_IP,
                    "--udp-echo-port", "0",
                    "--tcp-echo-port", str(TCP_ECHO_PORT),
                    "--ready-file", str(ready_file),
                    "--metrics-out", str(metrics_file),
                ],
                stdout=dev_log_fp,
                stderr=subprocess.STDOUT,
                text=True,
            )

            results: list[dict[str, Any]] = []
            metrics: dict[str, Any] = {}
            try:
                if not wait_for_file(ready_file, timeout_s=5.0):
                    raise RuntimeError("charon_device did not become ready within 5s")

                # Warm up ARP once so tests focus on TCP reliability.
                warmup = run_cmd(["ping", "-c", "1", "-W", "1", CHARON_IP], timeout=5.0)
                if warmup.returncode != 0:
                    raise RuntimeError(
                        f"ARP warm-up ping failed (rc={warmup.returncode}): {warmup.stderr.strip()}"
                    )

                results.append(test_rapid_short_lived_cycles())
                results.append(test_large_bidirectional_transfer())
                results.append(test_small_window_and_rx_stall())
                results.append(test_half_close_and_rst_recovery())
                results.append(test_loss_reorder_duplicate_recovery(faults))
                results.append(test_asymmetric_bandwidth_and_jitter(faults))
                results.append(test_transient_blackhole_recovery(faults))
                results.append(test_link_flap_and_reconnect(faults))
                results.append(test_connection_pool_exhaustion_recovery())
            finally:
                dev_proc.send_signal(signal.SIGTERM)
                try:
                    dev_proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    dev_proc.kill()
                    dev_proc.wait()

        if metrics_file.exists():
            metrics = json.loads(metrics_file.read_text())

        retrans = metrics.get("tcp_stats", {}).get("tx_retransmits", 0)
        pause_errors = metrics.get("tcp_echo", {}).get("pause_errors", 1)
        pool_ok = (
            metrics.get("pool_available_end") == metrics.get("pool_capacity")
            and metrics.get("tcp_echo", {}).get("overflow_drops", 1) == 0
            and pause_errors == 0
            and metrics.get("tcp_stats", {}).get("rx_bad_checksum", 1) == 0
            and retrans > 0
        )
        results.append({
            "name": "tcp_retransmit_observed_and_zero_leak",
            "passed": pool_ok,
            "detail": (
                f"tx_retransmits={retrans} "
                f"pool={metrics.get('pool_available_end')}/{metrics.get('pool_capacity')} "
                f"min_free={metrics.get('pool_min_available')} "
                f"pause_errors={pause_errors} "
                f"bad_cksum={metrics.get('tcp_stats', {}).get('rx_bad_checksum')}"
            ),
        })

        all_passed = all(r["passed"] for r in results)
        report: dict[str, Any] = {
            "suite": "charon_netlab_m2_tcp_reliability_and_faults",
            "seed": args.seed,
            "passed": all_passed,
            "tests": results,
            "fault_timeline": faults.timeline(),
            "device_metrics": metrics,
        }
        if not all_passed and device_log_file.exists():
            report["device_log"] = device_log_file.read_text(encoding="utf-8", errors="replace")
        if args.report_out:
            Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n")

        print("=== Charon NetLab M2: TCP Reliability & tc/netem Fault Injection ===")
        for r in results:
            status = "PASS" if r["passed"] else "FAIL"
            ms = f" ({r['elapsed_ms']} ms)" if "elapsed_ms" in r else ""
            print(f"  [{status}] {r['name']}{ms}: {r.get('detail', '')}")
        if not all_passed and "device_log" in report:
            print("--- charon_device log ---")
            print(report["device_log"])
        print(f"Overall: {'PASS' if all_passed else 'FAIL'} ({sum(r['passed'] for r in results)}/{len(results)})")
        return 0 if all_passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Charon NetLab M2 TCP Reliability & Fault Suite")
    parser.add_argument("--device-bin", required=True, help="Path to charon_device binary")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic seed recorded in report")
    parser.add_argument("--report-out", default="", help="Optional JSON report output path")
    parser.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if not args.in_netns:
        cmd = [
            "unshare", "-Unr", sys.executable, __file__, "--in-netns",
            "--device-bin", args.device_bin, "--seed", str(args.seed),
        ]
        if args.report_out:
            cmd += ["--report-out", args.report_out]
        return subprocess.run(cmd).returncode

    return run_suite_in_netns(args)


if __name__ == "__main__":
    sys.exit(main())
