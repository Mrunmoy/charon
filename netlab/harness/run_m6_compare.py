#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Charon NetLab Milestone 6: Head-to-Head Charon vs lwIP 2.2.0 Comparison & Interop.

Runs identical real-network workloads (ICMP, UDP echo, 256 KiB TCP bulk,
4x16 KiB concurrent TCP, and 32 KiB TCP under identical tc/netem loss/reorder/dup
faults) against both `charon_device` and `lwip_device` on the exact same isolated
two-hop Linux bridge topology (`veth1 <-> veth0 -- br0 -- tap0`), then verifies
direct cross-stack `charon <-> lwIP` TCP interoperability over `br0` with zero
Linux kernel TCP involvement.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

NETLAB_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(NETLAB_DIR))

from faults.netem import FaultController  # noqa: E402


def run_cmd(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def ensure_isolated_netns() -> None:
    if "--in-netns" in sys.argv:
        return
    os.execvp("unshare", ["unshare", "-Unr", sys.executable, *sys.argv, "--in-netns"])


def read_proc_cpu_s(pid: int) -> float:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = text.rfind(")")
        if rparen < 0:
            return 0.0
        fields = text[rparen + 2 :].split()
        if len(fields) < 13:
            return 0.0
        return (int(fields[11]) + int(fields[12])) / float(os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError):
        return 0.0


def percentiles(values: list[float]) -> dict[str, float]:
    if not values:
        return {"min": 0.0, "median": 0.0, "p95": 0.0, "p99": 0.0, "p99_9": 0.0, "max": 0.0}
    s = sorted(values)
    n = len(s)

    def pct(p: float) -> float:
        idx = min(n - 1, max(0, int(math.ceil(p * n)) - 1))
        return round(s[idx], 3)

    return {
        "min": round(s[0], 3),
        "median": pct(0.50),
        "p95": pct(0.95),
        "p99": pct(0.99),
        "p99_9": pct(0.999),
        "max": round(s[-1], 3),
    }


def teardown_topology() -> None:
    for dev in ("tap0", "tap1", "veth0", "veth1", "br0"):
        run_cmd(["ip", "link", "del", dev], check=False)


def setup_topology() -> None:
    teardown_topology()
    run_cmd(["ip", "link", "set", "lo", "up"])
    run_cmd(["ip", "link", "add", "br0", "type", "bridge", "stp_state", "0", "forward_delay", "0"])
    run_cmd(["ip", "link", "set", "br0", "up"])

    run_cmd(["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"])
    run_cmd(["ip", "link", "set", "veth0", "master", "br0", "up"])
    run_cmd(["ip", "addr", "add", "10.77.0.1/24", "dev", "veth1"])
    run_cmd(["ip", "link", "set", "veth1", "up"])

    for tap in ("tap0", "tap1"):
        run_cmd(["ip", "tuntap", "add", "dev", tap, "mode", "tap"])
        run_cmd(["ip", "link", "set", tap, "master", "br0", "up"])


def wait_ready(proc: subprocess.Popen[Any], ready_file: Path, stderr_file: Path, timeout_s: float = 10.0) -> tuple[bool, str]:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if ready_file.exists():
            return True, "ok"
        if proc.poll() is not None:
            err_txt = stderr_file.read_text(encoding="utf-8", errors="replace").strip()
            return False, f"exited early rc={proc.returncode}: {err_txt}"
        time.sleep(0.01)
    return False, "timeout waiting for ready-file"


def stop_device(proc: subprocess.Popen[Any], stderr_file: Path) -> tuple[bool, str, float]:
    cpu_s = read_proc_cpu_s(proc.pid) if proc.poll() is None else 0.0
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        rc = proc.wait(timeout=10.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        rc = proc.wait(timeout=5.0)
    if rc != 0:
        err_txt = stderr_file.read_text(encoding="utf-8", errors="replace").strip()
        return False, f"rc={rc}: {err_txt}", cpu_s
    return True, "ok", cpu_s


def tcp_echo_verified(ip: str, port: int, seed: int, total_bytes: int, timeout_s: float = 30.0) -> tuple[bool, float, str]:
    payload = random.Random(seed).randbytes(total_bytes)
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    ok = False
    try:
        sock.connect((ip, port))
        recv_chunks: list[bytes] = []
        recv_err: list[str] = []

        def reader() -> None:
            recvd = 0
            try:
                while recvd < total_bytes:
                    c = sock.recv(4096)
                    if not c:
                        break
                    recv_chunks.append(c)
                    recvd += len(c)
            except OSError as exc:
                recv_err.append(str(exc))

        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as rx_ex:
            rx_fut = rx_ex.submit(reader)
            view = memoryview(payload)
            sent = 0
            while sent < total_bytes:
                n = sock.send(view[sent : sent + 1400])
                if n <= 0:
                    return False, (time.monotonic() - t0) * 1000.0, "send returned 0"
                sent += n
            sock.shutdown(socket.SHUT_WR)
            rx_fut.result()

        if recv_err:
            return False, (time.monotonic() - t0) * 1000.0, f"recv error: {recv_err[0]}"
        got = b"".join(recv_chunks)
        if got != payload:
            return False, (time.monotonic() - t0) * 1000.0, f"mismatch got={len(got)}B expected={total_bytes}B"
        ok = True
        return True, (time.monotonic() - t0) * 1000.0, "ok"
    except OSError as exc:
        return False, (time.monotonic() - t0) * 1000.0, f"socket error: {exc}"
    finally:
        if not ok:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
        sock.close()


def benchmark_stack(
    label: str,
    bin_path: Path,
    seed: int,
    tmp_dir: Path,
    faults: FaultController,
) -> dict[str, Any]:
    ip = "10.77.0.2"
    mac = "02:43:48:66:00:02" if label == "charon" else "02:4c:57:66:00:02"
    ready_file = tmp_dir / f"{label}_ready"
    metrics_file = tmp_dir / f"{label}_metrics.json"
    stderr_file = tmp_dir / f"{label}_stderr.log"

    # Flush neighbor entry so ARP starts identically for both stacks.
    run_cmd(["ip", "neigh", "flush", "dev", "veth1"], check=False)

    with stderr_file.open("wb") as err_fp:
        proc = subprocess.Popen(
            [
                str(bin_path),
                "--tap",
                "tap0",
                "--mac",
                mac,
                "--ipv4",
                ip,
                "--mask",
                "255.255.255.0",
                "--gateway",
                "10.77.0.1",
                "--udp-echo-port",
                "7000",
                "--tcp-echo-port",
                "7001",
                "--seed",
                str(seed),
                "--ready-file",
                str(ready_file),
                "--metrics-out",
                str(metrics_file),
            ],
            stdout=subprocess.DEVNULL,
            stderr=err_fp,
        )

    res: dict[str, Any] = {"stack": label, "passed": False}
    try:
        ok_r, msg_r = wait_ready(proc, ready_file, stderr_file)
        if not ok_r:
            res["error"] = f"startup failed: {msg_r}"
            return res

        # 1. ICMPv4 ping (20 packets, 10ms interval)
        p_res = run_cmd(["ping", "-c", "20", "-i", "0.01", "-W", "2", ip], check=False)
        ping_rtts = [float(m.group(1)) for m in re.finditer(r"time=([0-9.]+)\s*ms", p_res.stdout)]
        icmp_ok = (p_res.returncode == 0) and (len(ping_rtts) == 20)
        res["icmp"] = {"passed": icmp_ok, "count": len(ping_rtts), "rtt_ms": percentiles(ping_rtts)}

        # 2. UDP echo (100 datagrams x 256 B)
        rng = random.Random(seed ^ 0x1010)
        udp_rtts: list[float] = []
        udp_ok = True
        udp_err = ""
        usock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        usock.settimeout(2.0)
        try:
            for seq in range(100):
                pkt = struct.pack("!I", seq) + rng.randbytes(252)
                t0 = time.monotonic()
                usock.sendto(pkt, (ip, 7000))
                got, _ = usock.recvfrom(2048)
                udp_rtts.append((time.monotonic() - t0) * 1000.0)
                if got != pkt:
                    udp_ok = False
                    udp_err = f"seq={seq} mismatch"
                    break
        except OSError as exc:
            udp_ok = False
            udp_err = str(exc)
        finally:
            usock.close()
        res["udp_echo"] = {"passed": udp_ok, "count": len(udp_rtts), "rtt_ms": percentiles(udp_rtts), "error": udp_err}

        # 3. TCP bulk 256 KiB lossless
        b_ok, b_ms, b_msg = tcp_echo_verified(ip, 7001, seed ^ 0x2020, 262144, timeout_s=20.0)
        b_mbps = round((262144 * 8.0) / (max(b_ms, 0.001) * 1000.0), 2)
        res["tcp_bulk_256k"] = {"passed": b_ok, "elapsed_ms": round(b_ms, 2), "mbps": b_mbps, "detail": b_msg}

        # 4. TCP concurrent 4 x 16 KiB
        t_c0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(tcp_echo_verified, ip, 7001, seed ^ (0x3000 + i), 16384, 20.0) for i in range(4)]
            c_results = [f.result() for f in futs]
        c_ms = (time.monotonic() - t_c0) * 1000.0
        c_ok = all(r[0] for r in c_results)
        c_mbps = round((4 * 16384 * 8.0) / (max(c_ms, 0.001) * 1000.0), 2)
        res["tcp_concurrent_4x16k"] = {
            "passed": c_ok,
            "elapsed_ms": round(c_ms, 2),
            "mbps": c_mbps,
            "detail": "ok" if c_ok else "; ".join(r[2] for r in c_results if not r[0]),
        }

        # 5. TCP 32 KiB under identical tc/netem loss+dup+reorder profile
        faults.apply_netem(
            "veth0",
            delay_ms=10.0,
            jitter_ms=3.0,
            loss_pct=1.5,
            duplicate_pct=2.0,
            reorder_pct=5.0,
            reorder_corr_pct=25.0,
        )
        try:
            f_ok, f_ms, f_msg = tcp_echo_verified(ip, 7001, seed ^ 0x4040, 32768, timeout_s=45.0)
        finally:
            faults.clear_netem("veth0")
        f_mbps = round((32768 * 8.0) / (max(f_ms, 0.001) * 1000.0), 2)
        res["tcp_fault_netem_32k"] = {"passed": f_ok, "elapsed_ms": round(f_ms, 2), "mbps": f_mbps, "detail": f_msg}

        ok_exit, msg_exit, cpu_s = stop_device(proc, stderr_file)
        if not ok_exit:
            res["error"] = f"exit failed: {msg_exit}"
            return res

        metrics = json.loads(metrics_file.read_text(encoding="utf-8"))
        rss_raw = metrics.get("resources", {}).get("rss_kib")
        rss_valid = isinstance(rss_raw, int) and rss_raw > 0
        te_m = metrics.get("tcp_echo", {})
        res["resources"] = {
            "rss_kib": rss_raw if rss_valid else None,
            "cpu_s": round(cpu_s, 3),
            "rx_errors": int(metrics.get("rx_errors", -1)),
            "tcp_overflow_drops": int(te_m.get("overflow_drops", 0)) if label == "charon" else None,
            "tcp_rx_stalls": int(te_m.get("rx_stalls", 0)) if label == "lwip" else None,
        }
        overflow_ok = (res["resources"]["tcp_overflow_drops"] == 0) if label == "charon" else True
        res["passed"] = (
            icmp_ok
            and udp_ok
            and b_ok
            and c_ok
            and f_ok
            and rss_valid
            and res["resources"]["rx_errors"] == 0
            and overflow_ok
        )
        return res
    finally:
        if proc.poll() is None:
            proc.kill()
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                pass


def run_cross_stack_interop(
    name: str,
    server_bin: Path,
    client_bin: Path,
    seed: int,
    tmp_dir: Path,
    total_bytes: int = 32768,
) -> dict[str, Any]:
    srv_ip = "10.77.0.2"
    cli_ip = "10.77.0.3"
    srv_ready = tmp_dir / f"{name}_srv_ready"
    srv_metrics = tmp_dir / f"{name}_srv_metrics.json"
    srv_err = tmp_dir / f"{name}_srv_stderr.log"
    cli_ready = tmp_dir / f"{name}_cli_ready"
    cli_metrics = tmp_dir / f"{name}_cli_metrics.json"
    cli_err = tmp_dir / f"{name}_cli_stderr.log"

    t0 = time.monotonic()
    with srv_err.open("wb") as sf:
        srv = subprocess.Popen(
            [
                str(server_bin),
                "--tap",
                "tap0",
                "--mac",
                "02:43:48:77:00:02",
                "--ipv4",
                srv_ip,
                "--mask",
                "255.255.255.0",
                "--gateway",
                "10.77.0.1",
                "--udp-echo-port",
                "0",
                "--tcp-echo-port",
                "7001",
                "--ready-file",
                str(srv_ready),
                "--metrics-out",
                str(srv_metrics),
            ],
            stdout=subprocess.DEVNULL,
            stderr=sf,
        )
    cli: subprocess.Popen[Any] | None = None
    try:
        ok_s, msg_s = wait_ready(srv, srv_ready, srv_err)
        if not ok_s:
            return {"name": name, "passed": False, "detail": f"server startup failed: {msg_s}"}

        with cli_err.open("wb") as cf:
            cli = subprocess.Popen(
                [
                    str(client_bin),
                    "--tap",
                    "tap1",
                    "--mac",
                    "02:4c:57:77:00:03",
                    "--ipv4",
                    cli_ip,
                    "--mask",
                    "255.255.255.0",
                    "--gateway",
                    "10.77.0.1",
                    "--udp-echo-port",
                    "0",
                    "--tcp-echo-port",
                    "0",
                    "--tcp-client",
                    f"{srv_ip}:7001",
                    "--tcp-client-bytes",
                    str(total_bytes),
                    "--seed",
                    str(seed),
                    "--duration-ms",
                    "15000",
                    "--ready-file",
                    str(cli_ready),
                    "--metrics-out",
                    str(cli_metrics),
                ],
                stdout=subprocess.DEVNULL,
                stderr=cf,
            )

        try:
            rc = cli.wait(timeout=20.0)
        except subprocess.TimeoutExpired:
            cli.kill()
            rc = cli.wait(timeout=5.0)
            return {"name": name, "passed": False, "detail": "client timed out"}

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        ok_se, msg_se, _ = stop_device(srv, srv_err)
        if rc != 0 or not ok_se:
            c_txt = cli_err.read_text(encoding="utf-8", errors="replace").strip()
            return {"name": name, "passed": False, "detail": f"client_rc={rc} ({c_txt}) server={msg_se}"}

        cm = json.loads(cli_metrics.read_text(encoding="utf-8"))
        tc = cm.get("tcp_client", {})
        verified = int(tc.get("verified_bytes", 0))
        mismatches = int(tc.get("mismatch_count", -1))
        passed = bool(tc.get("done")) and (not bool(tc.get("failed"))) and verified == total_bytes and mismatches == 0
        return {
            "name": name,
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "detail": f"verified {verified}/{total_bytes} B (mismatches={mismatches}) in {elapsed_ms} ms",
        }
    finally:
        for p in (cli, srv):
            if p is not None and p.poll() is None:
                p.kill()
                try:
                    p.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    pass


def main() -> int:
    ensure_isolated_netns()

    parser = argparse.ArgumentParser(description="Charon NetLab M6 Charon vs lwIP 2.2.0 Comparison")
    parser.add_argument("--device-bin", required=True, help="Path to charon_device executable")
    parser.add_argument("--lwip-bin", required=True, help="Path to lwip_device executable")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic seed")
    parser.add_argument("--report-out", default="", help="Optional JSON report output path")
    parser.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    charon_bin = Path(args.device_bin).resolve()
    lwip_bin = Path(args.lwip_bin).resolve()
    if not charon_bin.exists():
        print(f"ERROR: charon_device not found at {charon_bin}", file=sys.stderr)
        return 2
    if not lwip_bin.exists():
        print(f"ERROR: lwip_device not found at {lwip_bin}", file=sys.stderr)
        return 2

    tests: list[dict[str, Any]] = []
    report: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="charon-netlab-m6-") as tmp:
        tmp_dir = Path(tmp)
        faults = FaultController(seed=args.seed)
        try:
            setup_topology()
            charon_res = benchmark_stack("charon", charon_bin, args.seed, tmp_dir, faults)
            lwip_res = benchmark_stack("lwip", lwip_bin, args.seed, tmp_dir, faults)

            c2l = run_cross_stack_interop(
                "interop_charon_client_to_lwip_server_32k",
                lwip_bin,
                charon_bin,
                args.seed ^ 0x5151,
                tmp_dir,
            )
            l2c = run_cross_stack_interop(
                "interop_lwip_client_to_charon_server_32k",
                charon_bin,
                lwip_bin,
                args.seed ^ 0x6262,
                tmp_dir,
            )

            tests.append(
                {
                    "name": "charon_reference_suite",
                    "passed": bool(charon_res.get("passed")),
                    "detail": (
                        f"256K={charon_res['tcp_bulk_256k']['mbps']} Mbps, "
                        f"4x16K={charon_res['tcp_concurrent_4x16k']['mbps']} Mbps, "
                        f"fault32K={charon_res['tcp_fault_netem_32k']['mbps']} Mbps, "
                        f"UDP p50={charon_res['udp_echo']['rtt_ms']['median']} ms, "
                        f"RSS={charon_res['resources']['rss_kib']} KiB"
                        if charon_res.get("passed")
                        else f"failed: {charon_res}"
                    ),
                }
            )
            tests.append(
                {
                    "name": "lwip_reference_suite",
                    "passed": bool(lwip_res.get("passed")),
                    "detail": (
                        f"256K={lwip_res['tcp_bulk_256k']['mbps']} Mbps, "
                        f"4x16K={lwip_res['tcp_concurrent_4x16k']['mbps']} Mbps, "
                        f"fault32K={lwip_res['tcp_fault_netem_32k']['mbps']} Mbps, "
                        f"UDP p50={lwip_res['udp_echo']['rtt_ms']['median']} ms, "
                        f"RSS={lwip_res['resources']['rss_kib']} KiB"
                        if lwip_res.get("passed")
                        else f"failed: {lwip_res}"
                    ),
                }
            )
            tests.append(c2l)
            tests.append(l2c)

            overall_ok = all(t["passed"] for t in tests)
            report = {
                "suite": "m6_compare",
                "seed": args.seed,
                "passed": overall_ok,
                "comparison": {
                    "charon": charon_res,
                    "lwip": lwip_res,
                },
                "tests": tests,
            }
        finally:
            teardown_topology()

    if args.report_out:
        out = Path(args.report_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== Charon NetLab M6: Charon vs lwIP 2.2.0 (seed={args.seed}) ===")
    if charon_res.get("passed") and lwip_res.get("passed"):
        print(f"  {'Metric':<30} | {'Charon':>14} | {'lwIP 2.2.0':>14}")
        print(f"  {'-'*30}-+-{'-'*14}-+-{'-'*14}")
        print(
            f"  {'ICMP RTT median / p99 (ms)':<30} | "
            f"{charon_res['icmp']['rtt_ms']['median']:>5.3f} / {charon_res['icmp']['rtt_ms']['p99']:<6.3f} | "
            f"{lwip_res['icmp']['rtt_ms']['median']:>5.3f} / {lwip_res['icmp']['rtt_ms']['p99']:<6.3f}"
        )
        print(
            f"  {'UDP RTT median / p99 (ms)':<30} | "
            f"{charon_res['udp_echo']['rtt_ms']['median']:>5.3f} / {charon_res['udp_echo']['rtt_ms']['p99']:<6.3f} | "
            f"{lwip_res['udp_echo']['rtt_ms']['median']:>5.3f} / {lwip_res['udp_echo']['rtt_ms']['p99']:<6.3f}"
        )
        print(
            f"  {'TCP 256 KiB bulk (Mbps)':<30} | "
            f"{charon_res['tcp_bulk_256k']['mbps']:>14.2f} | "
            f"{lwip_res['tcp_bulk_256k']['mbps']:>14.2f}"
        )
        print(
            f"  {'TCP 4x16 KiB concurrent (Mbps)':<30} | "
            f"{charon_res['tcp_concurrent_4x16k']['mbps']:>14.2f} | "
            f"{lwip_res['tcp_concurrent_4x16k']['mbps']:>14.2f}"
        )
        print(
            f"  {'TCP 32 KiB netem fault (Mbps)':<30} | "
            f"{charon_res['tcp_fault_netem_32k']['mbps']:>14.2f} | "
            f"{lwip_res['tcp_fault_netem_32k']['mbps']:>14.2f}"
        )
        print(
            f"  {'Process RSS (KiB)':<30} | "
            f"{charon_res['resources']['rss_kib']:>14d} | "
            f"{lwip_res['resources']['rss_kib']:>14d}"
        )
        print(
            f"  {'Process CPU time (s)':<30} | "
            f"{charon_res['resources']['cpu_s']:>14.3f} | "
            f"{lwip_res['resources']['cpu_s']:>14.3f}"
        )
    print("")
    for t in tests:
        st = "PASS" if t["passed"] else "FAIL"
        print(f"  [{st}] {t['name']}: {t['detail']}")
    print(f"Result: {sum(1 for t in tests if t['passed'])}/{len(tests)} passed")
    return 0 if report.get("passed", False) else 1


if __name__ == "__main__":
    sys.exit(main())
