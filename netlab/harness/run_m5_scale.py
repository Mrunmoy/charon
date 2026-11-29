#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Charon NetLab Milestone 5: Multi-Device Scale Orchestration & Resource Accounting.

Launches N independent `charon_device` processes (1 -> 200+, no hardcoded cap)
attached to an isolated Linux bridge (`br0`, `10.78.0.1/16`) inside a rootless
network namespace (`unshare -Unr`). Each device receives a unique MAC address,
IPv4 address, TAP interface, and deterministic seed.

Runs mixed concurrent TCP, UDP, and ICMP workloads across all N devices while
separately measuring host-side laboratory overhead (harness RSS & CPU) versus
Charon device overhead (per-device and aggregate RSS, CPU, packet pool high-
water mark, and zero-leak verification across all N devices).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import random
import resource
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any


def run_cmd(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        input=input_text,
        check=check,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def ensure_isolated_netns() -> None:
    if "--in-netns" in sys.argv:
        return
    os.execvp("unshare", ["unshare", "-Unr", sys.executable, *sys.argv, "--in-netns"])


def read_proc_rss_kib(pid: int) -> int:
    try:
        parts = Path(f"/proc/{pid}/statm").read_text(encoding="utf-8").split()
        if len(parts) < 2:
            return 0
        return (int(parts[1]) * os.sysconf("SC_PAGESIZE")) // 1024
    except (OSError, ValueError):
        return 0


def read_proc_cpu_s(pid: int) -> float:
    try:
        text = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
        rparen = text.rfind(")")
        if rparen < 0:
            return 0.0
        fields = text[rparen + 2 :].split()
        # fields[11] = utime, fields[12] = stime (0-indexed after state)
        if len(fields) < 13:
            return 0.0
        ticks = int(fields[11]) + int(fields[12])
        return ticks / float(os.sysconf("SC_CLK_TCK"))
    except (OSError, ValueError):
        return 0.0


def percentiles(values: list[float]) -> dict[str, float]:
    if not values:
        return {"min": 0.0, "median": 0.0, "p95": 0.0, "p99": 0.0, "max": 0.0}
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
        "max": round(s[-1], 3),
    }


def make_pattern(seed: int, length: int) -> bytes:
    rng = random.Random(seed)
    return rng.randbytes(length)


def tcp_echo_once(ip: str, port: int, payload: bytes, timeout_s: float = 15.0) -> tuple[bool, float, str]:
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    ok = False
    try:
        sock.connect((ip, port))
        view = memoryview(payload)
        sent = 0
        while sent < len(payload):
            n = sock.send(view[sent : sent + 1400])
            if n <= 0:
                return False, (time.monotonic() - t0) * 1000.0, "send returned 0"
            sent += n
        sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        recvd = 0
        while recvd < len(payload):
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            recvd += len(chunk)
        got = b"".join(chunks)
        if got != payload:
            return (
                False,
                (time.monotonic() - t0) * 1000.0,
                f"payload mismatch: got {len(got)}B expected {len(payload)}B",
            )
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


def udp_echo_burst(
    ip: str, port: int, seed: int, count: int, timeout_s: float = 2.0
) -> tuple[bool, list[float], str]:
    rng = random.Random(seed)
    rtts: list[float] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    try:
        for seq in range(count):
            sz = rng.randint(64, 512)
            payload = struct.pack("!I", seq) + rng.randbytes(sz - 4)
            t0 = time.monotonic()
            sock.sendto(payload, (ip, port))
            data, _ = sock.recvfrom(2048)
            rtt_ms = (time.monotonic() - t0) * 1000.0
            if data != payload:
                return False, rtts, f"udp seq={seq} mismatch ({len(data)}B vs {len(payload)}B)"
            rtts.append(rtt_ms)
        return True, rtts, "ok"
    except OSError as exc:
        return False, rtts, f"udp error after {len(rtts)}/{count}: {exc}"
    finally:
        sock.close()


@dataclass
class DeviceSpec:
    index: int
    tap: str
    mac: str
    ip: str
    seed: int
    ready_file: Path
    metrics_file: Path
    stderr_file: Path
    proc: subprocess.Popen[str] | None = None
    live_rss_kib: int = 0
    live_cpu_s: float = 0.0


def setup_bridge_topology(devices: list[DeviceSpec]) -> None:
    # Clean any stale interfaces from an earlier run in the same namespace.
    run_cmd(["ip", "link", "del", "br0"], check=False)
    del_lines = "".join(f"link del {d.tap}\n" for d in devices)
    if del_lines:
        run_cmd(["ip", "-force", "-batch", "-"], check=False, input_text=del_lines)

    run_cmd(["ip", "link", "set", "lo", "up"])
    run_cmd(
        [
            "ip",
            "link",
            "add",
            "br0",
            "type",
            "bridge",
            "stp_state",
            "0",
            "forward_delay",
            "0",
            "mcast_snooping",
            "0",
        ]
    )
    run_cmd(["ip", "addr", "add", "10.78.0.1/16", "dev", "br0"])
    run_cmd(["ip", "link", "set", "br0", "up"])

    # Create and enslave all TAP interfaces in one fast ip -batch invocation.
    batch_lines: list[str] = []
    for d in devices:
        batch_lines.append(f"tuntap add dev {d.tap} mode tap")
        batch_lines.append(f"link set {d.tap} master br0 up")
    run_cmd(["ip", "-batch", "-"], input_text="\n".join(batch_lines) + "\n")


def teardown_bridge_topology(devices: list[DeviceSpec]) -> None:
    del_lines = "".join(f"link del {d.tap}\n" for d in devices)
    if del_lines:
        run_cmd(["ip", "-force", "-batch", "-"], check=False, input_text=del_lines)
    run_cmd(["ip", "link", "del", "br0"], check=False)


def exercise_device(
    dev: DeviceSpec, tcp_bytes: int, udp_packets: int
) -> dict[str, Any]:
    udp_ok, udp_rtts, udp_msg = udp_echo_burst(dev.ip, 7000, dev.seed ^ 0xA5A5, udp_packets)

    tcp_ok = True
    tcp_msgs: list[str] = []
    tcp_latencies: list[float] = []
    tcp_verified = 0

    if dev.index % 3 == 0 and tcp_bytes >= 2048:
        # Exercise 2 concurrent TCP echo connections on every 3rd device.
        half = tcp_bytes // 2
        p1 = make_pattern(dev.seed ^ 0x1111, half)
        p2 = make_pattern(dev.seed ^ 0x2222, tcp_bytes - half)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as sub:
            f1 = sub.submit(tcp_echo_once, dev.ip, 7001, p1)
            f2 = sub.submit(tcp_echo_once, dev.ip, 7001, p2)
            for ok_i, lat_i, msg_i, sz_i in [(*f1.result(), len(p1)), (*f2.result(), len(p2))]:
                if ok_i:
                    tcp_latencies.append(lat_i)
                    tcp_verified += sz_i
                else:
                    tcp_ok = False
                    tcp_msgs.append(msg_i)
    else:
        payload = make_pattern(dev.seed ^ 0x3333, tcp_bytes)
        ok_i, lat_i, msg_i = tcp_echo_once(dev.ip, 7001, payload)
        if ok_i:
            tcp_latencies.append(lat_i)
            tcp_verified += len(payload)
        else:
            tcp_ok = False
            tcp_msgs.append(msg_i)

    return {
        "index": dev.index,
        "ip": dev.ip,
        "udp_ok": udp_ok,
        "udp_rtts": udp_rtts,
        "udp_msg": udp_msg,
        "tcp_ok": tcp_ok,
        "tcp_latencies": tcp_latencies,
        "tcp_verified": tcp_verified,
        "tcp_msg": "; ".join(tcp_msgs) if tcp_msgs else "ok",
    }


def main() -> int:
    ensure_isolated_netns()

    parser = argparse.ArgumentParser(description="Charon NetLab M5 Multi-Device Scale Orchestrator")
    parser.add_argument("--device-bin", required=True, help="Path to charon_device executable")
    parser.add_argument(
        "--devices",
        type=int,
        default=20,
        help="Number of independent virtual devices to launch (1..1023, Linux BR_MAX_PORTS limit; default: 20)",
    )
    parser.add_argument("--seed", type=int, default=42, help="Deterministic base seed")
    parser.add_argument(
        "--tcp-bytes",
        type=int,
        default=4096,
        help="Verified TCP echo payload bytes per device (default: 4096)",
    )
    parser.add_argument(
        "--udp-packets",
        type=int,
        default=8,
        help="Verified UDP echo datagrams per device (default: 8)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=32,
        help="Host-side concurrent workload worker threads (default: 32)",
    )
    parser.add_argument("--report-out", default="", help="Optional JSON report output path")
    parser.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if args.devices < 1 or args.devices > 1023:
        print("ERROR: --devices must be in [1, 1023] (single Linux bridge BR_MAX_PORTS limit)", file=sys.stderr)
        return 2
    if args.tcp_bytes < 1 or args.udp_packets < 1 or args.concurrency < 1:
        print("ERROR: --tcp-bytes, --udp-packets, and --concurrency must be >= 1", file=sys.stderr)
        return 2

    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device binary not found at {device_bin}", file=sys.stderr)
        return 2

    n_devices = args.devices
    tests: list[dict[str, Any]] = []
    report: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="charon-netlab-m5-") as tmp:
        tmp_dir = Path(tmp)
        devices: list[DeviceSpec] = []
        for i in range(n_devices):
            host_id = i + 2
            oct2 = (host_id >> 8) & 0xFF
            oct3 = host_id & 0xFF
            devices.append(
                DeviceSpec(
                    index=i,
                    tap=f"tap{i}",
                    mac=f"02:43:48:55:{oct2:02x}:{oct3:02x}",
                    ip=f"10.78.{oct2}.{oct3}",
                    seed=(args.seed * 1009 + i + 1) & 0xFFFFFFFF,
                    ready_file=tmp_dir / f"ready_{i}",
                    metrics_file=tmp_dir / f"metrics_{i}.json",
                    stderr_file=tmp_dir / f"stderr_{i}.log",
                )
            )

        try:
            t_setup_start = time.monotonic()
            setup_bridge_topology(devices)
            setup_elapsed_s = round(time.monotonic() - t_setup_start, 3)

            # Launch all N independent charon_device instances with file-backed stderr (no pipe buffer deadlock).
            t_launch_start = time.monotonic()
            for d in devices:
                with d.stderr_file.open("wb") as err_fp:
                    d.proc = subprocess.Popen(
                        [
                            str(device_bin),
                            "--tap",
                            d.tap,
                            "--mac",
                            d.mac,
                            "--ipv4",
                            d.ip,
                            "--mask",
                            "255.255.0.0",
                            "--gateway",
                            "10.78.0.1",
                            "--udp-echo-port",
                            "7000",
                            "--tcp-echo-port",
                            "7001",
                            "--seed",
                            str(d.seed),
                            "--ready-file",
                            str(d.ready_file),
                            "--metrics-out",
                            str(d.metrics_file),
                        ],
                        stdout=subprocess.DEVNULL,
                        stderr=err_fp,
                    )

            ready_timeout_s = max(15.0, 0.25 * n_devices)
            deadline = time.monotonic() + ready_timeout_s
            pending = set(range(n_devices))
            early_exits: list[str] = []

            while pending and time.monotonic() < deadline:
                done_now: list[int] = []
                for idx in list(pending):
                    d = devices[idx]
                    if d.ready_file.exists():
                        done_now.append(idx)
                    elif d.proc is not None and d.proc.poll() is not None:
                        err_txt = d.stderr_file.read_text(encoding="utf-8", errors="replace").strip()
                        early_exits.append(f"dev{idx}(rc={d.proc.returncode}): {err_txt}")
                        done_now.append(idx)
                for idx in done_now:
                    pending.remove(idx)
                if pending:
                    time.sleep(0.02)

            launch_elapsed_s = round(time.monotonic() - t_launch_start, 3)
            startup_ok = (len(pending) == 0) and (len(early_exits) == 0)
            tests.append(
                {
                    "name": "device_population_startup",
                    "passed": startup_ok,
                    "detail": (
                        f"{n_devices}/{n_devices} ready in {launch_elapsed_s}s "
                        f"(bridge+taps setup {setup_elapsed_s}s)"
                        if startup_ok
                        else f"not_ready={len(pending)} early_exits={early_exits[:3]}"
                    ),
                }
            )

            # Exercise mixed concurrent workloads across all N devices.
            udp_rtts_all: list[float] = []
            tcp_lats_all: list[float] = []
            udp_failures: list[str] = []
            tcp_failures: list[str] = []
            total_tcp_verified = 0

            t_work_start = time.monotonic()
            if startup_ok:
                workers = min(args.concurrency, n_devices)
                with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool_ex:
                    futs = [
                        pool_ex.submit(exercise_device, d, args.tcp_bytes, args.udp_packets)
                        for d in devices
                    ]
                    for fut in concurrent.futures.as_completed(futs):
                        res = fut.result()
                        if res["udp_ok"]:
                            udp_rtts_all.extend(res["udp_rtts"])
                        else:
                            udp_failures.append(f"dev{res['index']}({res['ip']}): {res['udp_msg']}")
                        if res["tcp_ok"]:
                            tcp_lats_all.extend(res["tcp_latencies"])
                            total_tcp_verified += res["tcp_verified"]
                        else:
                            tcp_failures.append(f"dev{res['index']}({res['ip']}): {res['tcp_msg']}")

            workload_elapsed_s = max(1e-6, time.monotonic() - t_work_start)

            # ICMP reachability spot-check across deterministic sample (all devices if N <= 20).
            rng_icmp = random.Random(args.seed ^ 0x55AA)
            sample_count = min(n_devices, 20)
            icmp_indices = sorted(rng_icmp.sample(range(n_devices), sample_count))
            icmp_failures: list[str] = []
            if startup_ok:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, sample_count)) as pex:
                    def ping_one(idx: int) -> tuple[int, bool]:
                        rc = subprocess.run(
                            ["ping", "-c", "1", "-W", "2", devices[idx].ip],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                        ).returncode
                        return idx, rc == 0

                    for idx, ok_p in pex.map(ping_one, icmp_indices):
                        if not ok_p:
                            icmp_failures.append(f"dev{idx}({devices[idx].ip})")

            # Brief settle so final Linux ACKs transition passive-close TCBs from LAST_ACK -> CLOSED.
            time.sleep(0.05)

            # Sample live per-device RSS & CPU while all N devices are still active.
            for d in devices:
                if d.proc is not None and d.proc.poll() is None:
                    d.live_rss_kib = read_proc_rss_kib(d.proc.pid)
                    d.live_cpu_s = read_proc_cpu_s(d.proc.pid)

            harness_rss_kib = read_proc_rss_kib(os.getpid())
            rusage = resource.getrusage(resource.RUSAGE_SELF)

            # Gracefully stop all N devices and collect metrics.
            for d in devices:
                if d.proc is not None and d.proc.poll() is None:
                    d.proc.send_signal(signal.SIGTERM)

            exit_failures: list[str] = []
            for d in devices:
                if d.proc is None:
                    continue
                try:
                    rc = d.proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    d.proc.kill()
                    rc = d.proc.wait(timeout=5.0)
                if rc != 0:
                    err_txt = d.stderr_file.read_text(encoding="utf-8", errors="replace").strip()
                    exit_failures.append(f"dev{d.index}(rc={rc}): {err_txt}")

            # Parse all N device metrics and check strict zero-leak invariants.
            leak_issues: list[str] = []
            tcp_stat_issues: list[str] = []
            udp_stat_issues: list[str] = []
            rss_samples: list[float] = []
            live_rss_total = 0
            total_dev_cpu_s = 0.0
            pool_min_worst: int | None = None
            pool_cap = 0

            for d in devices:
                total_dev_cpu_s += d.live_cpu_s
                live_rss_total += d.live_rss_kib
                if not d.metrics_file.exists():
                    leak_issues.append(f"dev{d.index}: missing metrics file")
                    continue
                try:
                    m = json.loads(d.metrics_file.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError, ValueError) as exc:
                    leak_issues.append(f"dev{d.index}: invalid metrics JSON: {exc}")
                    continue

                res_m = m.get("resources", {})
                rss_raw = res_m.get("rss_kib")
                if not isinstance(rss_raw, int) or rss_raw <= 0:
                    leak_issues.append(f"dev{d.index}: invalid device rss_kib={rss_raw!r}")
                else:
                    rss_samples.append(float(rss_raw))

                cap = int(m.get("pool_capacity", 0))
                avail_end = int(m.get("pool_available_end", -1))
                min_avail = int(m.get("pool_min_available", 0))
                pool_cap = max(pool_cap, cap)
                pool_min_worst = min_avail if pool_min_worst is None else min(pool_min_worst, min_avail)

                if avail_end != cap:
                    leak_issues.append(f"dev{d.index}: pool leak {avail_end}/{cap}")
                # Exactly 1 TCP LISTEN TCB (port 7001), 0 TCPv6, 1 UDP listener (port 7000), 0 UDPv6.
                if int(res_m.get("tcp_active_end", -1)) != 1:
                    leak_issues.append(f"dev{d.index}: tcp_active_end={res_m.get('tcp_active_end')} (expected 1)")
                if int(res_m.get("tcp6_active_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: tcp6_active_end={res_m.get('tcp6_active_end')} (expected 0)")
                if int(res_m.get("udp_bound_end", -1)) != 1:
                    leak_issues.append(f"dev{d.index}: udp_bound_end={res_m.get('udp_bound_end')} (expected 1)")
                if int(res_m.get("udp6_bound_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: udp6_bound_end={res_m.get('udp6_bound_end')} (expected 0)")
                if int(res_m.get("arp_pending_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: arp_pending_end={res_m.get('arp_pending_end')}")
                if int(res_m.get("dns_pending_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: dns_pending_end={res_m.get('dns_pending_end')}")
                if int(res_m.get("reassembly_active_end", -1)) != 0:
                    leak_issues.append(
                        f"dev{d.index}: reassembly_active_end={res_m.get('reassembly_active_end')}"
                    )
                if (
                    int(m.get("rx_errors", 0)) != 0
                    or int(m.get("arp_service_errors", 0)) != 0
                    or int(m.get("tcp_service_errors", 0)) != 0
                    or int(m.get("proto_service_errors", 0)) != 0
                ):
                    leak_issues.append(
                        f"dev{d.index}: errors rx={m.get('rx_errors')} "
                        f"arp={m.get('arp_service_errors')} tcp={m.get('tcp_service_errors')} "
                        f"proto={m.get('proto_service_errors')}"
                    )

                expected_tcp_conns = 2 if (d.index % 3 == 0 and args.tcp_bytes >= 2048) else 1
                te = m.get("tcp_echo", {})
                ts = m.get("tcp_stats", {})
                if (
                    int(te.get("overflow_drops", 0)) != 0
                    or int(te.get("slot_exhausted", 0)) != 0
                    or int(te.get("send_errors", 0)) != 0
                    or int(te.get("pause_errors", 0)) != 0
                    or int(te.get("close_errors", 0)) != 0
                    or int(ts.get("rx_bad_checksum", 0)) != 0
                    or int(te.get("accepted_conns", -1)) != expected_tcp_conns
                    or int(te.get("closed_conns", -1)) != expected_tcp_conns
                ):
                    tcp_stat_issues.append(
                        f"dev{d.index}: accepted={te.get('accepted_conns')}/{expected_tcp_conns} "
                        f"closed={te.get('closed_conns')}/{expected_tcp_conns} "
                        f"drops={te.get('overflow_drops')} bad_cksum={ts.get('rx_bad_checksum')}"
                    )

                ue = m.get("udp_echo", {})
                if int(ue.get("tx_errors", 0)) != 0 or int(ue.get("tx_datagrams", -1)) != args.udp_packets:
                    udp_stat_issues.append(
                        f"dev{d.index}: udp tx={ue.get('tx_datagrams')}/{args.udp_packets} "
                        f"err={ue.get('tx_errors')}"
                    )

            udp_ok_all = startup_ok and not udp_failures and not udp_stat_issues
            tcp_ok_all = startup_ok and not tcp_failures and not tcp_stat_issues
            icmp_ok_all = startup_ok and not icmp_failures
            zero_leak_ok = startup_ok and not exit_failures and not leak_issues

            udp_pct = percentiles(udp_rtts_all)
            tcp_pct = percentiles(tcp_lats_all)
            rss_pct = percentiles(rss_samples)
            agg_tcp_mbps = round((total_tcp_verified * 8.0) / (workload_elapsed_s * 1_000_000.0), 2)

            tests.append(
                {
                    "name": "udp_echo_scale",
                    "passed": udp_ok_all,
                    "detail": (
                        f"{len(udp_rtts_all)}/{n_devices * args.udp_packets} datagrams verified; "
                        f"RTT median={udp_pct['median']}ms p95={udp_pct['p95']}ms p99={udp_pct['p99']}ms"
                        if udp_ok_all
                        else f"failures={udp_failures[:3]} stat_issues={udp_stat_issues[:3]}"
                    ),
                }
            )
            tests.append(
                {
                    "name": "tcp_echo_scale",
                    "passed": tcp_ok_all,
                    "detail": (
                        f"{total_tcp_verified} bytes verified across {n_devices} devices "
                        f"({agg_tcp_mbps} Mbps agg); latency median={tcp_pct['median']}ms "
                        f"p95={tcp_pct['p95']}ms p99={tcp_pct['p99']}ms"
                        if tcp_ok_all
                        else f"failures={tcp_failures[:3]} stat_issues={tcp_stat_issues[:3]}"
                    ),
                }
            )
            tests.append(
                {
                    "name": "icmp_reachability_scale",
                    "passed": icmp_ok_all,
                    "detail": (
                        f"{sample_count}/{sample_count} sampled devices replied to ICMP echo"
                        if icmp_ok_all
                        else f"icmp_failures={icmp_failures[:5]}"
                    ),
                }
            )
            tests.append(
                {
                    "name": "zero_resource_leaks",
                    "passed": zero_leak_ok,
                    "detail": (
                        f"{n_devices}/{n_devices} clean exit, 0 pool/TCB/UDP/table leaks "
                        f"(worst pool min_avail={pool_min_worst}/{pool_cap}, "
                        f"dev RSS median={int(rss_pct['median'])} KiB total={int(sum(rss_samples))} KiB, "
                        f"harness RSS={harness_rss_kib} KiB)"
                        if zero_leak_ok
                        else f"exit_failures={exit_failures[:3]} leak_issues={leak_issues[:5]}"
                    ),
                }
            )

            overall_ok = all(t["passed"] for t in tests)
            report = {
                "suite": "m5_scale",
                "passed": overall_ok,
                "scale": {
                    "devices": n_devices,
                    "seed": args.seed,
                    "concurrency": args.concurrency,
                    "tcp_bytes_per_device": args.tcp_bytes,
                    "udp_packets_per_device": args.udp_packets,
                    "total_tcp_bytes_verified": total_tcp_verified,
                    "total_udp_datagrams_verified": len(udp_rtts_all),
                    "setup_elapsed_s": setup_elapsed_s,
                    "launch_elapsed_s": launch_elapsed_s,
                    "workload_elapsed_s": round(workload_elapsed_s, 3),
                    "aggregate_tcp_mbps": agg_tcp_mbps,
                },
                "latency_ms": {
                    "udp_rtt": udp_pct,
                    "tcp_transfer": tcp_pct,
                },
                "overhead": {
                    "harness": {
                        "rss_kib": harness_rss_kib,
                        "cpu_user_s": round(rusage.ru_utime, 3),
                        "cpu_sys_s": round(rusage.ru_stime, 3),
                    },
                    "charon_devices": {
                        "count": n_devices,
                        "rss_source": "device_self_statm_exit",
                        "rss_kib_min": int(rss_pct["min"]),
                        "rss_kib_median": int(rss_pct["median"]),
                        "rss_kib_p95": int(rss_pct["p95"]),
                        "rss_kib_max": int(rss_pct["max"]),
                        "rss_kib_total": int(sum(rss_samples)),
                        "live_rss_kib_total": live_rss_total,
                        "cpu_s_total": round(total_dev_cpu_s, 3),
                        "pool_min_available_worst": pool_min_worst or 0,
                        "pool_capacity": pool_cap,
                    },
                },
                "tests": tests,
            }
        finally:
            for d in devices:
                if d.proc is not None and d.proc.poll() is None:
                    d.proc.kill()
                    try:
                        d.proc.wait(timeout=3.0)
                    except subprocess.TimeoutExpired:
                        pass
            teardown_bridge_topology(devices)

    if args.report_out:
        out_path = Path(args.report_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== Charon NetLab M5 Scale ({n_devices} devices, seed={args.seed}) ===")
    for t in tests:
        st = "PASS" if t["passed"] else "FAIL"
        print(f"  [{st}] {t['name']}: {t['detail']}")
    print(f"Result: {sum(1 for t in tests if t['passed'])}/{len(tests)} passed")
    return 0 if report.get("passed", False) else 1


if __name__ == "__main__":
    sys.exit(main())
