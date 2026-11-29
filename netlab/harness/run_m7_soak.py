#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Charon NetLab Milestone 7: Continuous Soak Runner & Independent Watchdog.

Runs N independent `charon_device` processes on an isolated two-hop Linux bridge
(`veth1 <-> veth0 -- br0 -- tap0..tap{N-1}`) for a configurable duration
(e.g., 15s, 5m, 1h, 24h, or 0 for continuous until SIGINT/SIGTERM) while:
  1. Continuously cycling verified TCP echo streams and UDP echo bursts across
     all N devices with concurrent RX draining.
  2. Periodically injecting and clearing deterministic `tc netem` faults on
     `veth0` and recording every fault event with timestamps and parameters.
  3. Running an independent host-side watchdog thread that checks device
     liveness, stall/deadlock heartbeats, and RSS stability over time.
  4. Executing a clean post-soak recovery pass across all N devices followed by
     strict zero-leak verification on packet pools, TCBs, UDP bindings, and
     protocol tables.
"""

from __future__ import annotations

import argparse
import collections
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
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

NETLAB_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(NETLAB_DIR))

from faults.netem import FaultController  # noqa: E402


def parse_duration_s(spec: str) -> float:
    s = spec.strip().lower()
    if s == "0":
        return 0.0
    m = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)\s*(s|m|h|d)?", s)
    if not m:
        raise ValueError(f"invalid duration '{spec}' (expected e.g. 15s, 5m, 1h, 24h, or 0)")
    val = float(m.group(1))
    unit = m.group(2) or "s"
    mult = {"s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}[unit]
    return val * mult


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


@dataclass
class SoakDevice:
    index: int
    tap: str
    mac: str
    ip: str
    seed: int
    ready_file: Path
    metrics_file: Path
    stderr_file: Path
    proc: subprocess.Popen[Any] | None = None
    baseline_rss_kib: int = 0
    tcp_fault_window_errors: int = 0
    tcp_fault_window_conns: int = 0


def teardown_topology(devices: list[SoakDevice]) -> None:
    del_lines = "".join(f"link del {d.tap}\n" for d in devices)
    if del_lines:
        run_cmd(["ip", "-force", "-batch", "-"], check=False, input_text=del_lines)
    for dev in ("veth0", "veth1", "br0"):
        run_cmd(["ip", "link", "del", dev], check=False)


def setup_topology(devices: list[SoakDevice]) -> None:
    teardown_topology(devices)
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
    run_cmd(["ip", "link", "set", "br0", "up"])

    run_cmd(["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"])
    run_cmd(["ip", "link", "set", "veth0", "master", "br0", "up"])
    run_cmd(["ip", "addr", "add", "10.79.0.1/16", "dev", "veth1"])
    run_cmd(["ip", "link", "set", "veth1", "up"])

    batch_lines: list[str] = []
    for d in devices:
        batch_lines.append(f"tuntap add dev {d.tap} mode tap")
        batch_lines.append(f"link set {d.tap} master br0 up")
    run_cmd(["ip", "-batch", "-"], input_text="\n".join(batch_lines) + "\n")


def tcp_echo_verified(ip: str, port: int, seed: int, total_bytes: int, timeout_s: float = 8.0) -> tuple[bool, bool, float, str]:
    """Returns (ok, corrupted, elapsed_ms, msg)."""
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
                    return False, False, (time.monotonic() - t0) * 1000.0, "send returned 0"
                sent += n
            sock.shutdown(socket.SHUT_WR)
            rx_fut.result()

        if recv_err:
            return False, False, (time.monotonic() - t0) * 1000.0, recv_err[0]
        got = b"".join(recv_chunks)
        if got != payload:
            # Extra/duplicated bytes or any mismatched prefix is corruption; only a clean truncated prefix is a drop.
            corrupted = (len(got) > total_bytes) or (got != payload[: len(got)])
            return False, corrupted, (time.monotonic() - t0) * 1000.0, f"got={len(got)}B expected={total_bytes}B"
        ok = True
        return True, False, (time.monotonic() - t0) * 1000.0, "ok"
    except OSError as exc:
        return False, False, (time.monotonic() - t0) * 1000.0, str(exc)
    finally:
        if not ok:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
        sock.close()


def udp_echo_burst(ip: str, port: int, seed: int, count: int = 4, timeout_s: float = 1.5) -> tuple[bool, bool, int, str]:
    """Returns (ok, corrupted, verified_count, msg).

    Under tc/netem duplication or reordering, valid earlier datagrams from the
    same burst may arrive again; those are verified against their original
    payload and skipped rather than misclassified as data corruption.
    """
    rng = random.Random(seed)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    verified = 0
    sent_by_seq: dict[int, bytes] = {}
    try:
        for seq in range(count):
            pkt = struct.pack("!I", seq) + rng.randbytes(124)
            sent_by_seq[seq] = pkt
            sock.sendto(pkt, (ip, port))
            while True:
                got, _ = sock.recvfrom(2048)
                if len(got) < 4:
                    return False, True, verified, f"udp truncated len={len(got)}"
                got_seq = struct.unpack("!I", got[:4])[0]
                expected = sent_by_seq.get(got_seq)
                if expected is None or got != expected:
                    return False, True, verified, f"udp corruption seq={got_seq}"
                if got_seq == seq:
                    verified += 1
                    break
        return True, False, verified, "ok"
    except OSError as exc:
        return False, False, verified, str(exc)
    finally:
        sock.close()


def main() -> int:
    ensure_isolated_netns()

    parser = argparse.ArgumentParser(description="Charon NetLab M7 Continuous Soak & Watchdog")
    parser.add_argument("--device-bin", required=True, help="Path to charon_device executable")
    parser.add_argument("--devices", type=int, default=8, help="Virtual device count (1..1023, default: 8)")
    parser.add_argument("--duration", default="15s", help="Soak duration (e.g. 15s, 5m, 1h, 24h, or 0 for continuous)")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic seed")
    parser.add_argument("--fault-interval-s", type=float, default=5.0, help="Seconds between scheduled fault windows")
    parser.add_argument("--sample-interval-s", type=float, default=1.0, help="Watchdog sample interval in seconds")
    parser.add_argument("--stall-timeout-s", type=float, default=15.0, help="Watchdog stall timeout in seconds")
    parser.add_argument("--max-rss-drift-kib", type=int, default=4096, help="Max allowed per-device RSS growth over warm-up baseline (KiB)")
    parser.add_argument("--max-timeseries-samples", type=int, default=2000, help="Bounded ring-buffer cap for watchdog timeseries samples")
    parser.add_argument("--report-out", default="", help="Optional JSON report output path")
    parser.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    try:
        duration_s = parse_duration_s(args.duration)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.devices < 1 or args.devices > 1023:
        print("ERROR: --devices must be in [1, 1023]", file=sys.stderr)
        return 2

    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device not found at {device_bin}", file=sys.stderr)
        return 2

    stop_event = threading.Event()

    def _on_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _on_stop)
    signal.signal(signal.SIGTERM, _on_stop)

    n_devices = args.devices
    tests: list[dict[str, Any]] = []
    report: dict[str, Any] = {}

    with tempfile.TemporaryDirectory(prefix="charon-netlab-m7-") as tmp:
        tmp_dir = Path(tmp)
        devices: list[SoakDevice] = []
        for i in range(n_devices):
            host_id = i + 2
            oct2 = (host_id >> 8) & 0xFF
            oct3 = host_id & 0xFF
            devices.append(
                SoakDevice(
                    index=i,
                    tap=f"tap{i}",
                    mac=f"02:43:48:79:{oct2:02x}:{oct3:02x}",
                    ip=f"10.79.{oct2}.{oct3}",
                    seed=(args.seed * 2027 + i + 1) & 0xFFFFFFFF,
                    ready_file=tmp_dir / f"ready_{i}",
                    metrics_file=tmp_dir / f"metrics_{i}.json",
                    stderr_file=tmp_dir / f"stderr_{i}.log",
                )
            )

        faults: FaultController | None = None
        try:
            setup_topology(devices)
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
                            "10.79.0.1",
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

            deadline = time.monotonic() + max(15.0, 0.25 * n_devices)
            pending = set(range(n_devices))
            startup_errs: list[str] = []
            while pending and time.monotonic() < deadline:
                for idx in list(pending):
                    d = devices[idx]
                    if d.ready_file.exists():
                        pending.remove(idx)
                    elif d.proc is not None and d.proc.poll() is not None:
                        txt = d.stderr_file.read_text(encoding="utf-8", errors="replace").strip()
                        startup_errs.append(f"dev{idx}(rc={d.proc.returncode}): {txt}")
                        pending.remove(idx)
                if pending:
                    time.sleep(0.02)

            startup_ok = (len(pending) == 0) and (len(startup_errs) == 0)

            # Warm-up pass across all N devices before sampling baseline RSS so static packet
            # pool and TCB pages are faulted in before drift tracking begins.
            if startup_ok:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, n_devices)) as wex:
                    def warmup_dev(dev: SoakDevice) -> None:
                        udp_echo_burst(dev.ip, 7000, dev.seed ^ 0x1234, count=2, timeout_s=2.0)
                        tcp_echo_verified(dev.ip, 7001, dev.seed ^ 0x5678, 2048, timeout_s=5.0)

                    list(wex.map(warmup_dev, devices))

            for d in devices:
                if d.proc is not None and d.proc.poll() is None:
                    d.baseline_rss_kib = read_proc_rss_kib(d.proc.pid)

            # Shared state protected by lock for independent watchdog + traffic + fault threads.
            state_lock = threading.Lock()
            state: dict[str, Any] = {
                "tcp_bytes": 0,
                "tcp_conns": 0,
                "udp_pkts": 0,
                "corruptions": 0,
                "fault_window_errors": 0,
                "clean_window_errors": 0,
                "fault_active": False,
                "fault_cooldown_until": 0.0,
                "last_progress_ts": time.monotonic(),
                "tcp_latencies": [],
                "tcp_lat_seen": 0,
            }
            lat_rng = random.Random(args.seed ^ 0x7777)
            k_lat_reservoir = 5000
            watchdog_alerts: list[str] = []
            fatal_watchdog_abort = False
            rss_drifted_devs: set[int] = set()
            timeseries: collections.deque[dict[str, Any]] = collections.deque(
                maxlen=max(10, args.max_timeseries_samples)
            )
            faults = FaultController(seed=args.seed)
            t_soak_start = time.monotonic()

            def watchdog_loop() -> None:
                nonlocal fatal_watchdog_abort
                while not stop_event.is_set():
                    now = time.monotonic()
                    alive = 0
                    rss_vals: list[float] = []
                    for d in devices:
                        if d.proc is not None and d.proc.poll() is None:
                            alive += 1
                            rss = read_proc_rss_kib(d.proc.pid)
                            rss_vals.append(float(rss))
                            if (
                                d.baseline_rss_kib > 0
                                and (rss - d.baseline_rss_kib) > args.max_rss_drift_kib
                                and d.index not in rss_drifted_devs
                            ):
                                rss_drifted_devs.add(d.index)
                                watchdog_alerts.append(
                                    f"t={round(now - t_soak_start, 1)}s dev{d.index} RSS drift "
                                    f"{d.baseline_rss_kib}->{rss} KiB (limit +{args.max_rss_drift_kib} KiB)"
                                )
                        else:
                            rc = d.proc.returncode if d.proc is not None else -1
                            watchdog_alerts.append(
                                f"t={round(now - t_soak_start, 1)}s dev{d.index} crashed rc={rc}"
                            )
                            fatal_watchdog_abort = True
                            stop_event.set()
                            return

                    with state_lock:
                        tcp_b = state["tcp_bytes"]
                        udp_p = state["udp_pkts"]
                        stall_s = now - state["last_progress_ts"]
                        f_act = state["fault_active"]

                    if stall_s > args.stall_timeout_s:
                        watchdog_alerts.append(
                            f"t={round(now - t_soak_start, 1)}s watchdog stall detected ({round(stall_s, 1)}s)"
                        )
                        fatal_watchdog_abort = True
                        stop_event.set()
                        return

                    rss_p = percentiles(rss_vals)
                    timeseries.append(
                        {
                            "t_s": round(now - t_soak_start, 2),
                            "devices_alive": alive,
                            "total_tcp_bytes": tcp_b,
                            "total_udp_pkts": udp_p,
                            "rss_kib_median": int(rss_p["median"]),
                            "rss_kib_max": int(rss_p["max"]),
                            "rss_kib_total": int(sum(rss_vals)),
                            "harness_rss_kib": read_proc_rss_kib(os.getpid()),
                            "fault_active": f_act,
                        }
                    )
                    stop_event.wait(args.sample_interval_s)

            def fault_scheduler_loop() -> None:
                nonlocal fatal_watchdog_abort
                profiles = [
                    {"delay_ms": 8.0, "jitter_ms": 3.0, "loss_pct": 2.0},
                    {"delay_ms": 5.0, "duplicate_pct": 2.0, "reorder_pct": 5.0, "reorder_corr_pct": 25.0},
                    {"delay_ms": 10.0, "rate_kbit": 2048},
                    {"loss_pct": 100.0},
                ]
                idx_p = 0
                while not stop_event.is_set():
                    if stop_event.wait(args.fault_interval_s):
                        break
                    if duration_s > 0.0 and (time.monotonic() - t_soak_start) >= max(0.0, duration_s - 2.5):
                        break
                    prof = profiles[idx_p % len(profiles)]
                    idx_p += 1
                    try:
                        with state_lock:
                            state["fault_active"] = True
                        faults.apply_netem("veth0", **prof)
                        hold_s = 0.4 if prof.get("loss_pct") == 100.0 else 1.5
                        stop_event.wait(hold_s)
                    except Exception as exc:  # noqa: BLE001
                        watchdog_alerts.append(
                            f"t={round(time.monotonic() - t_soak_start, 1)}s fault scheduler error: {exc}"
                        )
                        fatal_watchdog_abort = True
                        stop_event.set()
                        break
                    finally:
                        try:
                            faults.clear_netem("veth0")
                        except Exception as exc:  # noqa: BLE001
                            watchdog_alerts.append(
                                f"t={round(time.monotonic() - t_soak_start, 1)}s clear_netem error: {exc}"
                            )
                            fatal_watchdog_abort = True
                            stop_event.set()
                        with state_lock:
                            state["fault_active"] = False
                            state["fault_cooldown_until"] = time.monotonic() + 1.5

            def traffic_worker(worker_id: int) -> None:
                rng = random.Random(args.seed ^ (worker_id * 7919 + 17))
                cycle = 0
                while not stop_event.is_set():
                    d = devices[(worker_id + cycle) % n_devices]
                    cycle += 1
                    sz = rng.choice([2048, 4096, 8192])
                    now_before = time.monotonic()
                    with state_lock:
                        fault_before = state["fault_active"] or (now_before < state["fault_cooldown_until"])
                    t_ok, t_corr, t_ms, _ = tcp_echo_verified(d.ip, 7001, (args.seed + cycle * 31 + worker_id) & 0xFFFFFFFF, sz)
                    u_ok, u_corr, u_cnt, _ = udp_echo_burst(d.ip, 7000, (args.seed + cycle * 97 + worker_id) & 0xFFFFFFFF, count=4)
                    now_after = time.monotonic()
                    with state_lock:
                        in_fault = fault_before or state["fault_active"] or (now_after < state["fault_cooldown_until"])
                        if t_corr or u_corr:
                            state["corruptions"] += 1
                        if t_ok:
                            state["tcp_bytes"] += sz
                            state["tcp_conns"] += 1
                            if in_fault:
                                d.tcp_fault_window_conns += 1
                            state["last_progress_ts"] = now_after
                            state["tcp_lat_seen"] += 1
                            seen = state["tcp_lat_seen"]
                            if seen <= k_lat_reservoir:
                                state["tcp_latencies"].append(t_ms)
                            else:
                                slot_idx = lat_rng.randrange(seen)
                                if slot_idx < k_lat_reservoir:
                                    state["tcp_latencies"][slot_idx] = t_ms
                        else:
                            if in_fault:
                                state["fault_window_errors"] += 1
                                d.tcp_fault_window_errors += 1
                            else:
                                state["clean_window_errors"] += 1
                        state["udp_pkts"] += u_cnt
                        if u_ok:
                            state["last_progress_ts"] = now_after
                        else:
                            if in_fault:
                                state["fault_window_errors"] += 1
                            else:
                                state["clean_window_errors"] += 1

            if startup_ok:
                wd_thread = threading.Thread(target=watchdog_loop, daemon=True)
                ft_thread = threading.Thread(target=fault_scheduler_loop, daemon=True)
                n_workers = min(8, n_devices)
                workers = [threading.Thread(target=traffic_worker, args=(w,), daemon=True) for w in range(n_workers)]

                wd_thread.start()
                ft_thread.start()
                for w in workers:
                    w.start()

                if duration_s > 0.0:
                    stop_event.wait(duration_s)
                    stop_event.set()
                else:
                    while not stop_event.is_set():
                        stop_event.wait(0.5)

                for w in workers:
                    w.join(timeout=10.0)
                ft_thread.join(timeout=5.0)
                wd_thread.join(timeout=5.0)
                faults.clear_netem("veth0")

            soak_elapsed_s = round(time.monotonic() - t_soak_start, 2)

            # Clean post-soak recovery verification across ALL N devices (skipped only on fatal crash/stall).
            recovery_failures: list[str] = []
            recovery_ran = startup_ok and not fatal_watchdog_abort
            if recovery_ran:
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, n_devices)) as rex:
                    def check_dev(dev: SoakDevice) -> tuple[int, bool, str]:
                        ok_u, _, _, msg_u = udp_echo_burst(dev.ip, 7000, dev.seed ^ 0xBEEF, count=4, timeout_s=2.0)
                        ok_t, _, _, msg_t = tcp_echo_verified(dev.ip, 7001, dev.seed ^ 0xCAFE, 4096, timeout_s=10.0)
                        if ok_u and ok_t:
                            return dev.index, True, "ok"
                        return dev.index, False, f"udp={msg_u} tcp={msg_t}"

                    for idx, ok_r, msg_r in rex.map(check_dev, devices):
                        if not ok_r:
                            recovery_failures.append(f"dev{idx}: {msg_r}")

            time.sleep(0.05)

            # Graceful shutdown & zero-leak verification.
            for d in devices:
                if d.proc is not None and d.proc.poll() is None:
                    d.proc.send_signal(signal.SIGTERM)

            exit_failures: list[str] = []
            leak_issues: list[str] = []
            pool_min_worst: int | None = None
            pool_cap = 0

            for d in devices:
                if d.proc is None:
                    continue
                try:
                    rc = d.proc.wait(timeout=10.0)
                except subprocess.TimeoutExpired:
                    d.proc.kill()
                    rc = d.proc.wait(timeout=5.0)
                if rc != 0:
                    txt = d.stderr_file.read_text(encoding="utf-8", errors="replace").strip()
                    exit_failures.append(f"dev{d.index}(rc={rc}): {txt}")
                    continue
                if not d.metrics_file.exists():
                    leak_issues.append(f"dev{d.index}: missing metrics file")
                    continue
                try:
                    m = json.loads(d.metrics_file.read_text(encoding="utf-8"))
                except (json.JSONDecodeError, OSError, ValueError) as exc:
                    leak_issues.append(f"dev{d.index}: invalid metrics JSON: {exc}")
                    continue

                res_m = m.get("resources", {})
                cap = int(m.get("pool_capacity", 0))
                avail_end = int(m.get("pool_available_end", -1))
                min_avail = int(m.get("pool_min_available", 0))
                pool_cap = max(pool_cap, cap)
                pool_min_worst = min_avail if pool_min_worst is None else min(pool_min_worst, min_avail)

                if avail_end != cap:
                    leak_issues.append(f"dev{d.index}: pool leak {avail_end}/{cap}")
                # Per-device TCP TCB bound: exact == 1 (LISTEN) unless this specific device ran
                # TCP traffic during a lossy/blackhole fault window (where a dropped final ACK or
                # RST can leave a bounded number of TCBs in LAST_ACK/retransmit backoff at exit).
                if d.tcp_fault_window_errors == 0 and d.tcp_fault_window_conns == 0:
                    max_tcp_active = 1
                else:
                    max_tcp_active = min(4, 1 + max(1, d.tcp_fault_window_errors))
                tcp_active_end = int(res_m.get("tcp_active_end", -1))
                if tcp_active_end < 1 or tcp_active_end > max_tcp_active:
                    leak_issues.append(
                        f"dev{d.index}: tcp_active_end={tcp_active_end} (expected 1..{max_tcp_active})"
                    )
                if int(res_m.get("tcp6_active_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: tcp6_active_end={res_m.get('tcp6_active_end')}")
                if int(res_m.get("udp_bound_end", -1)) != 1:
                    leak_issues.append(f"dev{d.index}: udp_bound_end={res_m.get('udp_bound_end')} (expected 1)")
                if int(res_m.get("udp6_bound_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: udp6_bound_end={res_m.get('udp6_bound_end')}")
                if int(res_m.get("arp_pending_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: arp_pending_end={res_m.get('arp_pending_end')}")
                if int(res_m.get("dns_pending_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: dns_pending_end={res_m.get('dns_pending_end')}")
                if int(res_m.get("reassembly_active_end", -1)) != 0:
                    leak_issues.append(f"dev{d.index}: reassembly_active_end={res_m.get('reassembly_active_end')}")
                rss_raw = res_m.get("rss_kib")
                if not isinstance(rss_raw, int) or rss_raw <= 0:
                    leak_issues.append(f"dev{d.index}: invalid rss_kib={rss_raw!r}")
                te = m.get("tcp_echo", {})
                ts = m.get("tcp_stats", {})
                if (
                    int(te.get("overflow_drops", 0)) != 0
                    or int(ts.get("rx_bad_checksum", 0)) != 0
                    or int(te.get("accepted_conns", -1)) != int(te.get("closed_conns", -2))
                ):
                    leak_issues.append(
                        f"dev{d.index}: accepted={te.get('accepted_conns')} closed={te.get('closed_conns')} "
                        f"overflow_drops={te.get('overflow_drops')} bad_cksum={ts.get('rx_bad_checksum')}"
                    )

            watchdog_ok = startup_ok and not watchdog_alerts
            traffic_ok = (
                startup_ok
                and state["tcp_bytes"] > 0
                and state["udp_pkts"] > 0
                and state["corruptions"] == 0
                and state["clean_window_errors"] == 0
            )
            recovery_ok = recovery_ran and not recovery_failures
            zero_leak_ok = startup_ok and not exit_failures and not leak_issues

            tcp_pct = percentiles(state["tcp_latencies"])

            tests.append(
                {
                    "name": "soak_watchdog_health",
                    "passed": watchdog_ok,
                    "detail": (
                        f"{n_devices}/{n_devices} alive for {soak_elapsed_s}s, 0 crashes, 0 stalls, 0 RSS drift "
                        f"({len(timeseries)} samples, {len(faults.timeline())} fault events)"
                        if watchdog_ok
                        else f"startup_errs={startup_errs[:2]} alerts={watchdog_alerts[:3]}"
                    ),
                }
            )
            tests.append(
                {
                    "name": "soak_continuous_traffic",
                    "passed": traffic_ok,
                    "detail": (
                        f"{state['tcp_bytes']} TCP B ({state['tcp_conns']} conns) + {state['udp_pkts']} UDP pkts "
                        f"verified, {state['corruptions']} corruptions (fault_window_errs={state['fault_window_errors']}, "
                        f"clean_errs={state['clean_window_errors']}/0, TCP p50={tcp_pct['median']}ms p99={tcp_pct['p99']}ms)"
                    ),
                }
            )
            tests.append(
                {
                    "name": "soak_post_fault_recovery",
                    "passed": recovery_ok,
                    "detail": (
                        f"{n_devices}/{n_devices} devices verified healthy after all fault windows cleared"
                        if recovery_ok
                        else (
                            "skipped (fatal watchdog alert)"
                            if not recovery_ran
                            else f"recovery_failures={recovery_failures[:5]}"
                        )
                    ),
                }
            )
            tests.append(
                {
                    "name": "soak_zero_resource_leaks",
                    "passed": zero_leak_ok,
                    "detail": (
                        f"{n_devices}/{n_devices} clean exit, 0 pool/TCB/UDP/table leaks "
                        f"(worst pool min_avail={pool_min_worst}/{pool_cap})"
                        if zero_leak_ok
                        else f"exit_failures={exit_failures[:3]} leak_issues={leak_issues[:5]}"
                    ),
                }
            )

            overall_ok = all(t["passed"] for t in tests)
            report = {
                "suite": "m7_soak",
                "passed": overall_ok,
                "soak": {
                    "devices": n_devices,
                    "duration_requested": args.duration,
                    "elapsed_s": soak_elapsed_s,
                    "seed": args.seed,
                    "total_tcp_bytes_verified": state["tcp_bytes"],
                    "total_tcp_conns_verified": state["tcp_conns"],
                    "total_udp_pkts_verified": state["udp_pkts"],
                    "corruptions": state["corruptions"],
                    "fault_window_errors": state["fault_window_errors"],
                    "clean_window_errors": state["clean_window_errors"],
                    "tcp_latency_ms": tcp_pct,
                    "pool_min_available_worst": pool_min_worst or 0,
                    "pool_capacity": pool_cap,
                },
                "fault_timeline": faults.timeline(),
                "timeseries": list(timeseries),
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
            teardown_topology(devices)

    if args.report_out:
        out = Path(args.report_out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"\n=== Charon NetLab M7 Soak ({n_devices} devices, {args.duration}, seed={args.seed}) ===")
    for t in tests:
        st = "PASS" if t["passed"] else "FAIL"
        print(f"  [{st}] {t['name']}: {t['detail']}")
    print(f"Result: {sum(1 for t in tests if t['passed'])}/{len(tests)} passed")
    return 0 if report.get("passed", False) else 1


if __name__ == "__main__":
    sys.exit(main())
