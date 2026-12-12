#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Concurrent 8-hour endurance orchestrator for Charon physical Ethernet targets.

Runs sustained mixed traffic concurrently:
  - Bidirectional TCP stream with sequence numbers + CRC32 integrity verification
  - Bidirectional UDP stream with sequence numbers + CRC32 integrity verification
  - Periodic fragmented ICMPv4 (3000B) & ICMPv6 Echo
  - Periodic HTTP /status polling (tracks pools, stack HWM, heap allocs, uptime/reboots)
  - Periodic HTTPS TLS verification
  - Periodic TCP connection churn
  - Periodic controlled link bounces (default every 30 min) with recovery latency tracking
  - Periodic pool-exhaustion checks (default every 30 min, staggered)
  - Concurrent UART log capture & fault keyword detection

Writes periodic checkpoints (default every 15 min) with monotonic elapsed duration,
firmware SHA-256, git revision, and full cumulative accounting.
"""

from __future__ import annotations

import argparse
import json
import signal
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    from .common import (
        DEFAULT_BOARD_HTTP_PORT,
        DEFAULT_BOARD_HTTPS_PORT,
        DEFAULT_BOARD_TCP_ECHO_PORT,
        DEFAULT_BOARD_UDP_ECHO_PORT,
        DEFAULT_IFACE,
        FRAME_OVERHEAD,
        UartCapture,
        build_framed_packet,
        extract_telemetry_fields,
        git_revision,
        http_get_json,
        http_post_json,
        recv_exact,
        sha256_file,
        utc_now_iso,
        verify_framed_packet,
        write_json,
    )
except ImportError:
    from common import (  # type: ignore
        DEFAULT_BOARD_HTTP_PORT,
        DEFAULT_BOARD_HTTPS_PORT,
        DEFAULT_BOARD_TCP_ECHO_PORT,
        DEFAULT_BOARD_UDP_ECHO_PORT,
        DEFAULT_IFACE,
        FRAME_OVERHEAD,
        UartCapture,
        build_framed_packet,
        extract_telemetry_fields,
        git_revision,
        http_get_json,
        http_post_json,
        recv_exact,
        sha256_file,
        utc_now_iso,
        verify_framed_packet,
        write_json,
    )


def render_endurance_markdown(report: Dict[str, Any]) -> str:
    """Render endurance_report.json into a human-readable Markdown summary."""
    meta = report.get("metadata", {})
    acct = report.get("accounting", {})
    verdict = report.get("verdict", {})
    lines = [
        f"# Charon Endurance Qualification Summary — {meta.get('board', 'unknown')}",
        "",
        f"- **Verdict**: **{verdict.get('status', 'UNKNOWN')}** ({verdict.get('reason', '')})",
        f"- **Target**: `{meta.get('ip4')}` (IPv6 LL: `{meta.get('ip6_ll')}`) on `{meta.get('iface')}`",
        f"- **Elapsed (Monotonic)**: `{report.get('elapsed_monotonic_s')} s` (target: `{meta.get('target_duration_s')} s`)",
        f"- **Git Revision**: `{meta.get('git_revision')}`",
        f"- **Firmware SHA-256**: `{meta.get('firmware_sha256')}`",
        "",
        "## Cumulative Accounting",
        "",
        "| Metric | Value |",
        "| :--- | :---: |",
        f"| TCP Packets Sent / Verified | `{acct.get('tcp_packets_sent')}` / `{acct.get('tcp_packets_verified')}` |",
        f"| UDP Packets Sent / Verified | `{acct.get('udp_packets_sent')}` / `{acct.get('udp_packets_verified')}` |",
        f"| Total Bytes Sent / Recv | `{acct.get('bytes_sent')}` / `{acct.get('bytes_recv')}` |",
        f"| TCP Connections Opened / Closed | `{acct.get('connections_opened')}` / `{acct.get('connections_closed')}` |",
        f"| Integrity Errors (must be 0) | `{acct.get('integrity_errors')}` |",
        f"| Resource Leaks Detected (must be 0) | `{acct.get('resource_leaks')}` |",
        f"| Heap Alloc Count Max (must be 0) | `{acct.get('heap_alloc_max')}` |",
        f"| Unexpected Reboots (must be 0) | `{acct.get('unexpected_reboots')}` |",
        f"| Stack HWM (bytes) | `{acct.get('stack_hwm_max_bytes')}` |",
        f"| Pool Free Baseline / Min / Latest | `{acct.get('pool_free_baseline')}` / `{acct.get('pool_free_min')}` / `{acct.get('pool_free_latest')}` |",
        f"| Link Bounces Triggered / Recovered | `{acct.get('link_bounces_triggered')}` / `{acct.get('link_bounces_recovered')}` |",
        f"| Pool Exhaust Checks OK / Total | `{acct.get('pool_checks_ok')}` / `{acct.get('pool_checks_total')}` |",
        f"| HTTPS Checks OK / Total | `{acct.get('https_checks_ok')}` / `{acct.get('https_checks_total')}` |",
        f"| Fragmented ICMPv4 OK / Total | `{acct.get('icmp4_frag_ok')}` / `{acct.get('icmp4_frag_total')}` |",
        f"| ICMPv6 OK / Total | `{acct.get('icmp6_ok')}` / `{acct.get('icmp6_total')}` |",
        "",
    ]
    return "\n".join(lines)


class EnduranceOrchestrator:
    """Coordinates concurrent endurance workers, checkpointing, and UART logging."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.out_dir = Path(args.out)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.board_http_base = f"http://{args.ip4}:{args.board_http_port}"
        self.ca_cert = Path(__file__).resolve().parent / "certs" / "ca.crt"

        self.stop_event = threading.Event()
        self.bounce_in_progress = threading.Event()
        self._lock = threading.Lock()
        self._t_start = 0.0
        self._firmware_sha256 = sha256_file(Path(args.firmware_bin)) if args.firmware_bin else None
        self._git_rev = git_revision(Path(__file__).resolve().parent)

        self.acct: Dict[str, Any] = {
            "tcp_packets_sent": 0,
            "tcp_packets_verified": 0,
            "udp_packets_sent": 0,
            "udp_packets_verified": 0,
            "bytes_sent": 0,
            "bytes_recv": 0,
            "connections_opened": 0,
            "connections_closed": 0,
            "integrity_errors": 0,
            "transport_reconnects": 0,
            "icmp4_frag_total": 0,
            "icmp4_frag_ok": 0,
            "icmp6_total": 0,
            "icmp6_ok": 0,
            "status_polls_total": 0,
            "status_polls_ok": 0,
            "https_checks_total": 0,
            "https_checks_ok": 0,
            "churn_cycles_total": 0,
            "churn_cycles_ok": 0,
            "link_bounces_triggered": 0,
            "link_bounces_recovered": 0,
            "link_recovery_ms_samples": [],
            "pool_checks_total": 0,
            "pool_checks_ok": 0,
            "pool_free_baseline": None,
            "pool_free_min": None,
            "pool_free_latest": None,
            "resource_leaks": 0,
            "stack_hwm_max_bytes": None,
            "heap_alloc_max": 0,
            "unexpected_reboots": 0,
            "last_uptime_ms": None,
            "errors_log": [],
        }

        self.uart: Optional[UartCapture] = None
        if args.uart:
            self.uart = UartCapture(args.uart, self.out_dir / "uart.log", baud=args.baud)

    def _inc(self, key: str, delta: int = 1) -> None:
        with self._lock:
            self.acct[key] += delta

    def _log_error(self, msg: str) -> None:
        with self._lock:
            if len(self.acct["errors_log"]) < 200:
                self.acct["errors_log"].append(f"[{utc_now_iso()}] {msg}")

    # --- Workers ---

    def _tcp_stream_worker(self) -> None:
        seq = 1
        while not self.stop_event.is_set():
            if self.bounce_in_progress.is_set():
                time.sleep(0.25)
                continue
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(5.0)
                sock.connect((self.args.ip4, self.args.board_tcp_echo_port))
                self._inc("connections_opened")
                while not self.stop_event.is_set() and not self.bounce_in_progress.is_set():
                    payload_len = 256 + ((seq * 73) % 1024)
                    pkt = build_framed_packet(seq, payload_len)
                    sock.sendall(pkt)
                    with self._lock:
                        self.acct["tcp_packets_sent"] += 1
                        self.acct["bytes_sent"] += len(pkt)
                    echo = recv_exact(sock, len(pkt), deadline=time.monotonic() + 5.0)
                    with self._lock:
                        self.acct["bytes_recv"] += len(echo)
                    ok, reason, _ = verify_framed_packet(echo, expected_seq=seq)
                    if ok:
                        self._inc("tcp_packets_verified")
                    else:
                        self._inc("integrity_errors")
                        self._log_error(f"tcp_stream integrity error seq={seq}: {reason}")
                    seq += 1
                    time.sleep(0.05)
            except Exception as exc:
                if not self.bounce_in_progress.is_set() and not self.stop_event.is_set():
                    self._inc("transport_reconnects")
                    self._log_error(f"tcp_stream reconnect: {exc}")
                time.sleep(0.5)
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
                    self._inc("connections_closed")

    def _udp_stream_worker(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1.5)
        seq = 1
        try:
            while not self.stop_event.is_set():
                if self.bounce_in_progress.is_set():
                    time.sleep(0.25)
                    continue
                payload_len = 64 + ((seq * 97) % 1024)
                pkt = build_framed_packet(seq, payload_len)
                try:
                    sock.sendto(pkt, (self.args.ip4, self.args.board_udp_echo_port))
                    with self._lock:
                        self.acct["udp_packets_sent"] += 1
                        self.acct["bytes_sent"] += len(pkt)
                    echo, _ = sock.recvfrom(4096)
                    with self._lock:
                        self.acct["bytes_recv"] += len(echo)
                    ok, reason, _ = verify_framed_packet(echo, expected_seq=seq)
                    if ok:
                        self._inc("udp_packets_verified")
                    else:
                        self._inc("integrity_errors")
                        self._log_error(f"udp_stream integrity error seq={seq}: {reason}")
                except socket.timeout:
                    pass
                except Exception as exc:
                    if not self.bounce_in_progress.is_set():
                        self._log_error(f"udp_stream error: {exc}")
                seq += 1
                time.sleep(0.05)
        finally:
            sock.close()

    def _icmp_worker(self) -> None:
        while not self.stop_event.is_set():
            if not self.bounce_in_progress.is_set():
                # Fragmented ICMPv4 (3000B)
                self._inc("icmp4_frag_total")
                proc = subprocess.run(
                    ["ping", "-I", self.args.iface, "-c", "2", "-W", "2", "-s", "3000", self.args.ip4],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0:
                    self._inc("icmp4_frag_ok")

                # ICMPv6 link-local if provided
                if self.args.ip6_ll:
                    self._inc("icmp6_total")
                    dest6 = (
                        f"{self.args.ip6_ll}%{self.args.iface}"
                        if self.args.ip6_ll.lower().startswith("fe80:")
                        else self.args.ip6_ll
                    )
                    proc6 = subprocess.run(
                        ["ping", "-6", "-c", "2", "-W", "2", dest6],
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    if proc6.returncode == 0:
                        self._inc("icmp6_ok")

            self.stop_event.wait(30.0)

    def _status_worker(self) -> None:
        while not self.stop_event.is_set():
            if not self.bounce_in_progress.is_set():
                self._inc("status_polls_total")
                try:
                    code, raw = http_get_json(f"{self.board_http_base}/status", timeout=4.0)
                    if code == 200:
                        self._inc("status_polls_ok")
                        t = extract_telemetry_fields(raw)
                        with self._lock:
                            pf = t.get("pool_free")
                            if pf is not None:
                                if self.acct["pool_free_baseline"] is None:
                                    self.acct["pool_free_baseline"] = pf
                                if self.acct["pool_free_min"] is None or pf < self.acct["pool_free_min"]:
                                    self.acct["pool_free_min"] = pf
                                self.acct["pool_free_latest"] = pf

                            hwm = t.get("stack_hwm_bytes")
                            if hwm is not None:
                                if self.acct["stack_hwm_max_bytes"] is None or hwm > self.acct["stack_hwm_max_bytes"]:
                                    self.acct["stack_hwm_max_bytes"] = hwm

                            heap = t.get("heap_alloc_count")
                            if heap is not None and heap > self.acct["heap_alloc_max"]:
                                self.acct["heap_alloc_max"] = heap

                            up = t.get("uptime_ms")
                            if up is not None:
                                prev = self.acct["last_uptime_ms"]
                                if prev is not None and up < prev:
                                    self.acct["unexpected_reboots"] += 1
                                    self.acct["errors_log"].append(
                                        f"[{utc_now_iso()}] unexpected reboot detected: uptime {prev} -> {up}"
                                    )
                                self.acct["last_uptime_ms"] = up
                except Exception:
                    pass
            self.stop_event.wait(10.0)

    def _https_worker(self) -> None:
        while not self.stop_event.is_set():
            if not self.bounce_in_progress.is_set():
                self._inc("https_checks_total")
                try:
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.load_verify_locations(cafile=str(self.ca_cert))
                    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                    ctx.check_hostname = True
                    raw_sock = socket.create_connection(
                        (self.args.ip4, self.args.board_https_port), timeout=6.0
                    )
                    with ctx.wrap_socket(raw_sock, server_hostname="charon-device.test.local") as tls_sock:
                        tls_sock.sendall(
                            b"GET /status HTTP/1.1\r\nHost: charon-device.test.local\r\nConnection: close\r\n\r\n"
                        )
                        resp = tls_sock.recv(4096)
                        if b"200 OK" in resp.split(b"\r\n", 1)[0]:
                            self._inc("https_checks_ok")
                except Exception as exc:
                    if not self.bounce_in_progress.is_set():
                        self._log_error(f"https_check error: {exc}")
            self.stop_event.wait(60.0)

    def _churn_worker(self) -> None:
        cycle = 0
        while not self.stop_event.is_set():
            if not self.bounce_in_progress.is_set():
                cycle += 1
                self._inc("churn_cycles_total")
                ok_all = True
                for i in range(4):
                    sock: Optional[socket.socket] = None
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(4.0)
                        sock.connect((self.args.ip4, self.args.board_tcp_echo_port))
                        self._inc("connections_opened")
                        seq = (cycle << 4) | i
                        pkt = build_framed_packet(seq, 256)
                        sock.sendall(pkt)
                        echo = recv_exact(sock, len(pkt), deadline=time.monotonic() + 4.0)
                        valid, reason, _ = verify_framed_packet(echo, expected_seq=seq)
                        if not valid:
                            self._inc("integrity_errors")
                            self._log_error(f"churn integrity error: {reason}")
                            ok_all = False
                    except Exception:
                        ok_all = False
                    finally:
                        if sock is not None:
                            try:
                                sock.close()
                            except OSError:
                                pass
                            self._inc("connections_closed")
                if ok_all:
                    self._inc("churn_cycles_ok")
            self.stop_event.wait(30.0)

    def _maintenance_worker(self) -> None:
        """Periodically triggers controlled link bounces & pool-exhaustion checks."""
        next_bounce = time.monotonic() + self.args.link_bounce_interval
        next_pool = time.monotonic() + max(60.0, self.args.pool_check_interval / 2.0)

        while not self.stop_event.is_set():
            now = time.monotonic()
            if self.args.link_bounce_interval > 0 and now >= next_bounce:
                next_bounce = now + self.args.link_bounce_interval
                self._do_link_bounce()
            elif self.args.pool_check_interval > 0 and now >= next_pool:
                next_pool = now + self.args.pool_check_interval
                self._do_pool_check()
            self.stop_event.wait(5.0)

    def _do_link_bounce(self) -> None:
        self.bounce_in_progress.set()
        self._inc("link_bounces_triggered")
        try:
            http_post_json(f"{self.board_http_base}/cmd/link_bounce", {}, timeout=5.0)
        except Exception:
            pass
        t0 = time.monotonic()
        recovered = False
        while time.monotonic() - t0 < 30.0 and not self.stop_event.is_set():
            time.sleep(0.5)
            try:
                sc, _ = http_get_json(f"{self.board_http_base}/status", timeout=1.5)
                if sc == 200 and (time.monotonic() - t0) > 1.0:
                    rec_ms = round((time.monotonic() - t0) * 1000.0, 1)
                    with self._lock:
                        self.acct["link_bounces_recovered"] += 1
                        self.acct["link_recovery_ms_samples"].append(rec_ms)
                    recovered = True
                    break
            except Exception:
                pass
        if not recovered:
            self._log_error("link bounce did not recover within 30s")
        self.bounce_in_progress.clear()

    def _do_pool_check(self) -> None:
        self._inc("pool_checks_total")
        try:
            _, pre_raw = http_get_json(f"{self.board_http_base}/status", timeout=4.0)
            pre = extract_telemetry_fields(pre_raw)
            code, _ = http_post_json(f"{self.board_http_base}/cmd/pool_exhaust", {}, timeout=15.0)
            time.sleep(1.0)
            _, post_raw = http_get_json(f"{self.board_http_base}/status", timeout=4.0)
            post = extract_telemetry_fields(post_raw)
            if code == 200 and (
                pre["pool_free"] is None
                or post["pool_free"] is None
                or post["pool_free"] >= pre["pool_free"]
            ):
                self._inc("pool_checks_ok")
            else:
                self._inc("resource_leaks")
                self._log_error(
                    f"pool leak after pool_exhaust: {pre['pool_free']} -> {post['pool_free']}"
                )
        except Exception as exc:
            self._log_error(f"pool_check error: {exc}")

    # --- Checkpointing & Reporting ---

    def _build_snapshot(self, is_final: bool = False) -> Dict[str, Any]:
        elapsed = round(time.monotonic() - self._t_start, 2)
        with self._lock:
            acct_copy = json.loads(json.dumps(self.acct))
        uart_snap = self.uart.snapshot() if self.uart is not None else None

        # Evaluate final leak condition against baseline pool_free
        leaks = acct_copy["resource_leaks"]
        base_pf = acct_copy["pool_free_baseline"]
        latest_pf = acct_copy["pool_free_latest"]
        if is_final and base_pf is not None and latest_pf is not None and latest_pf < base_pf:
            # Allow brief in-flight tolerance of 0 when workers stopped
            leaks += 1
            acct_copy["resource_leaks"] = leaks

        uart_faults = uart_snap["fault_count"] if uart_snap else 0
        fail_reasons: List[str] = []
        if acct_copy["integrity_errors"] > 0:
            fail_reasons.append(f"integrity_errors={acct_copy['integrity_errors']}")
        if leaks > 0:
            fail_reasons.append(f"resource_leaks={leaks}")
        if acct_copy["heap_alloc_max"] > 0:
            fail_reasons.append(f"heap_alloc_max={acct_copy['heap_alloc_max']}")
        if acct_copy["unexpected_reboots"] > 0:
            fail_reasons.append(f"unexpected_reboots={acct_copy['unexpected_reboots']}")
        if uart_faults > 0:
            fail_reasons.append(f"uart_faults={uart_faults}")

        verdict = {
            "status": "PASS" if not fail_reasons else "FAIL",
            "reason": "0 integrity errors, 0 leaks, 0 heap allocs, 0 faults"
            if not fail_reasons
            else ", ".join(fail_reasons),
        }

        return {
            "schema_version": 1,
            "checkpoint_type": "final" if is_final else "periodic",
            "timestamp_utc": utc_now_iso(),
            "elapsed_monotonic_s": elapsed,
            "metadata": {
                "board": self.args.board,
                "ip4": self.args.ip4,
                "ip6_ll": self.args.ip6_ll,
                "iface": self.args.iface,
                "target_duration_s": self.args.duration_seconds,
                "checkpoint_interval_s": self.args.checkpoint_interval,
                "git_revision": self._git_rev,
                "firmware_sha256": self._firmware_sha256,
            },
            "accounting": acct_copy,
            "uart": uart_snap,
            "verdict": verdict,
        }

    def _write_checkpoint(self, is_final: bool = False) -> Dict[str, Any]:
        snap = self._build_snapshot(is_final=is_final)
        with (self.out_dir / "checkpoints.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(snap) + "\n")
        write_json(self.out_dir / "latest_checkpoint.json", snap)
        a = snap["accounting"]
        print(
            f"[{snap['timestamp_utc']}] t={snap['elapsed_monotonic_s']:.1f}s "
            f"tcp={a['tcp_packets_verified']}/{a['tcp_packets_sent']} "
            f"udp={a['udp_packets_verified']}/{a['udp_packets_sent']} "
            f"err={a['integrity_errors']} leaks={a['resource_leaks']} "
            f"heap={a['heap_alloc_max']} hwm={a['stack_hwm_max_bytes']}"
        )
        return snap

    def run(self) -> Dict[str, Any]:
        self._t_start = time.monotonic()
        if self.uart is not None:
            self.uart.start()

        def _on_sig(_signum: int, _frame: Any) -> None:
            self.stop_event.set()

        signal.signal(signal.SIGINT, _on_sig)
        signal.signal(signal.SIGTERM, _on_sig)

        workers = [
            threading.Thread(target=self._tcp_stream_worker, name="endurance-tcp", daemon=True),
            threading.Thread(target=self._udp_stream_worker, name="endurance-udp", daemon=True),
            threading.Thread(target=self._icmp_worker, name="endurance-icmp", daemon=True),
            threading.Thread(target=self._status_worker, name="endurance-status", daemon=True),
            threading.Thread(target=self._https_worker, name="endurance-https", daemon=True),
            threading.Thread(target=self._churn_worker, name="endurance-churn", daemon=True),
            threading.Thread(target=self._maintenance_worker, name="endurance-maint", daemon=True),
        ]

        print(
            f"=== Charon Endurance Run: {self.args.board} ({self.args.ip4}) "
            f"duration={self.args.duration_seconds}s checkpoint={self.args.checkpoint_interval}s ==="
        )
        for w in workers:
            w.start()

        next_ckpt = time.monotonic() + self.args.checkpoint_interval
        end_time = self._t_start + self.args.duration_seconds

        try:
            while not self.stop_event.is_set() and time.monotonic() < end_time:
                now = time.monotonic()
                if now >= next_ckpt:
                    self._write_checkpoint(is_final=False)
                    next_ckpt = now + self.args.checkpoint_interval
                self.stop_event.wait(min(1.0, max(0.05, end_time - now)))
        finally:
            self.stop_event.set()
            for w in workers:
                w.join(timeout=5.0)
            if self.uart is not None:
                self.uart.stop()

        final_report = self._write_checkpoint(is_final=True)
        write_json(self.out_dir / "endurance_report.json", final_report)
        md = render_endurance_markdown(final_report)
        (self.out_dir / "endurance_summary.md").write_text(md, encoding="utf-8")
        print(f"=== Endurance Final Verdict: {final_report['verdict']['status']} ===")
        print(f"Report written to: {self.out_dir / 'endurance_report.json'}")
        return final_report


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run Charon concurrent endurance qualification campaign.")
    p.add_argument("--board", required=True, help="Board identifier")
    p.add_argument("--ip4", required=True, help="Target board IPv4 address")
    p.add_argument("--ip6-ll", default=None, help="Target board IPv6 link-local address")
    p.add_argument("--iface", default=DEFAULT_IFACE, help="Host wired Ethernet interface")
    p.add_argument("--uart", default=None, help="Optional UART device path for concurrent capture")
    p.add_argument("--baud", type=int, default=115200, help="UART baud rate")
    p.add_argument("--duration-seconds", type=int, default=28800, help="Total endurance duration (default 8h=28800s)")
    p.add_argument("--checkpoint-interval", type=int, default=900, help="Checkpoint interval seconds (default 15m=900s)")
    p.add_argument("--link-bounce-interval", type=int, default=1800, help="Link bounce interval seconds (0 to disable)")
    p.add_argument("--pool-check-interval", type=int, default=1800, help="Pool exhaustion check interval (0 to disable)")
    p.add_argument("--firmware-bin", default=None, help="Optional firmware ELF/BIN path for SHA-256 provenance")
    p.add_argument("--board-http-port", type=int, default=DEFAULT_BOARD_HTTP_PORT)
    p.add_argument("--board-https-port", type=int, default=DEFAULT_BOARD_HTTPS_PORT)
    p.add_argument("--board-tcp-echo-port", type=int, default=DEFAULT_BOARD_TCP_ECHO_PORT)
    p.add_argument("--board-udp-echo-port", type=int, default=DEFAULT_BOARD_UDP_ECHO_PORT)
    p.add_argument("--out", default="endurance_out", help="Output directory for checkpoints & reports")
    return p


def main() -> int:
    args = build_arg_parser().parse_args()
    orch = EnduranceOrchestrator(args)
    report = orch.run()
    return 0 if report["verdict"]["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
