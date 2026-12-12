#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Performance & resource benchmark suite for Charon physical Ethernet targets.

Measures:
  - TCP echo throughput (TX, RX, bidirectional aggregate Mbps)
  - UDP throughput (Mbps, PPS, loss%, integrity) across 64B, 512B, 1400B payloads
  - Observed RTT distributions (min, p50, p95, p99, max) for ICMPv4, UDP, TCP
    (explicitly labeled as observed latency, NOT formal WCET)
  - Board resource telemetry from /status (pkt_proc_cycles, cache_maint_cycles,
    dma_cycles, cpu_pct, pool utilization, stack HWM, heap_alloc_count == 0)
"""

from __future__ import annotations

import argparse
import re
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from .common import (
        DEFAULT_BOARD_HTTP_PORT,
        DEFAULT_BOARD_TCP_ECHO_PORT,
        DEFAULT_BOARD_UDP_ECHO_PORT,
        DEFAULT_IFACE,
        FRAME_OVERHEAD,
        build_framed_packet,
        compute_latency_stats,
        deterministic_bytes,
        extract_telemetry_fields,
        git_revision,
        http_get_json,
        recv_exact,
        utc_now_iso,
        verify_framed_packet,
        write_json,
    )
except ImportError:
    from common import (  # type: ignore
        DEFAULT_BOARD_HTTP_PORT,
        DEFAULT_BOARD_TCP_ECHO_PORT,
        DEFAULT_BOARD_UDP_ECHO_PORT,
        DEFAULT_IFACE,
        FRAME_OVERHEAD,
        build_framed_packet,
        compute_latency_stats,
        deterministic_bytes,
        extract_telemetry_fields,
        git_revision,
        http_get_json,
        recv_exact,
        utc_now_iso,
        verify_framed_packet,
        write_json,
    )


def measure_icmp_rtt(ip4: str, iface: str, count: int = 50) -> Dict[str, Any]:
    """Measure observed ICMPv4 RTT distribution."""
    cmd = ["ping", "-I", iface, "-c", str(count), "-i", "0.05", "-W", "2", "-s", "56", ip4]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=count + 15)
    rtts = [float(m.group(1)) for m in re.finditer(r"time=([0-9.]+)\s*ms", proc.stdout)]
    return compute_latency_stats(rtts)


def measure_udp_rtt(ip4: str, port: int, count: int = 100, frame_size: int = 64) -> Dict[str, Any]:
    """Measure observed UDP echo RTT distribution with CRC32 verification."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(1.0)
    rtts: List[float] = []
    corrupt = 0
    lost = 0
    payload_len = max(1, frame_size - FRAME_OVERHEAD)
    try:
        for seq in range(1, count + 1):
            pkt = build_framed_packet(seq, payload_len)
            t0 = time.monotonic()
            sock.sendto(pkt, (ip4, port))
            try:
                echo, _ = sock.recvfrom(4096)
                rtts.append((time.monotonic() - t0) * 1000.0)
                ok, _, _ = verify_framed_packet(echo, expected_seq=seq)
                if not ok:
                    corrupt += 1
            except socket.timeout:
                lost += 1
    finally:
        sock.close()
    stats = compute_latency_stats(rtts)
    stats["sent"] = count
    stats["lost"] = lost
    stats["corrupt"] = corrupt
    return stats


def measure_tcp_rtt(ip4: str, port: int, count: int = 100, frame_size: int = 64) -> Dict[str, Any]:
    """Measure observed TCP echo RTT distribution with TCP_NODELAY and CRC32 verification."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    sock.settimeout(5.0)
    rtts: List[float] = []
    corrupt = 0
    payload_len = max(1, frame_size - FRAME_OVERHEAD)
    try:
        sock.connect((ip4, port))
        for seq in range(1, count + 1):
            pkt = build_framed_packet(seq, payload_len)
            t0 = time.monotonic()
            sock.sendall(pkt)
            echo = recv_exact(sock, len(pkt), deadline=time.monotonic() + 5.0)
            rtts.append((time.monotonic() - t0) * 1000.0)
            ok, _, _ = verify_framed_packet(echo, expected_seq=seq)
            if not ok:
                corrupt += 1
    finally:
        sock.close()
    stats = compute_latency_stats(rtts)
    stats["sent"] = count
    stats["corrupt"] = corrupt
    return stats


def measure_tcp_echo_throughput(
    ip4: str, port: int, duration_s: float = 10.0, chunk_size: int = 4096
) -> Dict[str, Any]:
    """Measure full-duplex pipelined TCP echo throughput (TX, RX, and bidirectional Mbps)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    sock.connect((ip4, port))

    chunk = deterministic_bytes(chunk_size, seed=0x54435042)
    tx_bytes = 0
    rx_bytes = 0
    stop_tx = threading.Event()
    err: List[str] = []

    def sender() -> None:
        nonlocal tx_bytes
        try:
            while not stop_tx.is_set():
                sock.sendall(chunk)
                tx_bytes += len(chunk)
            try:
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except Exception as exc:
            err.append(f"tx: {exc}")

    def receiver() -> None:
        nonlocal rx_bytes
        try:
            while True:
                data = sock.recv(65536)
                if not data:
                    break
                rx_bytes += len(data)
        except Exception as exc:
            err.append(f"rx: {exc}")

    t_start = time.monotonic()
    t_rx = threading.Thread(target=receiver, daemon=True)
    t_tx = threading.Thread(target=sender, daemon=True)
    t_rx.start()
    t_tx.start()

    time.sleep(duration_s)
    stop_tx.set()
    t_tx.join(timeout=5.0)
    t_rx.join(timeout=5.0)
    elapsed = max(0.001, time.monotonic() - t_start)
    sock.close()

    tx_mbps = round((tx_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
    rx_mbps = round((rx_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
    bidir_mbps = round(((tx_bytes + rx_bytes) * 8.0) / (elapsed * 1_000_000.0), 3)
    return {
        "duration_s": round(elapsed, 3),
        "chunk_size": chunk_size,
        "tx_bytes": tx_bytes,
        "rx_bytes": rx_bytes,
        "tx_mbps": tx_mbps,
        "rx_mbps": rx_mbps,
        "bidirectional_mbps": bidir_mbps,
        "errors": err,
    }


def measure_udp_throughput(
    ip4: str, port: int, frame_size: int, duration_s: float = 5.0
) -> Dict[str, Any]:
    """Measure UDP echo throughput (Mbps, PPS, loss%, integrity) for a given datagram size."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.25)
    payload_len = max(1, frame_size - FRAME_OVERHEAD)

    tx_pkts = 0
    rx_pkts = 0
    rx_bytes = 0
    corrupt = 0
    stop_evt = threading.Event()

    def receiver() -> None:
        nonlocal rx_pkts, rx_bytes, corrupt
        while not stop_evt.is_set():
            try:
                data, _ = sock.recvfrom(65535)
                rx_pkts += 1
                rx_bytes += len(data)
                ok, _, _ = verify_framed_packet(data)
                if not ok:
                    corrupt += 1
            except socket.timeout:
                continue
            except OSError:
                break

    t_rx = threading.Thread(target=receiver, daemon=True)
    t_rx.start()

    t_start = time.monotonic()
    deadline = t_start + duration_s
    seq = 1
    # Pre-build a small ring of framed packets to avoid Python CPU bottleneck
    ring = [build_framed_packet(i, payload_len) for i in range(1, 65)]
    try:
        while time.monotonic() < deadline:
            pkt = ring[(seq - 1) & 63]
            sock.sendto(pkt, (ip4, port))
            tx_pkts += 1
            seq += 1
    finally:
        time.sleep(0.2)
        stop_evt.set()
        t_rx.join(timeout=2.0)
        sock.close()

    elapsed = max(0.001, time.monotonic() - t_start)
    rx_mbps = round((rx_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
    rx_pps = round(rx_pkts / elapsed, 1)
    tx_pps = round(tx_pkts / elapsed, 1)
    loss_pct = round(((tx_pkts - rx_pkts) / tx_pkts) * 100.0, 2) if tx_pkts else 0.0
    return {
        "frame_size_bytes": frame_size,
        "duration_s": round(elapsed, 3),
        "tx_packets": tx_pkts,
        "rx_packets": rx_pkts,
        "rx_bytes": rx_bytes,
        "tx_pps": tx_pps,
        "rx_pps": rx_pps,
        "rx_mbps": rx_mbps,
        "loss_pct": loss_pct,
        "corrupt_packets": corrupt,
    }


def render_benchmark_markdown(report: Dict[str, Any]) -> str:
    """Render benchmark_report.json as Markdown tables."""
    meta = report.get("metadata", {})
    tcp = report.get("tcp_throughput", {})
    udps = report.get("udp_throughput", [])
    lat = report.get("observed_latency_not_formal_wcet", {})
    telem_post = report.get("telemetry_after", {})

    lines: List[str] = [
        f"# Charon Performance & Resource Benchmark — {meta.get('board', 'unknown')}",
        "",
        f"- **Timestamp (UTC)**: `{meta.get('timestamp_utc')}`",
        f"- **Git Revision**: `{meta.get('git_revision')}`",
        f"- **Target**: `{meta.get('ip4')}` via `{meta.get('iface')}`",
        "",
        "## TCP Echo Throughput",
        "",
        "| Mode | Duration (s) | TX (Mbps) | RX (Mbps) | Bidirectional (Mbps) |",
        "| :--- | :---: | :---: | :---: | :---: |",
        f"| Full-duplex Echo | {tcp.get('duration_s')} | {tcp.get('tx_mbps')} | {tcp.get('rx_mbps')} | {tcp.get('bidirectional_mbps')} |",
        "",
        "## UDP Echo Throughput",
        "",
        "| Frame Size (B) | RX Throughput (Mbps) | RX PPS | TX PPS | Loss (%) | Corrupt |",
        "| :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for u in udps:
        lines.append(
            f"| {u['frame_size_bytes']} | {u['rx_mbps']} | {u['rx_pps']} | {u['tx_pps']} | {u['loss_pct']} | {u['corrupt_packets']} |"
        )

    lines.extend(
        [
            "",
            "## Observed RTT Latency Distributions (Observed Latency — NOT Formal WCET)",
            "",
            "| Protocol | Samples | Min (ms) | p50 (ms) | p95 (ms) | p99 (ms) | Max (ms) |",
            "| :--- | :---: | :---: | :---: | :---: | :---: | :---: |",
        ]
    )
    for proto_key, label in (("icmpv4", "ICMPv4 Echo (64B)"), ("udp_echo", "UDP Echo (64B)"), ("tcp_echo", "TCP Echo (64B)")):
        s = lat.get(proto_key, {})
        lines.append(
            f"| {label} | {s.get('count')} | {s.get('min_ms')} | {s.get('p50_ms')} | {s.get('p95_ms')} | {s.get('p99_ms')} | {s.get('max_ms')} |"
        )

    lines.extend(
        [
            "",
            "## Board Resource & Cycle Telemetry (Post-Benchmark `/status`)",
            "",
            "| Metric | Value |",
            "| :--- | :---: |",
            f"| `pkt_proc_cycles` | `{telem_post.get('pkt_proc_cycles')}` |",
            f"| `cache_maint_cycles` | `{telem_post.get('cache_maint_cycles')}` |",
            f"| `dma_cycles` | `{telem_post.get('dma_cycles')}` |",
            f"| `cpu_pct` | `{telem_post.get('cpu_pct')}` |",
            f"| `pool_free / pool_total` | `{telem_post.get('pool_free')} / {telem_post.get('pool_total')}` |",
            f"| `stack_hwm_bytes` | `{telem_post.get('stack_hwm_bytes')}` |",
            f"| `heap_alloc_count` (must be 0) | `{telem_post.get('heap_alloc_count')}` |",
            "",
        ]
    )
    return "\n".join(lines)


def _fetch_telemetry(ip4: str, http_port: int) -> Dict[str, Any]:
    try:
        code, raw = http_get_json(f"http://{ip4}:{http_port}/status", timeout=5.0)
        if code == 200:
            return extract_telemetry_fields(raw)
    except Exception:
        pass
    return {}


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Charon physical Ethernet performance benchmarks.")
    parser.add_argument("--board", required=True, help="Board identifier")
    parser.add_argument("--ip4", required=True, help="Target board IPv4 address")
    parser.add_argument("--iface", default=DEFAULT_IFACE, help="Host Ethernet interface")
    parser.add_argument("--board-http-port", type=int, default=DEFAULT_BOARD_HTTP_PORT)
    parser.add_argument("--board-tcp-echo-port", type=int, default=DEFAULT_BOARD_TCP_ECHO_PORT)
    parser.add_argument("--board-udp-echo-port", type=int, default=DEFAULT_BOARD_UDP_ECHO_PORT)
    parser.add_argument("--tcp-duration", type=float, default=10.0, help="TCP throughput test duration (s)")
    parser.add_argument("--udp-duration", type=float, default=5.0, help="UDP throughput duration per size (s)")
    parser.add_argument("--rtt-samples", type=int, default=100, help="Samples per protocol for RTT distribution")
    parser.add_argument("--out", default="bench_out", help="Output directory")
    args = parser.parse_args()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"=== Charon Performance Benchmarks: {args.board} ({args.ip4}) ===")
    telem_before = _fetch_telemetry(args.ip4, args.board_http_port)

    print("  [1/5] Measuring ICMPv4 observed RTT...")
    icmp_rtt = measure_icmp_rtt(args.ip4, args.iface, count=min(50, args.rtt_samples))

    print("  [2/5] Measuring UDP echo observed RTT...")
    udp_rtt = measure_udp_rtt(args.ip4, args.board_udp_echo_port, count=args.rtt_samples)

    print("  [3/5] Measuring TCP echo observed RTT...")
    tcp_rtt = measure_tcp_rtt(args.ip4, args.board_tcp_echo_port, count=args.rtt_samples)

    print(f"  [4/5] Measuring TCP echo throughput ({args.tcp_duration}s)...")
    tcp_tp = measure_tcp_echo_throughput(args.ip4, args.board_tcp_echo_port, duration_s=args.tcp_duration)

    print(f"  [5/5] Measuring UDP echo throughput ({args.udp_duration}s per size)...")
    udp_tps = [
        measure_udp_throughput(args.ip4, args.board_udp_echo_port, sz, duration_s=args.udp_duration)
        for sz in (64, 512, 1400)
    ]

    telem_after = _fetch_telemetry(args.ip4, args.board_http_port)

    report = {
        "schema_version": 1,
        "metadata": {
            "board": args.board,
            "ip4": args.ip4,
            "iface": args.iface,
            "timestamp_utc": utc_now_iso(),
            "git_revision": git_revision(Path(__file__).resolve().parent),
        },
        "tcp_throughput": tcp_tp,
        "udp_throughput": udp_tps,
        "observed_latency_not_formal_wcet": {
            "disclaimer": "All latency values are empirically observed RTT distributions, NOT formal WCET bounds.",
            "icmpv4": icmp_rtt,
            "udp_echo": udp_rtt,
            "tcp_echo": tcp_rtt,
        },
        "telemetry_before": telem_before,
        "telemetry_after": telem_after,
        "zero_heap_alloc_verified": (telem_after.get("heap_alloc_count", 0) == 0),
    }

    write_json(out_dir / "benchmark_report.json", report)
    md = render_benchmark_markdown(report)
    (out_dir / "benchmark_report.md").write_text(md, encoding="utf-8")
    print(f"Benchmark report written to: {out_dir / 'benchmark_report.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
