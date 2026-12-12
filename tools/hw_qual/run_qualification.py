#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Full physical Ethernet qualification suite for Charon embedded targets."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import socket
import ssl
import subprocess
import time
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    from .common import (
        DEFAULT_BOARD_HTTP_PORT,
        DEFAULT_BOARD_HTTPS_PORT,
        DEFAULT_BOARD_TCP_ECHO_PORT,
        DEFAULT_BOARD_UDP_ECHO_PORT,
        DEFAULT_DNS_NAME,
        DEFAULT_DNS_PORT,
        DEFAULT_DOCKER_IMAGE,
        DEFAULT_HOST_IP4,
        DEFAULT_HOST_IP6_ULA,
        DEFAULT_HTTP_PORT,
        DEFAULT_HTTPS_PORT,
        DEFAULT_IFACE,
        DEFAULT_SLAAC_PREFIX,
        DEFAULT_VIRTUAL_PEER_IP4,
        DEFAULT_VIRTUAL_PEER_MAC,
        FRAME_OVERHEAD,
        TestResult,
        UartCapture,
        build_framed_packet,
        compute_latency_stats,
        deterministic_bytes,
        extract_telemetry_fields,
        find_working_docker_image,
        git_revision,
        http_get_json,
        http_post_json,
        http_request,
        recv_exact,
        utc_now_iso,
        verify_framed_packet,
        write_json,
    )
    from .host_services import HostServicesManager, PAYLOAD_SEED
    from .tcp_wire_tests import run_wire_test_via_docker
except ImportError:
    from common import (  # type: ignore
        DEFAULT_BOARD_HTTP_PORT,
        DEFAULT_BOARD_HTTPS_PORT,
        DEFAULT_BOARD_TCP_ECHO_PORT,
        DEFAULT_BOARD_UDP_ECHO_PORT,
        DEFAULT_DNS_NAME,
        DEFAULT_DNS_PORT,
        DEFAULT_DOCKER_IMAGE,
        DEFAULT_HOST_IP4,
        DEFAULT_HOST_IP6_ULA,
        DEFAULT_HTTP_PORT,
        DEFAULT_HTTPS_PORT,
        DEFAULT_IFACE,
        DEFAULT_SLAAC_PREFIX,
        DEFAULT_VIRTUAL_PEER_IP4,
        DEFAULT_VIRTUAL_PEER_MAC,
        FRAME_OVERHEAD,
        TestResult,
        UartCapture,
        build_framed_packet,
        compute_latency_stats,
        deterministic_bytes,
        extract_telemetry_fields,
        find_working_docker_image,
        git_revision,
        http_get_json,
        http_post_json,
        http_request,
        recv_exact,
        utc_now_iso,
        verify_framed_packet,
        write_json,
    )
    from host_services import HostServicesManager, PAYLOAD_SEED  # type: ignore
    from tcp_wire_tests import run_wire_test_via_docker  # type: ignore


def _parse_ping_output(output: str) -> Tuple[int, int, List[float]]:
    """Parse Linux iputils ping output -> (tx_count, rx_count, rtt_samples_ms)."""
    rtts = [float(m.group(1)) for m in re.finditer(r"time=([0-9.]+)\s*ms", output)]
    tx = rx = 0
    m = re.search(r"(\d+)\s+packets transmitted,\s+(\d+)\s+received", output)
    if m:
        tx, rx = int(m.group(1)), int(m.group(2))
    return tx, rx, rtts


def _run_ping(
    target: str,
    iface: str,
    count: int = 5,
    size: int = 56,
    ipv6: bool = False,
    dont_fragment: bool = False,
    timeout_s: int = 2,
) -> Tuple[bool, Dict[str, Any]]:
    cmd = ["ping"]
    if ipv6:
        cmd.append("-6")
    else:
        cmd.extend(["-I", iface])
        if dont_fragment:
            cmd.extend(["-M", "do"])
    cmd.extend(["-c", str(count), "-W", str(timeout_s), "-i", "0.2", "-s", str(size)])
    dest = f"{target}%{iface}" if (ipv6 and target.lower().startswith("fe80:")) else target
    cmd.append(dest)
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=count * timeout_s + 10)
    tx, rx, rtts = _parse_ping_output(proc.stdout)
    return (
        proc.returncode == 0 and rx == tx and tx > 0,
        {
            "cmd": " ".join(cmd),
            "tx": tx,
            "rx": rx,
            "loss_pct": round(((tx - rx) / tx) * 100.0, 2) if tx else 100.0,
            "rtt": compute_latency_stats(rtts),
            "stderr": proc.stderr.strip()[:300] if proc.stderr else "",
        },
    )


def _lookup_neigh_mac(ip4: str, iface: str) -> Optional[str]:
    proc = subprocess.run(
        ["ip", "neigh", "show", ip4, "dev", iface],
        capture_output=True,
        text=True,
        timeout=5,
    )
    m = re.search(r"lladdr\s+([0-9a-fA-F:]{17})", proc.stdout)
    return m.group(1).lower() if m else None


def _open_tcp_socket(
    host: str, port: int, ipv6: bool = False, iface: Optional[str] = None, timeout: float = 5.0
) -> socket.socket:
    if ipv6:
        addr = f"{host}%{iface}" if (iface and host.lower().startswith("fe80:")) else host
        infos = socket.getaddrinfo(addr, port, socket.AF_INET6, socket.SOCK_STREAM)
        af, socktype, proto, _, sa = infos[0]
        s = socket.socket(af, socktype, proto)
        s.settimeout(timeout)
        s.connect(sa)
        return s
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    s.connect((host, port))
    return s


def _open_udp_target(
    host: str, port: int, ipv6: bool = False, iface: Optional[str] = None, timeout: float = 3.0
) -> Tuple[socket.socket, Any]:
    if ipv6:
        addr = f"{host}%{iface}" if (iface and host.lower().startswith("fe80:")) else host
        infos = socket.getaddrinfo(addr, port, socket.AF_INET6, socket.SOCK_DGRAM)
        af, socktype, proto, _, sa = infos[0]
        s = socket.socket(af, socktype, proto)
        s.settimeout(timeout)
        return s, sa
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    return s, (host, port)


def render_qualification_markdown(report: Dict[str, Any]) -> str:
    """Render a concise human-readable Markdown summary from qualification_report.json."""
    lines: List[str] = []
    meta = report.get("metadata", {})
    counts = report.get("summary", {})
    lines.append(f"# Charon Physical Ethernet Qualification Report — {meta.get('board', 'unknown')}")
    lines.append("")
    lines.append(f"- **Timestamp (UTC)**: `{meta.get('timestamp_utc')}`")
    lines.append(f"- **Git Revision**: `{meta.get('git_revision')}`")
    lines.append(f"- **Target IPv4**: `{meta.get('ip4')}` | **IPv6 LL**: `{meta.get('ip6_ll')}` | **MAC**: `{meta.get('mac')}`")
    lines.append(f"- **Interface**: `{meta.get('iface')}`")
    lines.append(
        f"- **Overall**: **{counts.get('overall', 'UNKNOWN')}** "
        f"(PASS: {counts.get('passed', 0)}, FAIL: {counts.get('failed', 0)}, SKIP: {counts.get('skipped', 0)})"
    )
    lines.append("")
    lines.append("| Test | Status | Duration (s) | Summary |")
    lines.append("| :--- | :---: | :---: | :--- |")
    for r in report.get("results", []):
        lines.append(f"| `{r['name']}` | **{r['status']}** | {r['duration_s']:.2f} | {r['summary']} |")
    lines.append("")
    return "\n".join(lines)


class QualificationRunner:
    """Executes all physical Ethernet qualification checks against a target board."""

    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.board_http_base = f"http://{args.ip4}:{args.board_http_port}"
        self.certs_dir = Path(__file__).resolve().parent / "certs"
        self.ca_cert = self.certs_dir / "ca.crt"
        self.results: List[TestResult] = []
        self.resolved_mac: Optional[str] = args.mac.lower() if args.mac else None
        self.resolved_ip6_ll: Optional[str] = args.ip6_ll
        self.resolved_ip6_slaac: Optional[str] = None
        self.docker_image: Optional[str] = None
        self.host_services: Optional[HostServicesManager] = None

    def _record(self, name: str, fn: Any) -> TestResult:
        t0 = time.monotonic()
        try:
            status, summary, details = fn()
        except Exception as exc:
            status, summary, details = "FAIL", f"exception: {exc}", {"exception": repr(exc)}
        dur = round(time.monotonic() - t0, 3)
        res = TestResult(name=name, status=status, duration_s=dur, summary=summary, details=details)
        self.results.append(res)
        print(f"  [{res.status:4s}] {res.name:<34s} ({res.duration_s:5.2f}s) - {res.summary}")
        return res

    # --- Individual checks ---

    def test_arp_icmpv4_64b(self) -> Tuple[str, str, Dict[str, Any]]:
        ok, info = _run_ping(self.args.ip4, self.args.iface, count=5, size=56)
        mac = _lookup_neigh_mac(self.args.ip4, self.args.iface)
        if mac and not self.resolved_mac:
            self.resolved_mac = mac
        info["arp_mac"] = mac
        if ok and mac:
            return "PASS", f"5/5 echo + ARP resolved ({mac}), p50={info['rtt']['p50_ms']}ms", info
        return "FAIL", f"ping_ok={ok}, arp_mac={mac}", info

    def test_icmpv4_1472b_mtu(self) -> Tuple[str, str, Dict[str, Any]]:
        ok, info = _run_ping(self.args.ip4, self.args.iface, count=5, size=1472, dont_fragment=True)
        return (
            ("PASS" if ok else "FAIL"),
            f"{info['rx']}/{info['tx']} 1472B DF echo, p50={info['rtt']['p50_ms']}ms",
            info,
        )

    def test_icmpv4_fragmentation(self) -> Tuple[str, str, Dict[str, Any]]:
        ok, info = _run_ping(self.args.ip4, self.args.iface, count=5, size=3000, timeout_s=3)
        return (
            ("PASS" if ok else "FAIL"),
            f"{info['rx']}/{info['tx']} 3000B fragmented echo, p50={info['rtt']['p50_ms']}ms",
            info,
        )

    def test_dhcp_verification(self) -> Tuple[str, str, Dict[str, Any]]:
        code, status = http_get_json(f"{self.board_http_base}/status", timeout=5.0)
        telem = extract_telemetry_fields(status)
        if telem["ip6_ll"] and not self.resolved_ip6_ll:
            self.resolved_ip6_ll = str(telem["ip6_ll"])
        if telem["ip6_global"] and not self.resolved_ip6_slaac:
            self.resolved_ip6_slaac = str(telem["ip6_global"])
        ip_match = str(telem["ip4"]) == self.args.ip4
        dhcp_ok = bool(telem["dhcp_bound"]) if telem["dhcp_bound"] is not None else ip_match
        passed = code == 200 and ip_match and dhcp_ok
        return (
            ("PASS" if passed else "FAIL"),
            f"HTTP {code}, ip4={telem['ip4']}, dhcp_bound={telem['dhcp_bound']}",
            {"http_status": code, "telemetry": telem, "raw_status": status},
        )

    def test_ndp_icmpv6_ll(self) -> Tuple[str, str, Dict[str, Any]]:
        if not self.resolved_ip6_ll:
            return "SKIP", "no IPv6 link-local address provided or reported in /status", {}
        ok, info = _run_ping(self.resolved_ip6_ll, self.args.iface, count=5, size=56, ipv6=True)
        if ok:
            neigh = subprocess.run(
                ["ip", "-6", "neigh", "show", self.resolved_ip6_ll, "dev", self.args.iface],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.strip()
            info["ndp_entry"] = neigh
            return "PASS", f"{info['rx']}/{info['tx']} ICMPv6 LL echo, p50={info['rtt']['p50_ms']}ms", info

        # Fallback to physical-wire unicast NDP NS->NA + ICMPv6 Echo via Docker NET_RAW
        # when host kernel lacks fe80::/64 route (ENETUNREACH / noprefixroute).
        if not self.args.skip_wire_tests and self.docker_image and self.resolved_mac:
            ndp_res = run_wire_test_via_docker(
                "ndp-ns",
                self.docker_image,
                [
                    "--iface",
                    self.args.iface,
                    "--target-mac",
                    self.resolved_mac,
                    "--target-ip6",
                    self.resolved_ip6_ll,
                ],
            )
            icmp_res = run_wire_test_via_docker(
                "icmpv6-echo",
                self.docker_image,
                [
                    "--iface",
                    self.args.iface,
                    "--target-mac",
                    self.resolved_mac,
                    "--target-ip6",
                    self.resolved_ip6_ll,
                    "--count",
                    "5",
                ],
            )
            wire_ok = bool(ndp_res.get("passed")) and bool(icmp_res.get("passed"))
            rtt_stats = compute_latency_stats(icmp_res.get("rtts_ms", []))
            return (
                ("PASS" if wire_ok else "FAIL"),
                f"[wire] NDP={ndp_res.get('passed')}, ICMPv6 LL {icmp_res.get('rx', 0)}/{icmp_res.get('tx', 5)}, p50={rtt_stats['p50_ms']}ms",
                {"mode": "docker_net_raw_wire", "ndp": ndp_res, "icmpv6": icmp_res, "rtt": rtt_stats, "kernel_ping6": info},
            )

        return "FAIL", f"kernel ping6 failed ({info.get('stderr', '')}) and wire fallback unavailable", info

    def test_slaac_unicast_ra(self) -> Tuple[str, str, Dict[str, Any]]:
        if self.args.skip_wire_tests:
            return "SKIP", "wire tests skipped by flag", {}
        if not self.docker_image:
            return "SKIP", "docker NET_RAW not available on host", {}
        if not self.resolved_mac or not self.resolved_ip6_ll:
            return "SKIP", f"missing mac ({self.resolved_mac}) or ip6_ll ({self.resolved_ip6_ll})", {}

        ra_res = run_wire_test_via_docker(
            "slaac",
            self.docker_image,
            [
                "--iface",
                self.args.iface,
                "--target-mac",
                self.resolved_mac,
                "--target-ip6-ll",
                self.resolved_ip6_ll,
                "--prefix",
                DEFAULT_SLAAC_PREFIX,
            ],
        )
        if not ra_res.get("passed"):
            return "FAIL", f"unicast RA send failed: {ra_res}", ra_res

        # Poll /status up to 4s for formed fd43:4852:4e00::/64 address
        formed: Optional[str] = None
        for _ in range(8):
            time.sleep(0.5)
            try:
                code, status = http_get_json(f"{self.board_http_base}/status", timeout=2.0)
                if code == 200:
                    telem = extract_telemetry_fields(status)
                    g = telem.get("ip6_global")
                    if g and str(g).lower().startswith("fd43:4852:4e00:"):
                        formed = str(g)
                        break
            except Exception:
                pass

        if not formed:
            return "FAIL", "unicast RA sent, but board did not report fd43:4852:4e00::/64 SLAAC address", {
                "ra": ra_res
            }

        self.resolved_ip6_slaac = formed
        ok, ping_info = _run_ping(formed, self.args.iface, count=3, size=56, ipv6=True)
        if ok:
            return (
                "PASS",
                f"SLAAC formed {formed}, ping6 {ping_info['rx']}/{ping_info['tx']}",
                {"ra": ra_res, "slaac_addr": formed, "ping6": ping_info},
            )

        # Fallback to physical-wire unicast ICMPv6 Echo to formed ULA when host lacks fd43:4852:4e00::/64 route
        wire_icmp = run_wire_test_via_docker(
            "icmpv6-echo",
            self.docker_image,
            [
                "--iface",
                self.args.iface,
                "--target-mac",
                self.resolved_mac,
                "--target-ip6",
                formed,
                "--count",
                "3",
            ],
        )
        wire_ok = bool(wire_icmp.get("passed"))
        return (
            ("PASS" if wire_ok else "FAIL"),
            f"[wire] SLAAC formed {formed}, ICMPv6 ULA {wire_icmp.get('rx', 0)}/{wire_icmp.get('tx', 3)}",
            {"mode": "docker_net_raw_wire", "ra": ra_res, "slaac_addr": formed, "wire_icmpv6": wire_icmp},
        )

    def test_dns_e2e(self) -> Tuple[str, str, Dict[str, Any]]:
        host_http = f"http://{self.args.host_ip4}:{self.args.host_http_port}"
        try:
            http_post_json(f"{host_http}/dns-log/clear", {}, timeout=3.0)
        except Exception:
            pass

        dns_url = (
            f"{self.board_http_base}/cmd/dns"
            f"?host={DEFAULT_DNS_NAME}&server={self.args.host_ip4}&port={self.args.host_dns_port}"
        )
        code, resp = http_post_json(
            dns_url,
            {
                "server": self.args.host_ip4,
                "port": self.args.host_dns_port,
                "hostname": DEFAULT_DNS_NAME,
            },
            timeout=10.0,
        )
        resolved_ip = resp.get("ip4") or resp.get("ip") or resp.get("resolved")

        # Check server-side DNS query log
        server_queries: List[Dict[str, Any]] = []
        try:
            _, log_resp = http_get_json(f"{host_http}/dns-log", timeout=3.0)
            server_queries = log_resp.get("queries", [])
        except Exception:
            pass

        matched_log = [
            q
            for q in server_queries
            if q.get("client_ip") == self.args.ip4 and q.get("qname") == DEFAULT_DNS_NAME
        ]
        passed = (
            code == 200
            and str(resolved_ip) == self.args.host_ip4
            and len(matched_log) >= 1
        )
        return (
            ("PASS" if passed else "FAIL"),
            f"HTTP {code}, resolved={resolved_ip}, server_logged={len(matched_log)}",
            {"board_resp": resp, "server_matched_queries": matched_log},
        )

    def _run_udp_echo_batch(
        self, host: str, sizes: List[int], ipv6: bool = False, count_per_size: int = 5
    ) -> Tuple[bool, Dict[str, Any]]:
        sock, dest = _open_udp_target(
            host, self.args.board_udp_echo_port, ipv6=ipv6, iface=self.args.iface, timeout=2.5
        )
        sent = 0
        ok_cnt = 0
        corrupt = 0
        rtts: List[float] = []
        seq = 1
        try:
            for sz in sizes:
                payload_len = max(1, sz - FRAME_OVERHEAD)
                for _ in range(count_per_size):
                    pkt = build_framed_packet(seq, payload_len)
                    t0 = time.monotonic()
                    sock.sendto(pkt, dest)
                    sent += 1
                    try:
                        echo, _ = sock.recvfrom(65535)
                        rtts.append((time.monotonic() - t0) * 1000.0)
                        valid, _, _ = verify_framed_packet(echo, expected_seq=seq)
                        if valid:
                            ok_cnt += 1
                        else:
                            corrupt += 1
                    except socket.timeout:
                        pass
                    seq += 1
        finally:
            sock.close()
        passed = ok_cnt == sent and corrupt == 0
        return passed, {
            "sent": sent,
            "ok": ok_cnt,
            "corrupt": corrupt,
            "sizes": sizes,
            "rtt": compute_latency_stats(rtts),
        }

    def test_udp_echo_ipv4(self) -> Tuple[str, str, Dict[str, Any]]:
        ok, info = self._run_udp_echo_batch(self.args.ip4, [64, 512, 1024], ipv6=False)
        return (
            ("PASS" if ok else "FAIL"),
            f"{info['ok']}/{info['sent']} OK, corrupt={info['corrupt']}, p50={info['rtt']['p50_ms']}ms",
            info,
        )

    def test_udp_echo_ipv4_fragmented(self) -> Tuple[str, str, Dict[str, Any]]:
        ok, info = self._run_udp_echo_batch(self.args.ip4, [2500, 3500], ipv6=False, count_per_size=3)
        return (
            ("PASS" if ok else "FAIL"),
            f"{info['ok']}/{info['sent']} fragmented UDP OK, corrupt={info['corrupt']}",
            info,
        )

    def test_udp_echo_ipv6(self) -> Tuple[str, str, Dict[str, Any]]:
        target = self.resolved_ip6_slaac or self.resolved_ip6_ll
        if not target:
            return "SKIP", "no IPv6 address available", {}
        try:
            ok, info = self._run_udp_echo_batch(target, [64, 512], ipv6=True)
            return (
                ("PASS" if ok else "FAIL"),
                f"{info['ok']}/{info['sent']} IPv6 UDP OK ({target}), corrupt={info['corrupt']}",
                info,
            )
        except OSError as exc:
            if not self.args.skip_wire_tests and self.docker_image and self.resolved_mac:
                res = run_wire_test_via_docker(
                    "udpv6-echo",
                    self.docker_image,
                    [
                        "--iface",
                        self.args.iface,
                        "--target-mac",
                        self.resolved_mac,
                        "--target-ip6",
                        target,
                        "--target-port",
                        str(self.args.board_udp_echo_port),
                    ],
                )
                ok = bool(res.get("passed"))
                return (
                    ("PASS" if ok else "FAIL"),
                    f"[wire] {res.get('ok', 0)}/{res.get('sent', 0)} UDPv6 OK ({target}:{self.args.board_udp_echo_port}), corrupt={res.get('corrupt', 0)}",
                    {"mode": "docker_net_raw_wire", "kernel_error": str(exc), **res},
                )
            raise

    def _run_tcp_echo_stream(
        self, host: str, sizes: List[int], ipv6: bool = False
    ) -> Tuple[bool, Dict[str, Any]]:
        sock = _open_tcp_socket(
            host, self.args.board_tcp_echo_port, ipv6=ipv6, iface=self.args.iface, timeout=5.0
        )
        rtts: List[float] = []
        ok_cnt = 0
        corrupt = 0
        try:
            for idx, sz in enumerate(sizes, start=1):
                payload_len = max(1, sz - FRAME_OVERHEAD)
                pkt = build_framed_packet(idx, payload_len)
                t0 = time.monotonic()
                sock.sendall(pkt)
                echo = recv_exact(sock, len(pkt), deadline=time.monotonic() + 5.0)
                rtts.append((time.monotonic() - t0) * 1000.0)
                valid, _, _ = verify_framed_packet(echo, expected_seq=idx)
                if valid:
                    ok_cnt += 1
                else:
                    corrupt += 1
        finally:
            sock.close()
        return ok_cnt == len(sizes) and corrupt == 0, {
            "frames": len(sizes),
            "ok": ok_cnt,
            "corrupt": corrupt,
            "rtt": compute_latency_stats(rtts),
        }

    def test_tcp_echo_ipv4(self) -> Tuple[str, str, Dict[str, Any]]:
        ok, info = self._run_tcp_echo_stream(self.args.ip4, [64, 256, 1024, 2048, 4096], ipv6=False)
        return (
            ("PASS" if ok else "FAIL"),
            f"{info['ok']}/{info['frames']} TCP frames OK, corrupt={info['corrupt']}, p50={info['rtt']['p50_ms']}ms",
            info,
        )

    def test_tcp_echo_ipv6(self) -> Tuple[str, str, Dict[str, Any]]:
        target = self.resolved_ip6_slaac or self.resolved_ip6_ll
        if not target:
            return "SKIP", "no IPv6 address available", {}
        try:
            ok, info = self._run_tcp_echo_stream(target, [64, 512, 1400], ipv6=True)
            return (
                ("PASS" if ok else "FAIL"),
                f"{info['ok']}/{info['frames']} IPv6 TCP frames OK ({target}), corrupt={info['corrupt']}",
                info,
            )
        except OSError as exc:
            if not self.args.skip_wire_tests and self.docker_image and self.resolved_mac:
                res = run_wire_test_via_docker(
                    "tcpv6-echo",
                    self.docker_image,
                    [
                        "--iface",
                        self.args.iface,
                        "--target-mac",
                        self.resolved_mac,
                        "--target-ip6",
                        target,
                        "--target-port",
                        str(self.args.board_tcp_echo_port),
                    ],
                )
                ok = bool(res.get("passed"))
                return (
                    ("PASS" if ok else "FAIL"),
                    f"[wire] {res.get('ok', 0)}/{res.get('frames', 0)} TCPv6 OK ({target}:{self.args.board_tcp_echo_port}), fin_clean={res.get('fin_teardown_clean')}",
                    {"mode": "docker_net_raw_wire", "kernel_error": str(exc), **res},
                )
            raise

    def test_tcp_churn_and_backpressure(self) -> Tuple[str, str, Dict[str, Any]]:
        def worker(worker_id: int) -> Tuple[int, int]:
            ok_ops = 0
            err_ops = 0
            for cycle in range(3):
                try:
                    s = _open_tcp_socket(self.args.ip4, self.args.board_tcp_echo_port, timeout=4.0)
                    try:
                        pkt = build_framed_packet((worker_id << 8) | cycle, 512)
                        s.sendall(pkt)
                        echo = recv_exact(s, len(pkt), deadline=time.monotonic() + 4.0)
                        valid, _, _ = verify_framed_packet(echo, expected_seq=(worker_id << 8) | cycle)
                        if valid:
                            ok_ops += 1
                        else:
                            err_ops += 1
                    finally:
                        s.close()
                except Exception:
                    err_ops += 1
            return ok_ops, err_ops

        total_ok = 0
        total_err = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            for ok_c, err_c in pool.map(worker, range(3)):
                total_ok += ok_c
                total_err += err_c

        # Full-duplex pipelined backpressure burst (16 KiB) with concurrent reader thread
        bp_ok = False
        try:
            s = _open_tcp_socket(self.args.ip4, self.args.board_tcp_echo_port, timeout=6.0)
            try:
                burst_pkt = build_framed_packet(0xBEEF, 16384 - FRAME_OVERHEAD)
                echo_box: List[bytes] = []
                err_box: List[Exception] = []

                def _reader() -> None:
                    try:
                        echo_box.append(recv_exact(s, len(burst_pkt), deadline=time.monotonic() + 8.0))
                    except Exception as e:
                        err_box.append(e)

                import threading
                t_rx = threading.Thread(target=_reader, daemon=True)
                t_rx.start()
                s.sendall(burst_pkt)
                t_rx.join(timeout=9.0)
                if echo_box and not err_box:
                    bp_ok, _, _ = verify_framed_packet(echo_box[0], expected_seq=0xBEEF)
            finally:
                s.close()
        except Exception:
            bp_ok = False

        passed = total_err == 0 and bp_ok
        return (
            ("PASS" if passed else "FAIL"),
            f"churn={total_ok}/{total_ok + total_err} OK, 16KiB_backpressure={bp_ok}",
            {"churn_ok": total_ok, "churn_err": total_err, "backpressure_16k_ok": bp_ok},
        )

    def run_tcp_wire_suite(self) -> None:
        if self.args.skip_wire_tests or not self.docker_image or not self.resolved_mac:
            reason = (
                "skipped by flag"
                if self.args.skip_wire_tests
                else ("docker NET_RAW unavailable" if not self.docker_image else "target MAC unknown")
            )
            for name in ("tcp_wire_out_of_order", "tcp_wire_rto_retransmission", "tcp_wire_zero_window"):
                self._record(name, lambda r=reason: ("SKIP", r, {}))
            return

        for subcmd, test_name in (
            ("tcp-ooo", "tcp_wire_out_of_order"),
            ("tcp-rto", "tcp_wire_rto_retransmission"),
            ("tcp-zero-window", "tcp_wire_zero_window"),
        ):
            def _run(sc: str = subcmd) -> Tuple[str, str, Dict[str, Any]]:
                res = run_wire_test_via_docker(
                    sc,
                    self.docker_image or DEFAULT_DOCKER_IMAGE,
                    [
                        "--iface",
                        self.args.iface,
                        "--virtual-ip",
                        self.args.virtual_ip4,
                        "--virtual-mac",
                        DEFAULT_VIRTUAL_PEER_MAC,
                        "--target-ip",
                        self.args.ip4,
                        "--target-mac",
                        self.resolved_mac or "",
                        "--target-port",
                        str(self.args.board_tcp_echo_port),
                    ],
                    timeout=20.0,
                )
                ok = bool(res.get("passed"))
                return ("PASS" if ok else "FAIL"), str(res.get("reason", res.get("error", ""))), res

            self._record(test_name, _run)

    def test_http_server(self) -> Tuple[str, str, Dict[str, Any]]:
        code_s, status = http_get_json(f"{self.board_http_base}/status", timeout=5.0)
        payload = deterministic_bytes(512, seed=0x48545450)
        code_e, _, body_e = http_request(
            f"{self.board_http_base}/echo",
            method="POST",
            body=payload,
            headers={"Content-Type": "application/octet-stream"},
            timeout=5.0,
        )
        passed = code_s == 200 and code_e == 200 and body_e == payload
        return (
            ("PASS" if passed else "FAIL"),
            f"GET /status={code_s}, POST /echo={code_e} ({len(body_e)}/{len(payload)}B)",
            {"status_code": code_s, "echo_code": code_e, "echo_match": body_e == payload},
        )

    def test_http_client_e2e(self) -> Tuple[str, str, Dict[str, Any]]:
        expected = deterministic_bytes(1024, seed=PAYLOAD_SEED)
        expected_crc = f"{zlib.crc32(expected) & 0xFFFFFFFF:08x}"
        target_url = f"http://{self.args.host_ip4}:{self.args.host_http_port}/payload/1024"
        cmd_url = (
            f"{self.board_http_base}/cmd/http_client"
            f"?host={self.args.host_ip4}&port={self.args.host_http_port}&path=/payload/1024"
        )
        code, resp = http_post_json(
            cmd_url,
            {"url": target_url, "host": self.args.host_ip4, "port": self.args.host_http_port, "path": "/payload/1024"},
            timeout=10.0,
        )
        remote_status = resp.get("http_status", resp.get("status_code", resp.get("status")))
        crc_got = str(resp.get("crc32", "")).lower()
        size_got = resp.get("body_len", resp.get("rx_bytes", resp.get("bytes", resp.get("length"))))
        passed = (
            code == 200
            and remote_status == 200
            and (crc_got == expected_crc or size_got == 1024)
        )
        return (
            ("PASS" if passed else "FAIL"),
            f"cmd={code}, remote_http={remote_status}, bytes={size_got}, crc={crc_got}",
            {"expected_crc": expected_crc, "board_resp": resp},
        )

    def test_https_server(self) -> Tuple[str, str, Dict[str, Any]]:
        results_by_ver: Dict[str, Any] = {}
        all_ok = True
        for label, ver in (("tls1.2", ssl.TLSVersion.TLSv1_2), ("tls1.3", ssl.TLSVersion.TLSv1_3)):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(self.ca_cert))
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            ctx.check_hostname = True
            try:
                raw_sock = socket.create_connection((self.args.ip4, self.args.board_https_port), timeout=8.0)
                with ctx.wrap_socket(raw_sock, server_hostname="charon-device.test.local") as tls_sock:
                    tls_sock.sendall(
                        b"GET /status HTTP/1.1\r\nHost: charon-device.test.local\r\nConnection: close\r\n\r\n"
                    )
                    resp = b""
                    while True:
                        chunk = tls_sock.recv(4096)
                        if not chunk:
                            break
                        resp += chunk
                    ok_http = b"200 OK" in resp.split(b"\r\n", 1)[0]
                    results_by_ver[label] = {
                        "ok": ok_http,
                        "negotiated_version": tls_sock.version(),
                        "cipher": tls_sock.cipher(),
                    }
                    if not ok_http:
                        all_ok = False
            except Exception as exc:
                results_by_ver[label] = {"ok": False, "error": str(exc)}
                all_ok = False

        return (
            ("PASS" if all_ok else "FAIL"),
            f"TLS1.2={results_by_ver['tls1.2'].get('ok')}, TLS1.3={results_by_ver['tls1.3'].get('ok')}",
            results_by_ver,
        )

    def test_https_client_e2e(self) -> Tuple[str, str, Dict[str, Any]]:
        expected = deterministic_bytes(1024, seed=PAYLOAD_SEED)
        expected_crc = f"{zlib.crc32(expected) & 0xFFFFFFFF:08x}"
        target_url = f"https://{self.args.host_ip4}:{self.args.host_https_port}/payload/1024"
        cmd_url = (
            f"{self.board_http_base}/cmd/https_client"
            f"?host={self.args.host_ip4}&port={self.args.host_https_port}&path=/payload/1024"
        )
        code, resp = http_post_json(
            cmd_url,
            {
                "url": target_url,
                "host": self.args.host_ip4,
                "port": self.args.host_https_port,
                "sni": DEFAULT_DNS_NAME,
                "path": "/payload/1024",
            },
            timeout=15.0,
        )
        remote_status = resp.get("http_status", resp.get("status_code", resp.get("status")))
        crc_got = str(resp.get("crc32", "")).lower()
        size_got = resp.get("body_len", resp.get("rx_bytes", resp.get("bytes", resp.get("length"))))
        passed = (
            code == 200
            and remote_status == 200
            and (crc_got == expected_crc or size_got == 1024)
        )
        return (
            ("PASS" if passed else "FAIL"),
            f"cmd={code}, remote_https={remote_status}, bytes={size_got}, crc={crc_got}",
            {"expected_crc": expected_crc, "board_resp": resp},
        )

    def test_pool_exhaustion_and_leaks(self) -> Tuple[str, str, Dict[str, Any]]:
        _, pre_raw = http_get_json(f"{self.board_http_base}/status", timeout=5.0)
        pre = extract_telemetry_fields(pre_raw)

        code, cmd_resp = http_post_json(f"{self.board_http_base}/cmd/pool_exhaust", {}, timeout=15.0)
        time.sleep(1.0)

        _, post_raw = http_get_json(f"{self.board_http_base}/status", timeout=5.0)
        post = extract_telemetry_fields(post_raw)

        no_pool_leak = (
            pre["pool_free"] is None
            or post["pool_free"] is None
            or post["pool_free"] >= pre["pool_free"]
        )
        zero_heap = (post["heap_alloc_count"] or 0) == 0
        passed = code == 200 and no_pool_leak and zero_heap
        return (
            ("PASS" if passed else "FAIL"),
            f"cmd={code}, pool_free {pre['pool_free']}->{post['pool_free']}, heap_allocs={post['heap_alloc_count']}",
            {"pre": pre, "post": post, "cmd_resp": cmd_resp},
        )

    def test_link_bounce_recovery(self) -> Tuple[str, str, Dict[str, Any]]:
        code, cmd_resp = http_post_json(f"{self.board_http_base}/cmd/link_bounce", {}, timeout=5.0)
        t_start = time.monotonic()
        saw_down = False
        recovered_ms: Optional[float] = None
        board_recovery_ms: Any = None

        deadline = t_start + 30.0
        while time.monotonic() < deadline:
            time.sleep(0.25)
            try:
                sc, st = http_get_json(f"{self.board_http_base}/status", timeout=1.0)
                if sc == 200:
                    telem = extract_telemetry_fields(st)
                    board_recovery_ms = telem.get("last_link_recovery_ms")
                    if saw_down or (time.monotonic() - t_start) > 1.0:
                        recovered_ms = round((time.monotonic() - t_start) * 1000.0, 1)
                        break
            except Exception:
                saw_down = True

        passed = code == 200 and recovered_ms is not None
        return (
            ("PASS" if passed else "FAIL"),
            f"host_recovery={recovered_ms}ms, board_reported={board_recovery_ms}ms, saw_down={saw_down}",
            {
                "cmd_code": code,
                "cmd_resp": cmd_resp,
                "saw_down": saw_down,
                "host_recovery_ms": recovered_ms,
                "board_recovery_ms": board_recovery_ms,
            },
        )

    def run_all(self) -> Dict[str, Any]:
        out_dir = Path(self.args.out)
        out_dir.mkdir(parents=True, exist_ok=True)

        uart: Optional[UartCapture] = None
        if self.args.uart:
            uart = UartCapture(self.args.uart, out_dir / "uart.log", baud=self.args.baud)
            uart.start()

        if not self.args.external_host_services:
            self.host_services = HostServicesManager(
                bind_ip4=self.args.host_ip4,
                dns_port=self.args.host_dns_port,
                http_port=self.args.host_http_port,
                https_port=self.args.host_https_port,
                dns_log_file=out_dir / "dns_queries.jsonl",
            )
            self.host_services.start()

        if not self.args.skip_wire_tests:
            self.docker_image = find_working_docker_image(self.args.docker_image)

        print(f"=== Charon Physical Qualification: {self.args.board} ({self.args.ip4}) ===")
        try:
            self._record("arp_icmpv4_64b", self.test_arp_icmpv4_64b)
            self._record("icmpv4_1472b_mtu", self.test_icmpv4_1472b_mtu)
            self._record("icmpv4_fragmentation_3000b", self.test_icmpv4_fragmentation)
            self._record("dhcp_lease_verification", self.test_dhcp_verification)
            self._record("ndp_icmpv6_link_local", self.test_ndp_icmpv6_ll)
            self._record("slaac_unicast_ra", self.test_slaac_unicast_ra)
            self._record("dns_resolution_e2e", self.test_dns_e2e)
            self._record("udp_echo_ipv4_integrity", self.test_udp_echo_ipv4)
            self._record("udp_echo_ipv4_fragmented", self.test_udp_echo_ipv4_fragmented)
            self._record("udp_echo_ipv6_integrity", self.test_udp_echo_ipv6)
            self._record("tcp_echo_ipv4_integrity", self.test_tcp_echo_ipv4)
            self._record("tcp_echo_ipv6_integrity", self.test_tcp_echo_ipv6)
            self._record("tcp_churn_and_backpressure", self.test_tcp_churn_and_backpressure)
            self.run_tcp_wire_suite()
            self._record("http_server_status_and_echo", self.test_http_server)
            self._record("http_client_e2e", self.test_http_client_e2e)
            self._record("https_server_tls12_and_tls13", self.test_https_server)
            self._record("https_client_e2e", self.test_https_client_e2e)
            self._record("pool_exhaustion_and_leaks", self.test_pool_exhaustion_and_leaks)
            self._record("link_bounce_and_recovery", self.test_link_bounce_recovery)
        finally:
            if self.host_services is not None:
                self.host_services.stop()
            if uart is not None:
                uart.stop()

        passed = sum(1 for r in self.results if r.status == "PASS")
        failed = sum(1 for r in self.results if r.status == "FAIL")
        skipped = sum(1 for r in self.results if r.status == "SKIP")
        overall = "PASS" if failed == 0 else "FAIL"

        report = {
            "schema_version": 1,
            "metadata": {
                "board": self.args.board,
                "ip4": self.args.ip4,
                "ip6_ll": self.resolved_ip6_ll,
                "ip6_slaac": self.resolved_ip6_slaac,
                "mac": self.resolved_mac,
                "iface": self.args.iface,
                "host_ip4": self.args.host_ip4,
                "docker_wire_image": self.docker_image,
                "timestamp_utc": utc_now_iso(),
                "git_revision": git_revision(Path(__file__).resolve().parent),
            },
            "summary": {
                "overall": overall,
                "total": len(self.results),
                "passed": passed,
                "failed": failed,
                "skipped": skipped,
            },
            "uart": uart.snapshot() if uart is not None else None,
            "results": [r.to_dict() for r in self.results],
        }

        write_json(out_dir / "qualification_report.json", report)
        md = render_qualification_markdown(report)
        (out_dir / "qualification_summary.md").write_text(md, encoding="utf-8")
        print(f"=== Result: {overall} (PASS={passed}, FAIL={failed}, SKIP={skipped}) ===")
        print(f"Report written to: {out_dir / 'qualification_report.json'}")
        return report


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Run Charon full physical Ethernet qualification suite.")
    p.add_argument("--board", required=True, help="Board identifier (e.g. stm32f746g-disco, pynq-z2)")
    p.add_argument("--ip4", required=True, help="Target board IPv4 address")
    p.add_argument("--ip6-ll", default=None, help="Target board IPv6 link-local address (fe80::...)")
    p.add_argument("--iface", default=DEFAULT_IFACE, help="Host wired Ethernet interface")
    p.add_argument("--mac", default=None, help="Target board MAC address (auto-resolved via ARP if omitted)")
    p.add_argument("--uart", default=None, help="Optional UART serial device to capture during run")
    p.add_argument("--baud", type=int, default=115200, help="UART baud rate")
    p.add_argument("--out", default="qual_out", help="Output directory for reports & logs")
    p.add_argument("--host-ip4", default=DEFAULT_HOST_IP4, help="Host IPv4 address for controlled services")
    p.add_argument("--host-dns-port", type=int, default=DEFAULT_DNS_PORT)
    p.add_argument("--host-http-port", type=int, default=DEFAULT_HTTP_PORT)
    p.add_argument("--host-https-port", type=int, default=DEFAULT_HTTPS_PORT)
    p.add_argument("--board-http-port", type=int, default=DEFAULT_BOARD_HTTP_PORT)
    p.add_argument("--board-https-port", type=int, default=DEFAULT_BOARD_HTTPS_PORT)
    p.add_argument("--board-tcp-echo-port", type=int, default=DEFAULT_BOARD_TCP_ECHO_PORT)
    p.add_argument("--board-udp-echo-port", type=int, default=DEFAULT_BOARD_UDP_ECHO_PORT)
    p.add_argument("--virtual-ip4", default=DEFAULT_VIRTUAL_PEER_IP4, help="Virtual peer IPv4 for raw TCP wire tests")
    p.add_argument("--docker-image", default=DEFAULT_DOCKER_IMAGE, help="Docker image for NET_RAW wire tests")
    p.add_argument("--skip-wire-tests", action="store_true", help="Skip Docker NET_RAW SLAAC & TCP wire tests")
    p.add_argument(
        "--external-host-services",
        action="store_true",
        help="Assume host_services.py is already running externally",
    )
    return p


def main() -> int:
    args = build_arg_parser().parse_args()
    runner = QualificationRunner(args)
    report = runner.run_all()
    return 0 if report["summary"]["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
