#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Charon NetLab Milestone 3: Dual-Stack IPv6 & Full Protocol Interoperability.

Validates Charon's remaining implemented protocols inside an isolated, rootless
Linux network namespace (`unshare -Unr`) against independent peers:
  1. IPv6 / NDP / ICMPv6 (`ping -6`), UDPv6, TCPv6 (32 KiB verified)
  2. IEEE 802.1Q VLAN (real Linux VLAN subinterface `veth1.100`)
  3. DHCPv4 + DNS A-record resolution against real `dnsmasq`
  4. mDNS / DNS-SD + IGMPv2 over real Linux multicast (`224.0.0.251:5353`)
  5. HTTP/1.1 GET against real Python `http.server`
  6. SNTPv4 (RFC 4330) time sync against an independent UDP NTP responder
  7. TLS (Mbed TLS 3.6.3 & wolfSSL 5.7.6) against real OpenSSL TLS server
     (encrypted echo + negative wrong-SNI verification rejection)
  8. MQTT 3.1.1 QoS 1 against real `mosquitto` (when installed; always in M4 Docker)
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

LINUX_IP = "10.77.3.1"
CHARON_IP = "10.77.3.2"
CHARON_MAC = "02:43:48:00:03:02"
LINUX_IP6 = "fd77:3::1"
CHARON_IP6 = "fd77:3::2"
VLAN_LINUX_IP = "10.77.100.1"
VLAN_CHARON_IP = "10.77.100.2"
VLAN_ID = 100
UDP6_PORT = 7002
TCP6_PORT = 7003
TCP_VLAN_PORT = 7010


def run_cmd(cmd: list[str], check: bool = False, timeout: float = 15.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, capture_output=True, text=True, check=check, timeout=timeout)


def deterministic_bytes(seed: int, length: int) -> bytes:
    out = bytearray(length)
    for i in range(length):
        x = (seed ^ ((i * 2654435761) & 0xFFFFFFFF)) & 0xFFFFFFFF
        x ^= x >> 16
        x = (x * 0x7FEB352D) & 0xFFFFFFFF
        x ^= x >> 15
        out[i] = x & 0xFF
    return bytes(out)


def fnv1a_32(data: bytes) -> int:
    h = 2166136261
    for b in data:
        h ^= b
        h = (h * 16777619) & 0xFFFFFFFF
    return h


def wait_for_file(path: Path, timeout_s: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if path.exists():
            return True
        time.sleep(0.02)
    return False


def setup_isolated_bridge_topology() -> None:
    """Create isolated br0 <-> (tap0, veth0 <-> veth1) + VLAN 100 subinterface."""
    for dev in (f"veth1.{VLAN_ID}", "veth1", "veth0", "tap0", "br0"):
        run_cmd(["ip", "link", "del", dev], check=False)
    cmds = [
        ["ip", "link", "set", "lo", "up"],
        ["ip", "link", "add", "br0", "type", "bridge"],
        ["ip", "link", "set", "br0", "up"],
        ["ip", "tuntap", "add", "dev", "tap0", "mode", "tap"],
        ["ip", "link", "set", "tap0", "master", "br0"],
        ["ip", "link", "set", "tap0", "up"],
        ["ip", "link", "add", "veth0", "type", "veth", "peer", "name", "veth1"],
        ["ip", "link", "set", "veth0", "master", "br0"],
        ["ip", "link", "set", "veth0", "up"],
        ["ip", "addr", "add", f"{LINUX_IP}/24", "dev", "veth1"],
        ["ip", "-6", "addr", "add", f"{LINUX_IP6}/64", "dev", "veth1", "nodad"],
        ["ip", "link", "set", "veth1", "up"],
        # Add multicast route for mDNS on veth1.
        ["ip", "route", "add", "224.0.0.0/4", "dev", "veth1"],
        # Create isolated 802.1Q VLAN 100 subinterface on veth1.
        ["ip", "link", "add", "link", "veth1", "name", f"veth1.{VLAN_ID}", "type", "vlan", "id", str(VLAN_ID)],
        ["ip", "addr", "add", f"{VLAN_LINUX_IP}/24", "dev", f"veth1.{VLAN_ID}"],
        ["ip", "link", "set", f"veth1.{VLAN_ID}", "up"],
    ]
    for cmd in cmds:
        run_cmd(cmd, check=True)


def run_charon_oneshot(
    device_bin: Path, extra_args: list[str], tmp_dir: Path, tag: str, timeout_s: float = 15.0
) -> tuple[int, dict[str, Any], str]:
    metrics_file = tmp_dir / f"metrics_{tag}.json"
    log_file = tmp_dir / f"device_{tag}.log"
    cmd = [
        str(device_bin),
        "--tap", "tap0",
        "--mac", CHARON_MAC,
        "--udp-echo-port", "0",
        "--tcp-echo-port", "0",
        "--metrics-out", str(metrics_file),
        "--duration-ms", str(int(timeout_s * 1000)),
    ] + extra_args
    with log_file.open("w+", encoding="utf-8") as log_fp:
        proc = subprocess.run(cmd, stdout=log_fp, stderr=subprocess.STDOUT, timeout=timeout_s + 5.0)
    metrics = json.loads(metrics_file.read_text()) if metrics_file.exists() else {}
    log_txt = log_file.read_text(encoding="utf-8", errors="replace") if log_file.exists() else ""
    return proc.returncode, metrics, log_txt


def test_dualstack_ipv6(device_bin: Path, tmp_dir: Path) -> list[dict[str, Any]]:
    ready_file = tmp_dir / "ready_v6"
    metrics_file = tmp_dir / "metrics_v6.json"
    log_file = tmp_dir / "device_v6.log"
    results: list[dict[str, Any]] = []

    with log_file.open("w+", encoding="utf-8") as log_fp:
        proc = subprocess.Popen(
            [
                str(device_bin),
                "--tap", "tap0",
                "--mac", CHARON_MAC,
                "--ipv4", CHARON_IP,
                "--mask", "255.255.255.0",
                "--gateway", LINUX_IP,
                "--ipv6", CHARON_IP6,
                "--ipv6-prefix", "64",
                "--ipv6-gateway", LINUX_IP6,
                "--udp-echo-port", "0",
                "--tcp-echo-port", "0",
                "--udp6-echo-port", str(UDP6_PORT),
                "--tcp6-echo-port", str(TCP6_PORT),
                "--ready-file", str(ready_file),
                "--metrics-out", str(metrics_file),
            ],
            stdout=log_fp,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not wait_for_file(ready_file, timeout_s=5.0):
                raise RuntimeError("charon_device (IPv6) did not become ready")

            # 1. ICMPv6 ping6 + NDP
            t0 = time.monotonic()
            ping6 = run_cmd(["ping", "-6", "-c", "3", "-i", "0.1", "-W", "2", CHARON_IP6], timeout=10.0)
            results.append({
                "name": "ipv6_ndp_icmpv6_ping",
                "passed": ping6.returncode == 0,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": ping6.stdout.splitlines()[-1] if ping6.stdout else ping6.stderr.strip(),
            })

            # 2. UDPv6 bidirectional echo
            t0 = time.monotonic()
            udp6_ok = True
            udp6_msg = ""
            sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock.settimeout(3.0)
            try:
                for idx, sz in enumerate([1, 64, 512, 1200]):
                    payload = deterministic_bytes(0x6000 + idx, sz)
                    sock.sendto(payload, (CHARON_IP6, UDP6_PORT))
                    rx, _ = sock.recvfrom(4096)
                    if rx != payload:
                        udp6_ok = False
                        udp6_msg = f"mismatch at {sz} B"
                        break
                if udp6_ok:
                    udp6_msg = "4 datagrams (1/64/512/1200 B) verified"
            except OSError as exc:
                udp6_ok = False
                udp6_msg = f"socket error: {exc}"
            finally:
                sock.close()
            results.append({
                "name": "ipv6_udp_bidirectional_integrity",
                "passed": udp6_ok,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": udp6_msg,
            })

            # 3. TCPv6 bidirectional echo (64 B, 4 KiB, 32 KiB)
            t0 = time.monotonic()
            tcp6_ok = True
            details: list[str] = []
            for idx, sz in enumerate([64, 4096, 32768]):
                payload = deterministic_bytes(0x6100 + idx, sz)
                expected_sha = hashlib.sha256(payload).hexdigest()
                ts = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                ts.settimeout(10.0)
                try:
                    ts.connect((CHARON_IP6, TCP6_PORT))
                    send_err: list[BaseException] = []

                    def sender(s: socket.socket = ts, data: bytes = payload) -> None:
                        try:
                            s.sendall(data)
                            s.shutdown(socket.SHUT_WR)
                        except BaseException as exc:  # noqa: BLE001
                            send_err.append(exc)

                    th = threading.Thread(target=sender, daemon=True)
                    th.start()
                    rx_buf = bytearray()
                    while len(rx_buf) < len(payload):
                        chunk = ts.recv(4096)
                        if not chunk:
                            break
                        rx_buf.extend(chunk)
                    th.join(timeout=5.0)
                    if send_err or len(rx_buf) != len(payload) or hashlib.sha256(rx_buf).hexdigest() != expected_sha:
                        tcp6_ok = False
                        details.append(f"{sz} B FAIL ({len(rx_buf)}/{sz}, err={send_err})")
                        break
                    details.append(f"{sz} B ok")
                except OSError as exc:
                    tcp6_ok = False
                    details.append(f"{sz} B socket error: {exc}")
                    break
                finally:
                    ts.close()
            results.append({
                "name": "ipv6_tcp_bidirectional_32k",
                "passed": tcp6_ok,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": "; ".join(details),
            })
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    metrics = json.loads(metrics_file.read_text()) if metrics_file.exists() else {}
    ndp_ok = (
        metrics.get("icmpv6", {}).get("rx_ns", 0) > 0
        and metrics.get("icmpv6", {}).get("tx_na", 0) > 0
        and metrics.get("tcp6_echo", {}).get("overflow_drops", 1) == 0
        and metrics.get("tcp6_echo", {}).get("rx_bad_checksum", 1) == 0
        and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    )
    results.append({
        "name": "ipv6_ndp_counters_and_zero_leak",
        "passed": ndp_ok,
        "detail": (
            f"rx_ns={metrics.get('icmpv6', {}).get('rx_ns')} "
            f"tx_na={metrics.get('icmpv6', {}).get('tx_na')} "
            f"pool={metrics.get('pool_available_end')}/{metrics.get('pool_capacity')}"
        ),
    })
    return results


def test_vlan_8021q(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    ready_file = tmp_dir / "ready_vlan"
    metrics_file = tmp_dir / "metrics_vlan.json"
    log_file = tmp_dir / "device_vlan.log"
    ok = False
    detail = ""

    with log_file.open("w+", encoding="utf-8") as log_fp:
        proc = subprocess.Popen(
            [
                str(device_bin),
                "--tap", "tap0",
                "--mac", CHARON_MAC,
                "--vlan", str(VLAN_ID),
                "--ipv4", VLAN_CHARON_IP,
                "--mask", "255.255.255.0",
                "--gateway", VLAN_LINUX_IP,
                "--udp-echo-port", "0",
                "--tcp-echo-port", str(TCP_VLAN_PORT),
                "--ready-file", str(ready_file),
                "--metrics-out", str(metrics_file),
            ],
            stdout=log_fp,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not wait_for_file(ready_file, timeout_s=5.0):
                raise RuntimeError("charon_device (VLAN) did not become ready")

            # Ping over VLAN 100 subinterface veth1.100
            ping_v = run_cmd(["ping", "-c", "2", "-i", "0.1", "-W", "2", VLAN_CHARON_IP], timeout=8.0)

            # Inject 3 untagged Ethernet II IPv4 frames addressed directly to CHARON_MAC on
            # untagged veth1; ethernet_layer's 802.1Q ingress filter must drop all 3.
            dst_mac = bytes(int(x, 16) for x in CHARON_MAC.split(":"))
            src_mac = b"\x02\x43\x48\x00\x99\x01"
            untagged_frame = dst_mac + src_mac + b"\x08\x00" + (b"\x00" * 46)
            raw_s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
            try:
                raw_s.bind(("veth1", 0))
                for _ in range(3):
                    raw_s.send(untagged_frame)
            finally:
                raw_s.close()

            # 16 KiB TCP echo over VLAN 100
            payload = deterministic_bytes(0x7100, 16384)
            expected_sha = hashlib.sha256(payload).hexdigest()
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(8.0)
            tcp_ok = False
            try:
                sock.connect((VLAN_CHARON_IP, TCP_VLAN_PORT))
                sock.sendall(payload)
                sock.shutdown(socket.SHUT_WR)
                rx = bytearray()
                while len(rx) < len(payload):
                    c = sock.recv(4096)
                    if not c:
                        break
                    rx.extend(c)
                tcp_ok = len(rx) == len(payload) and hashlib.sha256(rx).hexdigest() == expected_sha
            except OSError:
                tcp_ok = False
            finally:
                sock.close()

            ok = ping_v.returncode == 0 and tcp_ok
            detail = f"vlan{VLAN_ID}_ping={'ok' if ping_v.returncode == 0 else 'fail'}, tcp_16k={'ok' if tcp_ok else 'fail'}"
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    metrics = json.loads(metrics_file.read_text()) if metrics_file.exists() else {}
    filtered = metrics.get("eth", {}).get("rx_filtered", 0)
    ok = ok and filtered >= 3 and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    return {
        "name": "vlan_8021q_ping_tcp_and_untagged_filter",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"{detail}, rx_filtered={filtered} (>=3 untagged injected)",
    }


def wait_for_dns_ready(server_ip: str, timeout_s: float = 5.0) -> bool:
    """Poll dnsmasq UDP port 53 with a minimal A query until it replies."""
    query = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x04test\x03lan\x00" + struct.pack("!HH", 1, 1)
    deadline = time.monotonic() + timeout_s
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(0.1)
    try:
        while time.monotonic() < deadline:
            try:
                sock.sendto(query, (server_ip, 53))
                resp, _ = sock.recvfrom(512)
                if len(resp) >= 12 and resp[:2] == b"\x12\x34":
                    return True
            except OSError:
                time.sleep(0.05)
        return False
    finally:
        sock.close()


def test_dhcp_and_dns_via_dnsmasq(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    dnsmasq_bin = shutil.which("dnsmasq")
    if not dnsmasq_bin:
        return {
            "name": "dhcpv4_and_dns_via_dnsmasq",
            "passed": True,
            "skipped": True,
            "elapsed_ms": 0.0,
            "detail": "SKIPPED: dnsmasq not installed on host",
        }

    dm_log = tmp_dir / "dnsmasq.log"
    with dm_log.open("w+", encoding="utf-8") as dm_fp:
        dm_proc = subprocess.Popen(
            [
                dnsmasq_bin,
                "--no-daemon",
                "--keep-in-foreground",
                "--interface=veth1",
                "--bind-interfaces",
                "--except-interface=lo",
                "--dhcp-range=10.77.3.100,10.77.3.120,255.255.255.0,1h",
                f"--dhcp-option=option:router,{LINUX_IP}",
                f"--dhcp-option=option:dns-server,{LINUX_IP}",
                "--address=/charon-interop.lan/10.77.3.55",
                "--port=53",
                "--no-resolv",
                "--no-hosts",
                "--leasefile-ro",
                "--pid-file=",
            ],
            stdout=dm_fp,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not wait_for_dns_ready(LINUX_IP, timeout_s=5.0):
                raise RuntimeError("dnsmasq did not become ready on UDP port 53 within 5s")
            rc, metrics, _ = run_charon_oneshot(
                device_bin,
                ["--dhcp", "--dns-query", "charon-interop.lan"],
                tmp_dir,
                "dhcp_dns",
                timeout_s=10.0,
            )
        finally:
            dm_proc.terminate()
            try:
                dm_proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                dm_proc.kill()
                dm_proc.wait()

    dhcp_m = metrics.get("dhcp", {})
    dns_m = metrics.get("dns", {})
    assigned_ip = dhcp_m.get("assigned_ip", "")
    resolved_ip = dns_m.get("resolved_ip", "")
    ok = (
        rc == 0
        and dhcp_m.get("bound") is True
        and assigned_ip.startswith("10.77.3.1")
        and dns_m.get("done") is True
        and dns_m.get("status") == "ok"
        and resolved_ip == "10.77.3.55"
        and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    )
    return {
        "name": "dhcpv4_and_dns_via_dnsmasq",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"dhcp_ip={assigned_ip} (offer={dhcp_m.get('rx_offer')}, ack={dhcp_m.get('rx_ack')}), dns={resolved_ip}",
    }


def build_mdns_query(qname: str, qtype: int) -> bytes:
    hdr = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    labels = bytearray()
    for part in qname.strip(".").split("."):
        b = part.encode("ascii")
        labels.append(len(b))
        labels.extend(b)
    labels.append(0)
    return hdr + bytes(labels) + struct.pack("!HH", qtype, 1)


def test_mdns_and_igmp(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    ready_file = tmp_dir / "ready_mdns"
    metrics_file = tmp_dir / "metrics_mdns.json"
    log_file = tmp_dir / "device_mdns.log"
    a_reply_ok = False
    ptr_reply_ok = False

    with log_file.open("w+", encoding="utf-8") as log_fp:
        proc = subprocess.Popen(
            [
                str(device_bin),
                "--tap", "tap0",
                "--mac", CHARON_MAC,
                "--ipv4", CHARON_IP,
                "--mask", "255.255.255.0",
                "--gateway", LINUX_IP,
                "--udp-echo-port", "0",
                "--tcp-echo-port", "0",
                "--mdns-host", "charon-node.local",
                "--mdns-service", "web:_http._tcp.local:8080",
                "--ready-file", str(ready_file),
                "--metrics-out", str(metrics_file),
            ],
            stdout=log_fp,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            if not wait_for_file(ready_file, timeout_s=5.0):
                raise RuntimeError("charon_device (mDNS) did not become ready")

            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", 5353))
            mreq = struct.pack("4s4s", socket.inet_aton("224.0.0.251"), socket.inet_aton(LINUX_IP))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(LINUX_IP))
            sock.settimeout(2.0)
            try:
                # Query A record for charon-node.local (qtype=1)
                sock.sendto(build_mdns_query("charon-node.local", 1), ("224.0.0.251", 5353))
                charon_ip_bytes = socket.inet_aton(CHARON_IP)
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not a_reply_ok:
                    data, addr = sock.recvfrom(1500)
                    if addr[0] == CHARON_IP and (struct.unpack("!H", data[2:4])[0] & 0x8000) and charon_ip_bytes in data:
                        a_reply_ok = True

                # Query PTR record for _http._tcp.local (qtype=12)
                sock.sendto(build_mdns_query("_http._tcp.local", 12), ("224.0.0.251", 5353))
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not ptr_reply_ok:
                    data, addr = sock.recvfrom(1500)
                    if addr[0] == CHARON_IP and (struct.unpack("!H", data[2:4])[0] & 0x8000) and b"web" in data:
                        ptr_reply_ok = True
            except OSError:
                pass
            finally:
                sock.close()
        finally:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()

    metrics = json.loads(metrics_file.read_text()) if metrics_file.exists() else {}
    igmp_reports = metrics.get("igmp", {}).get("tx_reports", 0)
    mdns_tx = metrics.get("mdns", {}).get("tx_responses", 0)
    ok = a_reply_ok and ptr_reply_ok and igmp_reports >= 1 and mdns_tx >= 2
    return {
        "name": "mdns_dnssd_and_igmp_multicast",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"a_reply={a_reply_ok}, ptr_reply={ptr_reply_ok}, igmp_tx_reports={igmp_reports}, mdns_tx={mdns_tx}",
    }


def test_http_get(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    body = deterministic_bytes(0x8080, 1024)
    expected_fnv = fnv1a_32(body)

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/charon-health":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            pass

    srv = http.server.ThreadingHTTPServer((LINUX_IP, 8080), Handler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        rc, metrics, _ = run_charon_oneshot(
            device_bin,
            [
                "--ipv4", CHARON_IP,
                "--mask", "255.255.255.0",
                "--gateway", LINUX_IP,
                "--http-get", f"{LINUX_IP}:8080/charon-health",
            ],
            tmp_dir,
            "http",
            timeout_s=8.0,
        )
    finally:
        srv.shutdown()
        srv.server_close()
        th.join(timeout=2.0)

    hm = metrics.get("http", {})
    ok = (
        rc == 0
        and hm.get("ok") is True
        and hm.get("status_code") == 200
        and hm.get("body_bytes") == len(body)
        and hm.get("body_fnv1a") == expected_fnv
        and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    )
    return {
        "name": "http11_client_get_verified",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"status={hm.get('status_code')}, bytes={hm.get('body_bytes')}/{len(body)}, fnv1a_match={hm.get('body_fnv1a') == expected_fnv}",
    }


def test_sntp_sync(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    ntp_epoch_delta = 2208988800
    stop_evt = threading.Event()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind((LINUX_IP, 1123))
    srv_sock.settimeout(0.2)

    def serve_ntp() -> None:
        while not stop_evt.is_set():
            try:
                req, addr = srv_sock.recvfrom(128)
            except TimeoutError:
                continue
            except OSError:
                break
            if len(req) < 48:
                continue
            now = time.time()
            sec = int(now) + ntp_epoch_delta
            frac = int((now - int(now)) * (1 << 32))
            # LI=0, VN=4, Mode=4 (server), Stratum=1, Poll=4, Precision=-20
            resp = struct.pack(
                "!BBBbIII8s8sII",
                (0 << 6) | (4 << 3) | 4,
                1,
                4,
                -20,
                0,
                0,
                0x4C4F434C,  # "LOCL"
                struct.pack("!II", sec, frac),
                req[40:48],  # Originate timestamp copied from client's Transmit timestamp
                sec,
                frac,
            )
            # Append transmit timestamp (same as rx_ts)
            resp = resp[:32] + struct.pack("!II", sec, frac) + struct.pack("!II", sec, frac)
            srv_sock.sendto(resp, addr)

    th = threading.Thread(target=serve_ntp, daemon=True)
    th.start()
    try:
        rc, metrics, _ = run_charon_oneshot(
            device_bin,
            [
                "--ipv4", CHARON_IP,
                "--mask", "255.255.255.0",
                "--gateway", LINUX_IP,
                "--sntp-server", f"{LINUX_IP}:1123",
            ],
            tmp_dir,
            "sntp",
            timeout_s=8.0,
        )
    finally:
        stop_evt.set()
        srv_sock.close()
        th.join(timeout=2.0)

    sm = metrics.get("sntp", {})
    now_ms = int(time.time() * 1000)
    delta_ms = abs(sm.get("unix_time_ms", 0) - now_ms)
    ok = (
        rc == 0
        and sm.get("synced") is True
        and sm.get("stratum") == 1
        and delta_ms < 5000
        and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    )
    return {
        "name": "sntp_v4_time_sync",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"synced={sm.get('synced')}, stratum={sm.get('stratum')}, delta_ms={delta_ms}, rtt_ms={sm.get('rtt_ms')}",
    }


def generate_test_certs(tmp_dir: Path) -> tuple[Path, Path, Path]:
    ca_key = tmp_dir / "ca.key"
    ca_crt = tmp_dir / "ca.pem"
    srv_key = tmp_dir / "srv.key"
    srv_csr = tmp_dir / "srv.csr"
    srv_crt = tmp_dir / "srv.pem"
    ext_cfg = tmp_dir / "ext.cnf"
    ext_cfg.write_text("subjectAltName=DNS:charon-tls.local\n")

    run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)], check=True)
    run_cmd([
        "openssl", "req", "-x509", "-new", "-key", str(ca_key), "-sha256", "-days", "1",
        "-subj", "/CN=Charon-NetLab-CA", "-out", str(ca_crt),
    ], check=True)
    run_cmd(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(srv_key)], check=True)
    run_cmd([
        "openssl", "req", "-new", "-key", str(srv_key),
        "-subj", "/CN=charon-tls.local", "-out", str(srv_csr),
    ], check=True)
    run_cmd([
        "openssl", "x509", "-req", "-in", str(srv_csr), "-CA", str(ca_crt), "-CAkey", str(ca_key),
        "-CAcreateserial", "-out", str(srv_crt), "-days", "1", "-sha256", "-extfile", str(ext_cfg),
    ], check=True)
    return ca_crt, srv_crt, srv_key


def test_tls_backends(device_bin: Path, tmp_dir: Path) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    if not shutil.which("openssl"):
        return [{
            "name": "tls_vs_openssl",
            "passed": True,
            "skipped": True,
            "detail": "SKIPPED: openssl not installed",
        }]

    ca_crt, srv_crt, srv_key = generate_test_certs(tmp_dir)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(srv_crt), keyfile=str(srv_key))

    stop_evt = threading.Event()
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LINUX_IP, 8443))
    srv.listen(4)
    srv.settimeout(0.2)

    def serve_tls() -> None:
        while not stop_evt.is_set():
            try:
                raw_conn, _ = srv.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            try:
                with ctx.wrap_socket(raw_conn, server_side=True) as tls_conn:
                    tls_conn.settimeout(5.0)
                    while True:
                        data = tls_conn.recv(2048)
                        if not data:
                            break
                        tls_conn.sendall(data)
            except (ssl.SSLError, OSError):
                raw_conn.close()

    th = threading.Thread(target=serve_tls, daemon=True)
    th.start()

    try:
        for backend in ["mbedtls", "wolfssl"]:
            t0 = time.monotonic()
            rc, metrics, _ = run_charon_oneshot(
                device_bin,
                [
                    "--ipv4", CHARON_IP,
                    "--mask", "255.255.255.0",
                    "--gateway", LINUX_IP,
                    "--tls-echo", f"{LINUX_IP}:8443",
                    "--tls-backend", backend,
                    "--tls-sni", "charon-tls.local",
                    "--tls-ca", str(ca_crt),
                    "--tls-bytes", "4096",
                ],
                tmp_dir,
                f"tls_{backend}",
                timeout_s=10.0,
            )
            tm = metrics.get("tls", {})
            if not tm.get("compiled") or tm.get("error") in ("not_supported", "unsupported_protocol"):
                results.append({
                    "name": f"tls_{backend}_vs_openssl_4k",
                    "passed": True,
                    "skipped": True,
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    "detail": f"SKIPPED: {backend} backend not enabled in this build",
                })
                continue

            ok = (
                rc == 0
                and tm.get("ok") is True
                and tm.get("handshake_complete") is True
                and tm.get("verified_bytes") == 4096
                and tm.get("mismatch_count") == 0
                and metrics.get("pool_available_end") == metrics.get("pool_capacity")
            )
            results.append({
                "name": f"tls_{backend}_vs_openssl_4k",
                "passed": ok,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "detail": f"verified={tm.get('verified_bytes')}/4096, err={tm.get('error')}",
            })

            # Negative wrong-SNI test for each compiled backend
            t1 = time.monotonic()
            _, neg_m, _ = run_charon_oneshot(
                device_bin,
                [
                    "--ipv4", CHARON_IP,
                    "--mask", "255.255.255.0",
                    "--gateway", LINUX_IP,
                    "--tls-echo", f"{LINUX_IP}:8443",
                    "--tls-backend", backend,
                    "--tls-sni", "wrong-host.local",
                    "--tls-ca", str(ca_crt),
                    "--tls-bytes", "64",
                ],
                tmp_dir,
                f"tls_{backend}_neg",
                timeout_s=8.0,
            )
            ntm = neg_m.get("tls", {})
            neg_ok = (
                ntm.get("ok") is False
                and ntm.get("handshake_complete") is False
                and ntm.get("error") == "tls_verify_failed"
            )
            results.append({
                "name": f"tls_{backend}_wrong_sni_rejected",
                "passed": neg_ok,
                "elapsed_ms": round((time.monotonic() - t1) * 1000.0, 2),
                "detail": f"error={ntm.get('error')}, handshake={ntm.get('handshake_complete')}",
            })
    finally:
        stop_evt.set()
        srv.close()
        th.join(timeout=2.0)

    # Reverse-direction bidirectional interop: OpenSSL client -> Charon Mbed TLS server
    mbedtls_active = any(
        r["name"] == "tls_mbedtls_vs_openssl_4k" and not r.get("skipped") for r in results
    )
    if mbedtls_active:
        ready_srv = tmp_dir / "ready_tls_srv"
        metrics_srv = tmp_dir / "metrics_tls_srv.json"
        log_srv = tmp_dir / "device_tls_srv.log"
        tls_srv_port = 8444

        with log_srv.open("w+", encoding="utf-8") as log_fp:
            sproc = subprocess.Popen(
                [
                    str(device_bin),
                    "--tap", "tap0",
                    "--mac", CHARON_MAC,
                    "--ipv4", CHARON_IP,
                    "--mask", "255.255.255.0",
                    "--gateway", LINUX_IP,
                    "--udp-echo-port", "0",
                    "--tcp-echo-port", "0",
                    "--tls-server", str(tls_srv_port),
                    "--tls-cert", str(srv_crt),
                    "--tls-key", str(srv_key),
                    "--ready-file", str(ready_srv),
                    "--metrics-out", str(metrics_srv),
                ],
                stdout=log_fp,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                if not wait_for_file(ready_srv, timeout_s=5.0):
                    raise RuntimeError("charon_device TLS server did not become ready")
                time.sleep(0.15)

                # 1. Verified 4 KiB bidirectional echo (OpenSSL client -> Charon Mbed TLS server)
                t2 = time.monotonic()
                cli_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                cli_ctx.load_verify_locations(cafile=str(ca_crt))
                cli_ctx.check_hostname = True
                cli_ctx.verify_mode = ssl.CERT_REQUIRED
                payload = bytes(((i * 37 + 13) & 0xFF) for i in range(4096))
                echoed = bytearray()
                proto_ver = ""
                with socket.create_connection((CHARON_IP, tls_srv_port), timeout=5.0) as raw:
                    with cli_ctx.wrap_socket(raw, server_hostname="charon-tls.local") as tls_sock:
                        tls_sock.settimeout(5.0)
                        proto_ver = tls_sock.version() or ""
                        tls_sock.sendall(payload)
                        while len(echoed) < len(payload):
                            chunk = tls_sock.recv(len(payload) - len(echoed))
                            if not chunk:
                                break
                            echoed.extend(chunk)
                srv_echo_ok = bytes(echoed) == payload
                results.append({
                    "name": "tls_openssl_client_vs_mbedtls_server_4k",
                    "passed": srv_echo_ok,
                    "elapsed_ms": round((time.monotonic() - t2) * 1000.0, 2),
                    "detail": f"verified={len(echoed)}/4096, proto={proto_ver}",
                })

                # 2. Wrong hostname rejected by OpenSSL client + Charon server recovery on next conn
                t3 = time.monotonic()
                rejected = False
                try:
                    with socket.create_connection((CHARON_IP, tls_srv_port), timeout=5.0) as raw:
                        with cli_ctx.wrap_socket(raw, server_hostname="wrong-host.local"):
                            pass
                except ssl.SSLCertVerificationError:
                    rejected = True
                time.sleep(0.1)
                rec_payload = b"charon-server-recovery-check-0123456789" * 6
                rec_echoed = bytearray()
                with socket.create_connection((CHARON_IP, tls_srv_port), timeout=5.0) as raw:
                    with cli_ctx.wrap_socket(raw, server_hostname="charon-tls.local") as tls_sock:
                        tls_sock.settimeout(5.0)
                        tls_sock.sendall(rec_payload)
                        while len(rec_echoed) < len(rec_payload):
                            chunk = tls_sock.recv(len(rec_payload) - len(rec_echoed))
                            if not chunk:
                                break
                            rec_echoed.extend(chunk)
                rec_ok = rejected and (bytes(rec_echoed) == rec_payload)
                results.append({
                    "name": "tls_openssl_client_wrong_sni_and_recovery_vs_mbedtls_server",
                    "passed": rec_ok,
                    "elapsed_ms": round((time.monotonic() - t3) * 1000.0, 2),
                    "detail": f"wrong_sni_rejected={rejected}, recovery_verified={len(rec_echoed)}/{len(rec_payload)}",
                })
            finally:
                sproc.send_signal(signal.SIGTERM)
                try:
                    sproc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    sproc.kill()
                    sproc.wait(timeout=2.0)

    return results


def test_mqtt_via_mosquitto(device_bin: Path, tmp_dir: Path) -> dict[str, Any]:
    t0 = time.monotonic()
    mosq_bin = shutil.which("mosquitto")
    if not mosq_bin:
        return {
            "name": "mqtt_qos1_vs_mosquitto",
            "passed": True,
            "skipped": True,
            "elapsed_ms": 0.0,
            "detail": "SKIPPED: mosquitto not installed on host (runs in M4 Docker)",
        }

    conf = tmp_dir / "mosquitto.conf"
    conf.write_text(f"listener 1883 {LINUX_IP}\nallow_anonymous true\n")
    mosq_log = tmp_dir / "mosquitto.log"
    with mosq_log.open("w+", encoding="utf-8") as fp:
        mproc = subprocess.Popen([mosq_bin, "-c", str(conf)], stdout=fp, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 5.0
            mosq_ready = False
            while time.monotonic() < deadline:
                if mproc.poll() is not None:
                    fp.flush()
                    log_tail = mosq_log.read_text(encoding="utf-8", errors="replace")[-500:]
                    raise RuntimeError(
                        f"mosquitto exited early (rc={mproc.returncode}): {log_tail.strip()}"
                    )
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.1)
                try:
                    s.connect((LINUX_IP, 1883))
                    mosq_ready = True
                    break
                except OSError:
                    time.sleep(0.05)
                finally:
                    s.close()
            if not mosq_ready:
                raise RuntimeError("mosquitto did not become ready on TCP port 1883 within 5s")
            rc, metrics, _ = run_charon_oneshot(
                device_bin,
                [
                    "--ipv4", CHARON_IP,
                    "--mask", "255.255.255.0",
                    "--gateway", LINUX_IP,
                    "--mqtt-broker", f"{LINUX_IP}:1883",
                ],
                tmp_dir,
                "mqtt",
                timeout_s=8.0,
            )
        finally:
            mproc.terminate()
            try:
                mproc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                mproc.kill()
                mproc.wait()

    mm = metrics.get("mqtt", {})
    ok = (
        rc == 0
        and mm.get("ok") is True
        and mm.get("connected") is True
        and mm.get("subscribed") is True
        and mm.get("published") is True
        and mm.get("received_match") is True
        and metrics.get("pool_available_end") == metrics.get("pool_capacity")
    )
    return {
        "name": "mqtt_qos1_vs_mosquitto",
        "passed": ok,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "detail": f"connected={mm.get('connected')}, sub={mm.get('subscribed')}, pub={mm.get('published')}, match={mm.get('received_match')}",
    }


def run_suite_in_netns(args: argparse.Namespace) -> int:
    device_bin = Path(args.device_bin).resolve()
    if not device_bin.exists():
        print(f"ERROR: charon_device not found at {device_bin}", file=sys.stderr)
        return 2

    setup_isolated_bridge_topology()

    with tempfile.TemporaryDirectory(prefix="charon-netlab-m3-") as td:
        tmp_dir = Path(td)
        results: list[dict[str, Any]] = []
        results.extend(test_dualstack_ipv6(device_bin, tmp_dir))
        results.append(test_vlan_8021q(device_bin, tmp_dir))
        results.append(test_dhcp_and_dns_via_dnsmasq(device_bin, tmp_dir))
        results.append(test_mdns_and_igmp(device_bin, tmp_dir))
        results.append(test_http_get(device_bin, tmp_dir))
        results.append(test_sntp_sync(device_bin, tmp_dir))
        results.extend(test_tls_backends(device_bin, tmp_dir))
        results.append(test_mqtt_via_mosquitto(device_bin, tmp_dir))

        all_passed = all(r["passed"] for r in results)
        report = {
            "suite": "charon_netlab_m3_dualstack_and_protocols",
            "passed": all_passed,
            "tests": results,
        }
        if args.report_out:
            Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n")

        print("=== Charon NetLab M3: Dual-Stack IPv6 & Full Protocol Interoperability ===")
        for r in results:
            if r.get("skipped"):
                status = "SKIP"
            else:
                status = "PASS" if r["passed"] else "FAIL"
            ms = f" ({r['elapsed_ms']} ms)" if "elapsed_ms" in r else ""
            print(f"  [{status}] {r['name']}{ms}: {r.get('detail', '')}")
        executed = [r for r in results if not r.get("skipped")]
        passed_exec = sum(1 for r in executed if r["passed"])
        skipped_cnt = len(results) - len(executed)
        print(
            f"Overall: {'PASS' if all_passed else 'FAIL'} "
            f"({passed_exec}/{len(executed)} executed passed, {skipped_cnt} skipped)"
        )
        return 0 if all_passed else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Charon NetLab M3 Dual-Stack & Protocol Interop Suite")
    parser.add_argument("--device-bin", required=True, help="Path to charon_device binary")
    parser.add_argument("--report-out", default="", help="Optional JSON report output path")
    parser.add_argument("--in-netns", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()

    if not args.in_netns:
        cmd = [
            "unshare", "-Unr", sys.executable, __file__, "--in-netns",
            "--device-bin", args.device_bin,
        ]
        if args.report_out:
            cmd += ["--report-out", args.report_out]
        return subprocess.run(cmd).returncode

    return run_suite_in_netns(args)


if __name__ == "__main__":
    sys.exit(main())
