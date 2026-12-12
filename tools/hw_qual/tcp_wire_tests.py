#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Targeted raw-socket wire-level tests for Charon physical Ethernet qualification.

Designed to run inside `docker run --rm --net=host --cap-add=NET_RAW --entrypoint python3`
using ONLY the Python 3 standard library.

Safety guarantees:
  - ZERO broadcast or multicast packets are ever transmitted.
  - Every Ethernet frame is unicast to the target board's MAC address.
  - Virtual peer IP (default 192.168.8.249) uses a locally-administered unicast MAC
    and ONLY answers ARP requests originating from the target board's IPv4 address,
    so the host Linux kernel never interferes or sends RST, and no other LAN device
    is ever probed or affected.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ETH_P_ALL = 0x0003
ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806
ETH_P_IPV6 = 0x86DD

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10


def mac_str_to_bytes(mac: str) -> bytes:
    parts = mac.strip().split(":")
    if len(parts) != 6:
        raise ValueError(f"invalid MAC address: {mac!r}")
    return bytes(int(p, 16) for p in parts)


def mac_bytes_to_str(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def inet_checksum(data: bytes) -> int:
    """RFC 1071 16-bit one's complement checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_ipv4_tcp_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
    ip_id: int = 0x1234,
) -> bytes:
    """Construct a complete Ethernet + IPv4 + TCP frame."""
    src_ip_b = ipaddress.IPv4Address(src_ip).packed
    dst_ip_b = ipaddress.IPv4Address(dst_ip).packed

    tcp_hdr_no_csum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (5 << 4),  # data offset = 5 (20 bytes)
        flags & 0x3F,
        window & 0xFFFF,
        0,
        0,
    )
    tcp_len = len(tcp_hdr_no_csum) + len(payload)
    pseudo = struct.pack("!4s4sBBH", src_ip_b, dst_ip_b, 0, socket.IPPROTO_TCP, tcp_len)
    tcp_csum = inet_checksum(pseudo + tcp_hdr_no_csum + payload)
    tcp_seg = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            (5 << 4),
            flags & 0x3F,
            window & 0xFFFF,
            tcp_csum,
            0,
        )
        + payload
    )

    total_len = 20 + len(tcp_seg)
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,  # DF
        64,
        socket.IPPROTO_TCP,
        0,
        src_ip_b,
        dst_ip_b,
    )
    ip_csum = inet_checksum(ip_hdr_no_csum)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,
        64,
        socket.IPPROTO_TCP,
        ip_csum,
        src_ip_b,
        dst_ip_b,
    )
    eth_hdr = struct.pack("!6s6sH", dst_mac, src_mac, ETH_P_IP)
    return eth_hdr + ip_hdr + tcp_seg


def build_arp_reply_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip: str,
    dst_ip: str,
) -> bytes:
    """Build a unicast Ethernet + ARP Reply frame."""
    eth_hdr = struct.pack("!6s6sH", dst_mac, src_mac, ETH_P_ARP)
    arp = struct.pack(
        "!HHBBH6s4s6s4s",
        1,  # Ethernet
        ETH_P_IP,
        6,
        4,
        2,  # Reply
        src_mac,
        ipaddress.IPv4Address(src_ip).packed,
        dst_mac,
        ipaddress.IPv4Address(dst_ip).packed,
    )
    return eth_hdr + arp


def build_unicast_ra_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6_ll: str,
    dst_ip6_ll: str,
    prefix: str = "fd43:4852:4e00::",
    prefix_len: int = 64,
    router_lifetime: int = 1800,
    valid_lifetime: int = 3600,
    preferred_lifetime: int = 1800,
) -> bytes:
    """Build a unicast Ethernet + IPv6 + ICMPv6 Router Advertisement frame (RFC 4861)."""
    src_ip6_b = ipaddress.IPv6Address(src_ip6_ll).packed
    dst_ip6_b = ipaddress.IPv6Address(dst_ip6_ll).packed
    prefix_b = ipaddress.IPv6Address(prefix).packed

    # ICMPv6 RA header: Type=134, Code=0, Checksum=0, CurHopLimit=64, Flags=0,
    # RouterLifetime, ReachableTime=0, RetransTimer=0
    ra_hdr = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, router_lifetime, 0, 0)

    # Option 1: Source Link-Layer Address (Type=1, Len=1 unit of 8B, 6B MAC)
    opt_slla = struct.pack("!BB6s", 1, 1, src_mac)

    # Option 3: Prefix Information (Type=3, Len=4 units of 8B = 32B)
    # Flags: L=0x80 (on-link), A=0x40 (autonomous SLAAC) => 0xC0
    opt_pio = struct.pack(
        "!BBBBIII16s",
        3,
        4,
        prefix_len,
        0xC0,
        valid_lifetime,
        preferred_lifetime,
        0,
        prefix_b,
    )

    icmp_no_csum = ra_hdr + opt_slla + opt_pio
    pseudo = struct.pack("!16s16sI3xB", src_ip6_b, dst_ip6_b, len(icmp_no_csum), 58)
    csum = inet_checksum(pseudo + icmp_no_csum)
    icmp = ra_hdr[:2] + struct.pack("!H", csum) + ra_hdr[4:] + opt_slla + opt_pio

    # IPv6 Header: Version=6, TC=0, FlowLabel=0, PayloadLen, NextHeader=58 (ICMPv6), HopLimit=255
    ip6_hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(icmp),
        58,
        255,
        src_ip6_b,
        dst_ip6_b,
    )
    eth_hdr = struct.pack("!6s6sH", dst_mac, src_mac, ETH_P_IPV6)
    return eth_hdr + ip6_hdr + icmp


def parse_tcp_from_eth(
    frame: bytes,
    expected_src_ip: str,
    expected_dst_ip: str,
    expected_src_port: int,
    expected_dst_port: int,
) -> Optional[Dict[str, Any]]:
    """Parse an Ethernet + IPv4 + TCP frame matching the expected 4-tuple."""
    if len(frame) < 14 + 20 + 20:
        return None
    eth_type = struct.unpack("!H", frame[12:14])[0]
    if eth_type != ETH_P_IP:
        return None
    ver_ihl = frame[14]
    if (ver_ihl >> 4) != 4:
        return None
    ihl = (ver_ihl & 0x0F) * 4
    total_len = struct.unpack("!H", frame[16:18])[0]
    proto = frame[23]
    if proto != socket.IPPROTO_TCP:
        return None
    src_ip = str(ipaddress.IPv4Address(frame[26:30]))
    dst_ip = str(ipaddress.IPv4Address(frame[30:34]))
    if src_ip != expected_src_ip or dst_ip != expected_dst_ip:
        return None

    tcp_off = 14 + ihl
    ip_end = 14 + total_len
    if ip_end > len(frame) or tcp_off + 20 > ip_end:
        return None
    sport, dport, seq, ack, off_res, flags, window, csum, urgp = struct.unpack(
        "!HHIIBBHHH", frame[tcp_off : tcp_off + 20]
    )
    if sport != expected_src_port or dport != expected_dst_port:
        return None
    tcp_hdr_len = (off_res >> 4) * 4
    if tcp_off + tcp_hdr_len > ip_end:
        return None
    payload = frame[tcp_off + tcp_hdr_len : ip_end]
    return {
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "window": window,
        "payload": payload,
    }


class RawTcpSession:
    """Minimal userspace TCP peer over AF_PACKET using a virtual IP & unicast MAC."""

    def __init__(
        self,
        iface: str,
        virtual_ip: str,
        virtual_mac: str,
        target_ip: str,
        target_mac: str,
        target_port: int,
        local_port: Optional[int] = None,
    ) -> None:
        self.iface = iface
        self.virtual_ip = virtual_ip
        self.virtual_mac_b = mac_str_to_bytes(virtual_mac)
        self.target_ip = target_ip
        self.target_mac_b = mac_str_to_bytes(target_mac)
        self.target_port = target_port
        self.local_port = local_port or random.randint(41000, 59000)
        self.seq = random.randint(100000, 0x7FFFFFFF)
        self.ack = 0
        self._ip_id = random.randint(1, 0xFFFF)
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self._sock.bind((self.iface, 0))
        self._sock.settimeout(0.1)

    def close_socket(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _next_ip_id(self) -> int:
        self._ip_id = (self._ip_id + 1) & 0xFFFF
        return self._ip_id

    def send_tcp(
        self,
        flags: int,
        payload: bytes = b"",
        seq: Optional[int] = None,
        ack: Optional[int] = None,
        window: int = 8192,
    ) -> None:
        frame = build_ipv4_tcp_frame(
            src_mac=self.virtual_mac_b,
            dst_mac=self.target_mac_b,
            src_ip=self.virtual_ip,
            dst_ip=self.target_ip,
            src_port=self.local_port,
            dst_port=self.target_port,
            seq=self.seq if seq is None else seq,
            ack=self.ack if ack is None else ack,
            flags=flags,
            window=window,
            payload=payload,
            ip_id=self._next_ip_id(),
        )
        self._sock.send(frame)

    def _maybe_answer_arp(self, frame: bytes) -> bool:
        """Answer ARP who-has for our virtual IP ONLY if requested by the target board."""
        if len(frame) < 42:
            return False
        eth_type = struct.unpack("!H", frame[12:14])[0]
        if eth_type != ETH_P_ARP:
            return False
        htype, ptype, hlen, plen, oper = struct.unpack("!HHBBH", frame[14:22])
        if htype != 1 or ptype != ETH_P_IP or hlen != 6 or plen != 4 or oper != 1:
            return False
        sender_mac = frame[22:28]
        sender_ip = str(ipaddress.IPv4Address(frame[28:32]))
        target_ip = str(ipaddress.IPv4Address(frame[38:42]))
        if sender_ip == self.target_ip and target_ip == self.virtual_ip:
            reply = build_arp_reply_frame(
                src_mac=self.virtual_mac_b,
                dst_mac=sender_mac,
                src_ip=self.virtual_ip,
                dst_ip=self.target_ip,
            )
            self._sock.send(reply)
            return True
        return False

    def recv_tcp(self, timeout: float = 2.0) -> Optional[Dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.01, min(0.1, deadline - time.monotonic()))
            self._sock.settimeout(rem)
            try:
                frame = self._sock.recv(65535)
            except socket.timeout:
                continue
            if self._maybe_answer_arp(frame):
                continue
            seg = parse_tcp_from_eth(
                frame,
                expected_src_ip=self.target_ip,
                expected_dst_ip=self.virtual_ip,
                expected_src_port=self.target_port,
                expected_dst_port=self.local_port,
            )
            if seg is not None:
                return seg
        return None

    def handshake(self, timeout: float = 3.0) -> Tuple[bool, str]:
        self.send_tcp(TCP_SYN, window=8192)
        syn_ack = self.recv_tcp(timeout=timeout)
        if syn_ack is None:
            return False, "timeout waiting for SYN-ACK"
        if (syn_ack["flags"] & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK):
            return False, f"expected SYN-ACK, got flags=0x{syn_ack['flags']:02x}"
        if syn_ack["ack"] != ((self.seq + 1) & 0xFFFFFFFF):
            return False, f"SYN-ACK ack mismatch ({syn_ack['ack']} != {self.seq + 1})"
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        self.ack = (syn_ack["seq"] + 1) & 0xFFFFFFFF
        self.send_tcp(TCP_ACK, window=8192)
        return True, "ok"

    def close_gracefully(self) -> None:
        self.send_tcp(TCP_FIN | TCP_ACK, window=8192)
        self.seq = (self.seq + 1) & 0xFFFFFFFF
        seg = self.recv_tcp(timeout=0.8)
        if seg and (seg["flags"] & TCP_FIN):
            self.ack = (seg["seq"] + len(seg["payload"]) + 1) & 0xFFFFFFFF
            self.send_tcp(TCP_ACK, window=8192)


def run_slaac_ra(
    iface: str,
    target_mac: str,
    target_ip6_ll: str,
    prefix: str = "fd43:4852:4e00::",
    router_mac: str = "02:43:48:52:4e:02",
    router_ip6_ll: str = "fe80::43:48ff:fe52:4e02",
    count: int = 2,
) -> Dict[str, Any]:
    """Send targeted unicast IPv6 Router Advertisement(s) ONLY to target board."""
    frame = build_unicast_ra_frame(
        src_mac=mac_str_to_bytes(router_mac),
        dst_mac=mac_str_to_bytes(target_mac),
        src_ip6_ll=router_ip6_ll,
        dst_ip6_ll=target_ip6_ll,
        prefix=prefix,
    )
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        sock.bind((iface, 0))
        for i in range(count):
            sock.send(frame)
            if i + 1 < count:
                time.sleep(0.25)
    finally:
        sock.close()
    return {
        "test": "slaac_unicast_ra",
        "passed": True,
        "frames_sent": count,
        "dst_mac": target_mac,
        "dst_ip6_ll": target_ip6_ll,
        "prefix": f"{prefix}/64",
    }


def run_tcp_ooo_test(
    iface: str,
    virtual_ip: str,
    virtual_mac: str,
    target_ip: str,
    target_mac: str,
    target_port: int,
) -> Dict[str, Any]:
    """Verify Charon TCP out-of-order segment reassembly on the physical wire."""
    sess = RawTcpSession(iface, virtual_ip, virtual_mac, target_ip, target_mac, target_port)
    try:
        ok, msg = sess.handshake()
        if not ok:
            return {"test": "tcp_out_of_order", "passed": False, "reason": f"handshake: {msg}"}

        seg1 = b"CHARON-OOO-SEG1-" + b"A" * 48
        seg2 = b"CHARON-OOO-SEG2-" + b"B" * 48
        expected = seg1 + seg2
        base_seq = sess.seq

        # Send segment 2 FIRST (out of order!)
        sess.send_tcp(TCP_PSH | TCP_ACK, payload=seg2, seq=(base_seq + len(seg1)) & 0xFFFFFFFF)
        time.sleep(0.05)
        # Now send segment 1 (fills the gap)
        sess.send_tcp(TCP_PSH | TCP_ACK, payload=seg1, seq=base_seq)
        sess.seq = (base_seq + len(expected)) & 0xFFFFFFFF

        received = bytearray()
        deadline = time.monotonic() + 3.0
        while len(received) < len(expected) and time.monotonic() < deadline:
            seg = sess.recv_tcp(timeout=max(0.1, deadline - time.monotonic()))
            if seg is None:
                break
            if seg["flags"] & TCP_RST:
                return {"test": "tcp_out_of_order", "passed": False, "reason": "received RST"}
            if seg["payload"]:
                # Accept in-order bytes relative to sess.ack
                if seg["seq"] == sess.ack:
                    received.extend(seg["payload"])
                    sess.ack = (sess.ack + len(seg["payload"])) & 0xFFFFFFFF
                sess.send_tcp(TCP_ACK, window=8192)

        sess.close_gracefully()
        passed = bytes(received) == expected
        return {
            "test": "tcp_out_of_order",
            "passed": passed,
            "bytes_sent": len(expected),
            "bytes_received": len(received),
            "reason": "ok" if passed else f"payload mismatch (got {len(received)}/{len(expected)} bytes)",
        }
    finally:
        sess.close_socket()


def run_tcp_rto_test(
    iface: str,
    virtual_ip: str,
    virtual_mac: str,
    target_ip: str,
    target_mac: str,
    target_port: int,
    rto_wait_s: float = 5.0,
) -> Dict[str, Any]:
    """Verify Charon TCP RTO retransmission by withholding ACK for echoed data."""
    sess = RawTcpSession(iface, virtual_ip, virtual_mac, target_ip, target_mac, target_port)
    try:
        ok, msg = sess.handshake()
        if not ok:
            return {"test": "tcp_rto_retransmission", "passed": False, "reason": f"handshake: {msg}"}

        payload = b"CHARON-RTO-TEST-PAYLOAD-0123456789ABCDEF"
        sess.send_tcp(TCP_PSH | TCP_ACK, payload=payload)
        sess.seq = (sess.seq + len(payload)) & 0xFFFFFFFF

        # Wait for first echoed data segment
        first_seg = None
        t0 = time.monotonic()
        while time.monotonic() - t0 < 2.0:
            seg = sess.recv_tcp(timeout=0.5)
            if seg and seg["payload"]:
                first_seg = seg
                break
        if first_seg is None:
            return {"test": "tcp_rto_retransmission", "passed": False, "reason": "no initial echo received"}

        t_first = time.monotonic()
        target_seq = first_seg["seq"]
        retrans_count = 0
        first_rto_ms: Optional[float] = None

        # Withhold ACK and wait for retransmission of target_seq
        while time.monotonic() - t_first < rto_wait_s:
            seg = sess.recv_tcp(timeout=0.5)
            if seg is None:
                continue
            if seg["flags"] & TCP_RST:
                return {"test": "tcp_rto_retransmission", "passed": False, "reason": "received RST before RTO"}
            if seg["payload"] and seg["seq"] == target_seq:
                retrans_count += 1
                if first_rto_ms is None:
                    first_rto_ms = round((time.monotonic() - t_first) * 1000.0, 2)
                break

        # Acknowledge and close cleanly
        sess.ack = (target_seq + len(first_seg["payload"])) & 0xFFFFFFFF
        sess.send_tcp(TCP_ACK, window=8192)
        sess.close_gracefully()

        passed = retrans_count >= 1
        return {
            "test": "tcp_rto_retransmission",
            "passed": passed,
            "retransmissions_observed": retrans_count,
            "first_rto_ms": first_rto_ms,
            "reason": "ok" if passed else f"no retransmission observed within {rto_wait_s}s",
        }
    finally:
        sess.close_socket()


def run_tcp_zero_window_test(
    iface: str,
    virtual_ip: str,
    virtual_mac: str,
    target_ip: str,
    target_mac: str,
    target_port: int,
    hold_s: float = 1.5,
) -> Dict[str, Any]:
    """Verify Charon honors advertised zero receive window and resumes on window open."""
    sess = RawTcpSession(iface, virtual_ip, virtual_mac, target_ip, target_mac, target_port)
    try:
        ok, msg = sess.handshake()
        if not ok:
            return {"test": "tcp_zero_window", "passed": False, "reason": f"handshake: {msg}"}

        payload = b"CHARON-ZWIN-" + bytes(range(256))
        # Send echo payload while advertising window=0
        sess.send_tcp(TCP_PSH | TCP_ACK, payload=payload, window=0)
        sess.seq = (sess.seq + len(payload)) & 0xFFFFFFFF

        # Observe during zero-window hold period:
        # RFC 793 allows at most 1-byte zero-window probes (or 0 bytes).
        bytes_during_zwin = 0
        probes_seen = 0
        t_hold = time.monotonic()
        while time.monotonic() - t_hold < hold_s:
            seg = sess.recv_tcp(timeout=0.3)
            if seg is None:
                continue
            if seg["flags"] & TCP_RST:
                return {"test": "tcp_zero_window", "passed": False, "reason": "received RST during zero-window"}
            plen = len(seg["payload"])
            if plen == 1:
                probes_seen += 1
                # Reply with zero-window ACK (do not advance ack if probe wasn't accepted, or accept 1B)
                sess.send_tcp(TCP_ACK, window=0)
            elif plen > 1:
                bytes_during_zwin += plen
                sess.send_tcp(TCP_ACK, window=0)

        # Now open the window to 8192 bytes!
        sess.send_tcp(TCP_ACK, window=8192)

        received = bytearray()
        deadline = time.monotonic() + 4.0
        while len(received) < len(payload) and time.monotonic() < deadline:
            seg = sess.recv_tcp(timeout=max(0.1, deadline - time.monotonic()))
            if seg is None:
                break
            if seg["flags"] & TCP_RST:
                return {"test": "tcp_zero_window", "passed": False, "reason": "received RST after window open"}
            if seg["payload"]:
                if seg["seq"] == sess.ack:
                    received.extend(seg["payload"])
                    sess.ack = (sess.ack + len(seg["payload"])) & 0xFFFFFFFF
                sess.send_tcp(TCP_ACK, window=8192)

        sess.close_gracefully()
        window_honored = bytes_during_zwin == 0
        payload_ok = bytes(received) == payload
        passed = window_honored and payload_ok
        reason = "ok"
        if not window_honored:
            reason = f"peer transmitted {bytes_during_zwin}B while window=0"
        elif not payload_ok:
            reason = f"after window open received {len(received)}/{len(payload)}B"
        return {
            "test": "tcp_zero_window",
            "passed": passed,
            "bytes_during_zero_window": bytes_during_zwin,
            "zero_window_probes_seen": probes_seen,
            "bytes_after_open": len(received),
            "bytes_expected": len(payload),
            "reason": reason,
        }
    finally:
        sess.close_socket()


def run_wire_test_via_docker(
    subcommand: str,
    docker_image: str,
    extra_args: List[str],
    timeout: float = 30.0,
) -> Dict[str, Any]:
    """Invoke this script inside a privileged-NET_RAW docker container and parse JSON output."""
    script_dir = Path(__file__).resolve().parent
    cmd = [
        "docker",
        "run",
        "--rm",
        "--net=host",
        "--cap-add=NET_RAW",
        "-v",
        f"{script_dir}:/hw_qual:ro",
        "--entrypoint",
        "python3",
        docker_image,
        "/hw_qual/tcp_wire_tests.py",
        subcommand,
        *extra_args,
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = proc.stdout.strip()
    if proc.returncode != 0:
        return {
            "passed": False,
            "error": f"docker wire test exited {proc.returncode}",
            "stderr": proc.stderr.strip()[:500],
            "stdout": out[:500],
        }
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        return {
            "passed": False,
            "error": f"invalid JSON from wire test: {exc}",
            "stdout": out[:500],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Charon targeted raw-socket wire tests.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_slaac = sub.add_parser("slaac", help="Send unicast IPv6 Router Advertisement to target board.")
    p_slaac.add_argument("--iface", required=True)
    p_slaac.add_argument("--target-mac", required=True)
    p_slaac.add_argument("--target-ip6-ll", required=True)
    p_slaac.add_argument("--prefix", default="fd43:4852:4e00::")

    for name in ("tcp-ooo", "tcp-rto", "tcp-zero-window", "all"):
        p = sub.add_parser(name, help=f"Run {name} wire test.")
        p.add_argument("--iface", required=True)
        p.add_argument("--virtual-ip", default="192.168.8.249")
        p.add_argument("--virtual-mac", default="02:43:48:52:4e:01")
        p.add_argument("--target-ip", required=True)
        p.add_argument("--target-mac", required=True)
        p.add_argument("--target-port", type=int, default=7000)

    args = parser.parse_args()

    if args.cmd == "slaac":
        res = run_slaac_ra(args.iface, args.target_mac, args.target_ip6_ll, args.prefix)
    elif args.cmd == "tcp-ooo":
        res = run_tcp_ooo_test(
            args.iface, args.virtual_ip, args.virtual_mac, args.target_ip, args.target_mac, args.target_port
        )
    elif args.cmd == "tcp-rto":
        res = run_tcp_rto_test(
            args.iface, args.virtual_ip, args.virtual_mac, args.target_ip, args.target_mac, args.target_port
        )
    elif args.cmd == "tcp-zero-window":
        res = run_tcp_zero_window_test(
            args.iface, args.virtual_ip, args.virtual_mac, args.target_ip, args.target_mac, args.target_port
        )
    else:
        r_ooo = run_tcp_ooo_test(
            args.iface, args.virtual_ip, args.virtual_mac, args.target_ip, args.target_mac, args.target_port
        )
        r_rto = run_tcp_rto_test(
            args.iface, args.virtual_ip, args.virtual_mac, args.target_ip, args.target_mac, args.target_port
        )
        r_zwin = run_tcp_zero_window_test(
            args.iface, args.virtual_ip, args.virtual_mac, args.target_ip, args.target_mac, args.target_port
        )
        res = {
            "passed": bool(r_ooo["passed"] and r_rto["passed"] and r_zwin["passed"]),
            "results": [r_ooo, r_rto, r_zwin],
        }

    print(json.dumps(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
