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
import hashlib
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time
import zlib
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

SOL_PACKET = 263
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1


def _enable_promisc(sock: socket.socket, iface: str) -> None:
    """Enable temporary promiscuous mode on AF_PACKET socket (reverted automatically on close)."""
    ifindex = socket.if_nametoindex(iface)
    mreq = struct.pack("IHH8s", ifindex, PACKET_MR_PROMISC, 0, b"")
    sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)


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
        _enable_promisc(self._sock, self.iface)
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


# --- Physical-Wire Unicast IPv6 Tests (NDP, ICMPv6, UDPv6, TCPv6) ---

_FRAME_MAGIC = b"CHRN"
_FRAME_HDR_FMT = "!4sII"
_FRAME_HDR_SIZE = struct.calcsize(_FRAME_HDR_FMT)
_FRAME_TRL_FMT = "!I"
_FRAME_TRL_SIZE = struct.calcsize(_FRAME_TRL_FMT)
_FRAME_OVERHEAD = _FRAME_HDR_SIZE + _FRAME_TRL_SIZE


def _wire_build_framed_packet(seq: int, payload_len: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < payload_len:
        out.extend(hashlib.sha256(struct.pack("!II", (0xC4A204 ^ seq) & 0xFFFFFFFF, counter)).digest())
        counter += 1
    payload = bytes(out[:payload_len])
    body = struct.pack(_FRAME_HDR_FMT, _FRAME_MAGIC, seq & 0xFFFFFFFF, payload_len) + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack(_FRAME_TRL_FMT, crc)


def _wire_verify_framed_packet(data: bytes, expected_seq: int) -> Tuple[bool, str]:
    if len(data) < _FRAME_OVERHEAD:
        return False, f"short packet ({len(data)}B)"
    magic, seq, plen = struct.unpack(_FRAME_HDR_FMT, data[:_FRAME_HDR_SIZE])
    if magic != _FRAME_MAGIC:
        return False, f"bad magic {magic!r}"
    if len(data) != _FRAME_OVERHEAD + plen:
        return False, f"len mismatch ({len(data)} != {_FRAME_OVERHEAD + plen})"
    if seq != (expected_seq & 0xFFFFFFFF):
        return False, f"seq mismatch ({seq} != {expected_seq})"
    exp_crc = struct.unpack(_FRAME_TRL_FMT, data[-_FRAME_TRL_SIZE:])[0]
    act_crc = zlib.crc32(data[:-_FRAME_TRL_SIZE]) & 0xFFFFFFFF
    if act_crc != exp_crc:
        return False, f"crc32 mismatch (0x{act_crc:08x} != 0x{exp_crc:08x})"
    return True, "ok"


def _ipv6_pseudo_checksum(src_ip6_b: bytes, dst_ip6_b: bytes, next_hdr: int, payload: bytes) -> int:
    pseudo = struct.pack("!16s16sI3xB", src_ip6_b, dst_ip6_b, len(payload), next_hdr)
    return inet_checksum(pseudo + payload)


def build_ipv6_eth_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6: str,
    dst_ip6: str,
    next_hdr: int,
    payload: bytes,
    hop_limit: int = 64,
) -> bytes:
    """Build a unicast Ethernet + IPv6 frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    ip6_hdr = struct.pack("!IHBB16s16s", 0x60000000, len(payload), next_hdr, hop_limit, src_b, dst_b)
    eth_hdr = struct.pack("!6s6sH", dst_mac, src_mac, ETH_P_IPV6)
    return eth_hdr + ip6_hdr + payload


def build_ndp_ns_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6: str,
    dst_ip6: str,
    target_ip6: str,
) -> bytes:
    """Build a unicast ICMPv6 Neighbor Solicitation (Type 135) with SLLA option."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    tgt_b = ipaddress.IPv6Address(target_ip6).packed
    opt_slla = struct.pack("!BB6s", 1, 1, src_mac)
    body_no_csum = struct.pack("!BBHI16s", 135, 0, 0, 0, tgt_b) + opt_slla
    csum = _ipv6_pseudo_checksum(src_b, dst_b, 58, body_no_csum)
    icmp = struct.pack("!BBHI16s", 135, 0, csum, 0, tgt_b) + opt_slla
    return build_ipv6_eth_frame(src_mac, dst_mac, src_ip6, dst_ip6, 58, icmp, hop_limit=255)


def build_ndp_na_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6: str,
    dst_ip6: str,
    target_ip6: str,
) -> bytes:
    """Build a unicast ICMPv6 Neighbor Advertisement (Type 136, Solicited+Override) with TLLA option."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    tgt_b = ipaddress.IPv6Address(target_ip6).packed
    flags = 0x60000000  # Solicited (S) + Override (O)
    opt_tlla = struct.pack("!BB6s", 2, 1, src_mac)
    body_no_csum = struct.pack("!BBHI16s", 136, 0, 0, flags, tgt_b) + opt_tlla
    csum = _ipv6_pseudo_checksum(src_b, dst_b, 58, body_no_csum)
    icmp = struct.pack("!BBHI16s", 136, 0, csum, flags, tgt_b) + opt_tlla
    return build_ipv6_eth_frame(src_mac, dst_mac, src_ip6, dst_ip6, 58, icmp, hop_limit=255)


def build_icmpv6_echo_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6: str,
    dst_ip6: str,
    ident: int,
    seq: int,
    payload: bytes,
) -> bytes:
    """Build a unicast ICMPv6 Echo Request (Type 128)."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    body_no_csum = struct.pack("!BBHHH", 128, 0, 0, ident & 0xFFFF, seq & 0xFFFF) + payload
    csum = _ipv6_pseudo_checksum(src_b, dst_b, 58, body_no_csum)
    icmp = struct.pack("!BBHHH", 128, 0, csum, ident & 0xFFFF, seq & 0xFFFF) + payload
    return build_ipv6_eth_frame(src_mac, dst_mac, src_ip6, dst_ip6, 58, icmp, hop_limit=64)


def build_udpv6_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6: str,
    dst_ip6: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    """Build a unicast Ethernet + IPv6 + UDP frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    udp_len = 8 + len(payload)
    udp_no_csum = struct.pack("!HHHH", src_port, dst_port, udp_len, 0) + payload
    csum = _ipv6_pseudo_checksum(src_b, dst_b, 17, udp_no_csum)
    if csum == 0:
        csum = 0xFFFF
    udp = struct.pack("!HHHH", src_port, dst_port, udp_len, csum) + payload
    return build_ipv6_eth_frame(src_mac, dst_mac, src_ip6, dst_ip6, 17, udp, hop_limit=64)


def build_tcpv6_frame(
    src_mac: bytes,
    dst_mac: bytes,
    src_ip6: str,
    dst_ip6: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    window: int,
    payload: bytes = b"",
) -> bytes:
    """Build a unicast Ethernet + IPv6 + TCP frame."""
    src_b = ipaddress.IPv6Address(src_ip6).packed
    dst_b = ipaddress.IPv6Address(dst_ip6).packed
    tcp_no_csum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (5 << 4),
        flags & 0x3F,
        window & 0xFFFF,
        0,
        0,
    )
    csum = _ipv6_pseudo_checksum(src_b, dst_b, 6, tcp_no_csum + payload)
    tcp = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            (5 << 4),
            flags & 0x3F,
            window & 0xFFFF,
            csum,
            0,
        )
        + payload
    )
    return build_ipv6_eth_frame(src_mac, dst_mac, src_ip6, dst_ip6, 6, tcp, hop_limit=64)


class RawIpv6Session:
    """Targeted unicast IPv6 raw-socket session with automatic NDP NS->NA responder."""

    def __init__(
        self,
        iface: str,
        target_mac: str,
        target_ip6: str,
        virtual_mac: str = "02:43:48:52:4e:02",
        virtual_ip6_ll: str = "fe80::43:48ff:fe52:4e02",
        virtual_ip6_ula: str = "fd43:4852:4e00::249",
    ) -> None:
        self.iface = iface
        self.target_mac_b = mac_str_to_bytes(target_mac)
        self.target_ip6 = str(ipaddress.IPv6Address(target_ip6))
        self.virtual_mac_b = mac_str_to_bytes(virtual_mac)
        self.virtual_ip6_ll = str(ipaddress.IPv6Address(virtual_ip6_ll))
        self.virtual_ip6_ula = str(ipaddress.IPv6Address(virtual_ip6_ula))
        # Match address scope of target (link-local vs ULA)
        self.src_ip6 = (
            self.virtual_ip6_ll
            if self.target_ip6.lower().startswith("fe80:")
            else self.virtual_ip6_ula
        )
        self._my_ips = {self.virtual_ip6_ll, self.virtual_ip6_ula}
        self._sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
        self._sock.bind((self.iface, 0))
        _enable_promisc(self._sock, self.iface)
        self._sock.settimeout(0.1)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def send(self, frame: bytes) -> None:
        self._sock.send(frame)

    def _parse_ipv6_frame(self, frame: bytes) -> Optional[Dict[str, Any]]:
        if len(frame) < 14 + 40:
            return None
        eth_type = struct.unpack("!H", frame[12:14])[0]
        if eth_type != ETH_P_IPV6:
            return None
        if (frame[14] >> 4) != 6:
            return None
        plen = struct.unpack("!H", frame[18:20])[0]
        nh = frame[20]
        src_ip = str(ipaddress.IPv6Address(frame[22:38]))
        dst_ip = str(ipaddress.IPv6Address(frame[38:54]))
        end = 54 + plen
        if end > len(frame):
            return None
        return {
            "src_mac": frame[6:12],
            "dst_mac": frame[0:6],
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "next_hdr": nh,
            "payload": frame[54:end],
        }

    def _maybe_answer_ndp_ns(self, pkt: Dict[str, Any]) -> bool:
        """If the target board sends an NS asking for our virtual IPv6, answer unicast NA."""
        if pkt["next_hdr"] != 58 or len(pkt["payload"]) < 24:
            return False
        icmp_type = pkt["payload"][0]
        if icmp_type != 135:  # Neighbor Solicitation
            return False
        if pkt["src_mac"] != self.target_mac_b:
            return False
        target = str(ipaddress.IPv6Address(pkt["payload"][8:24]))
        if target in self._my_ips:
            na = build_ndp_na_frame(
                src_mac=self.virtual_mac_b,
                dst_mac=self.target_mac_b,
                src_ip6=target,
                dst_ip6=pkt["src_ip"],
                target_ip6=target,
            )
            self.send(na)
            return True
        return False

    def recv_ipv6(self, timeout: float = 2.0, next_hdr: Optional[int] = None) -> Optional[Dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            rem = max(0.01, min(0.1, deadline - time.monotonic()))
            self._sock.settimeout(rem)
            try:
                frame = self._sock.recv(65535)
            except socket.timeout:
                continue
            pkt = self._parse_ipv6_frame(frame)
            if pkt is None:
                continue
            if self._maybe_answer_ndp_ns(pkt):
                continue
            if pkt["src_mac"] != self.target_mac_b:
                continue
            if pkt["dst_ip"] not in self._my_ips:
                continue
            if next_hdr is not None and pkt["next_hdr"] != next_hdr:
                continue
            return pkt
        return None


def run_ndp_ns_test(iface: str, target_mac: str, target_ip6: str) -> Dict[str, Any]:
    """Verify NDP Neighbor Solicitation -> Neighbor Advertisement over physical wire."""
    sess = RawIpv6Session(iface, target_mac, target_ip6)
    try:
        ns = build_ndp_ns_frame(
            src_mac=sess.virtual_mac_b,
            dst_mac=sess.target_mac_b,
            src_ip6=sess.src_ip6,
            dst_ip6=sess.target_ip6,
            target_ip6=sess.target_ip6,
        )
        t0 = time.monotonic()
        sess.send(ns)
        deadline = t0 + 2.5
        while time.monotonic() < deadline:
            pkt = sess.recv_ipv6(timeout=max(0.1, deadline - time.monotonic()), next_hdr=58)
            if pkt is None or len(pkt["payload"]) < 24:
                continue
            if pkt["payload"][0] == 136:  # Neighbor Advertisement
                na_target = str(ipaddress.IPv6Address(pkt["payload"][8:24]))
                if na_target == sess.target_ip6:
                    rtt_ms = round((time.monotonic() - t0) * 1000.0, 3)
                    return {
                        "test": "ndp_ns_na_wire",
                        "passed": True,
                        "target_ip6": sess.target_ip6,
                        "replied_mac": mac_bytes_to_str(pkt["src_mac"]),
                        "rtt_ms": rtt_ms,
                        "reason": "ok",
                    }
        return {
            "test": "ndp_ns_na_wire",
            "passed": False,
            "target_ip6": sess.target_ip6,
            "reason": "timeout waiting for Neighbor Advertisement",
        }
    finally:
        sess.close()


def run_icmpv6_echo_test(
    iface: str, target_mac: str, target_ip6: str, count: int = 5
) -> Dict[str, Any]:
    """Verify ICMPv6 Echo Request -> Echo Reply over physical wire."""
    sess = RawIpv6Session(iface, target_mac, target_ip6)
    ident = random.randint(1, 0xFFFF)
    rtts: List[float] = []
    rx = 0
    try:
        for seq in range(1, count + 1):
            payload = f"CHARON-ICMP6-{seq:04d}".encode("ascii") + b"X" * 32
            frame = build_icmpv6_echo_frame(
                src_mac=sess.virtual_mac_b,
                dst_mac=sess.target_mac_b,
                src_ip6=sess.src_ip6,
                dst_ip6=sess.target_ip6,
                ident=ident,
                seq=seq,
                payload=payload,
            )
            t0 = time.monotonic()
            sess.send(frame)
            deadline = t0 + 2.0
            while time.monotonic() < deadline:
                pkt = sess.recv_ipv6(timeout=max(0.1, deadline - time.monotonic()), next_hdr=58)
                if pkt is None or len(pkt["payload"]) < 8:
                    continue
                if pkt["payload"][0] == 129:  # Echo Reply
                    r_id, r_seq = struct.unpack("!HH", pkt["payload"][4:8])
                    if r_id == ident and r_seq == seq and pkt["payload"][8:] == payload:
                        rtts.append(round((time.monotonic() - t0) * 1000.0, 3))
                        rx += 1
                        break
        passed = rx == count
        return {
            "test": "icmpv6_echo_wire",
            "passed": passed,
            "target_ip6": sess.target_ip6,
            "src_ip6": sess.src_ip6,
            "tx": count,
            "rx": rx,
            "rtts_ms": rtts,
            "reason": "ok" if passed else f"received {rx}/{count} echo replies",
        }
    finally:
        sess.close()


def run_udpv6_echo_test(
    iface: str,
    target_mac: str,
    target_ip6: str,
    target_port: int = 9000,
    sizes: Tuple[int, ...] = (64, 512),
    count_per_size: int = 5,
) -> Dict[str, Any]:
    """Verify UDPv6 echo with seq+CRC32 integrity over physical wire."""
    sess = RawIpv6Session(iface, target_mac, target_ip6)
    local_port = random.randint(41000, 59000)
    sent = 0
    ok_cnt = 0
    corrupt = 0
    rtts: List[float] = []
    seq = 1
    try:
        for sz in sizes:
            plen = max(1, sz - _FRAME_OVERHEAD)
            for _ in range(count_per_size):
                body = _wire_build_framed_packet(seq, plen)
                frame = build_udpv6_frame(
                    src_mac=sess.virtual_mac_b,
                    dst_mac=sess.target_mac_b,
                    src_ip6=sess.src_ip6,
                    dst_ip6=sess.target_ip6,
                    src_port=local_port,
                    dst_port=target_port,
                    payload=body,
                )
                t0 = time.monotonic()
                sess.send(frame)
                sent += 1
                deadline = t0 + 2.0
                while time.monotonic() < deadline:
                    pkt = sess.recv_ipv6(timeout=max(0.1, deadline - time.monotonic()), next_hdr=17)
                    if pkt is None or len(pkt["payload"]) < 8:
                        continue
                    sp, dp, ulen, _ = struct.unpack("!HHHH", pkt["payload"][:8])
                    if sp == target_port and dp == local_port:
                        echo_body = pkt["payload"][8:ulen]
                        rtts.append(round((time.monotonic() - t0) * 1000.0, 3))
                        valid, _ = _wire_verify_framed_packet(echo_body, expected_seq=seq)
                        if valid:
                            ok_cnt += 1
                        else:
                            corrupt += 1
                        break
                seq += 1
        passed = ok_cnt == sent and corrupt == 0
        return {
            "test": "udpv6_echo_wire",
            "passed": passed,
            "target_ip6": sess.target_ip6,
            "target_port": target_port,
            "sent": sent,
            "ok": ok_cnt,
            "corrupt": corrupt,
            "rtts_ms": rtts,
            "reason": "ok" if passed else f"{ok_cnt}/{sent} OK, corrupt={corrupt}",
        }
    finally:
        sess.close()


def run_tcpv6_echo_test(
    iface: str,
    target_mac: str,
    target_ip6: str,
    target_port: int = 9001,
    sizes: Tuple[int, ...] = (64, 512, 1024),
) -> Dict[str, Any]:
    """Verify TCPv6 3-way handshake, framed echo with seq+CRC32, and FIN teardown over physical wire."""
    sess = RawIpv6Session(iface, target_mac, target_ip6)
    local_port = random.randint(41000, 59000)
    seq = random.randint(100000, 0x7FFFFFFF)
    ack = 0

    def send_tcp(flags: int, payload: bytes = b"", window: int = 8192) -> None:
        frame = build_tcpv6_frame(
            src_mac=sess.virtual_mac_b,
            dst_mac=sess.target_mac_b,
            src_ip6=sess.src_ip6,
            dst_ip6=sess.target_ip6,
            src_port=local_port,
            dst_port=target_port,
            seq=seq,
            ack=ack,
            flags=flags,
            window=window,
            payload=payload,
        )
        sess.send(frame)

    def recv_tcp(timeout: float = 2.5) -> Optional[Dict[str, Any]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            pkt = sess.recv_ipv6(timeout=max(0.05, deadline - time.monotonic()), next_hdr=6)
            if pkt is None or len(pkt["payload"]) < 20:
                continue
            sp, dp, s_seq, s_ack, off_res, flg, win, _, _ = struct.unpack("!HHIIBBHHH", pkt["payload"][:20])
            if sp != target_port or dp != local_port:
                continue
            hlen = (off_res >> 4) * 4
            return {
                "seq": s_seq,
                "ack": s_ack,
                "flags": flg,
                "window": win,
                "payload": pkt["payload"][hlen:],
            }
        return None

    try:
        # 3-way handshake
        send_tcp(TCP_SYN)
        syn_ack = recv_tcp(timeout=3.0)
        if syn_ack is None:
            return {"test": "tcpv6_echo_wire", "passed": False, "reason": "timeout waiting for SYN-ACK"}
        if (syn_ack["flags"] & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK):
            return {"test": "tcpv6_echo_wire", "passed": False, "reason": f"unexpected flags 0x{syn_ack['flags']:02x}"}
        seq = (seq + 1) & 0xFFFFFFFF
        ack = (syn_ack["seq"] + 1) & 0xFFFFFFFF
        send_tcp(TCP_ACK)

        ok_cnt = 0
        corrupt = 0
        rtts: List[float] = []
        for idx, sz in enumerate(sizes, start=1):
            plen = max(1, sz - _FRAME_OVERHEAD)
            body = _wire_build_framed_packet(idx, plen)
            t0 = time.monotonic()
            send_tcp(TCP_PSH | TCP_ACK, payload=body)
            seq = (seq + len(body)) & 0xFFFFFFFF

            received = bytearray()
            deadline = t0 + 3.0
            while len(received) < len(body) and time.monotonic() < deadline:
                seg = recv_tcp(timeout=max(0.1, deadline - time.monotonic()))
                if seg is None:
                    break
                if seg["flags"] & TCP_RST:
                    return {"test": "tcpv6_echo_wire", "passed": False, "reason": "received RST"}
                if seg["payload"]:
                    if seg["seq"] == ack:
                        received.extend(seg["payload"])
                        ack = (ack + len(seg["payload"])) & 0xFFFFFFFF
                    send_tcp(TCP_ACK)
            rtts.append(round((time.monotonic() - t0) * 1000.0, 3))
            valid, _ = _wire_verify_framed_packet(bytes(received), expected_seq=idx)
            if valid:
                ok_cnt += 1
            else:
                corrupt += 1

        # Graceful FIN teardown
        send_tcp(TCP_FIN | TCP_ACK)
        seq = (seq + 1) & 0xFFFFFFFF
        fin_resp = recv_tcp(timeout=1.5)
        fin_clean = False
        if fin_resp and (fin_resp["flags"] & TCP_FIN):
            ack = (fin_resp["seq"] + len(fin_resp["payload"]) + 1) & 0xFFFFFFFF
            send_tcp(TCP_ACK)
            fin_clean = True

        passed = ok_cnt == len(sizes) and corrupt == 0
        return {
            "test": "tcpv6_echo_wire",
            "passed": passed,
            "target_ip6": sess.target_ip6,
            "target_port": target_port,
            "frames": len(sizes),
            "ok": ok_cnt,
            "corrupt": corrupt,
            "fin_teardown_clean": fin_clean,
            "rtts_ms": rtts,
            "reason": "ok" if passed else f"{ok_cnt}/{len(sizes)} frames OK, corrupt={corrupt}",
        }
    finally:
        sess.close()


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

    p_ndp = sub.add_parser("ndp-ns", help="Verify NDP NS -> NA over physical wire.")
    p_ndp.add_argument("--iface", required=True)
    p_ndp.add_argument("--target-mac", required=True)
    p_ndp.add_argument("--target-ip6", required=True)

    p_icmp6 = sub.add_parser("icmpv6-echo", help="Verify ICMPv6 Echo over physical wire.")
    p_icmp6.add_argument("--iface", required=True)
    p_icmp6.add_argument("--target-mac", required=True)
    p_icmp6.add_argument("--target-ip6", required=True)
    p_icmp6.add_argument("--count", type=int, default=5)

    p_udp6 = sub.add_parser("udpv6-echo", help="Verify UDPv6 Echo with seq+CRC32 over physical wire.")
    p_udp6.add_argument("--iface", required=True)
    p_udp6.add_argument("--target-mac", required=True)
    p_udp6.add_argument("--target-ip6", required=True)
    p_udp6.add_argument("--target-port", type=int, default=9000)

    p_tcp6 = sub.add_parser("tcpv6-echo", help="Verify TCPv6 handshake + echo + FIN over physical wire.")
    p_tcp6.add_argument("--iface", required=True)
    p_tcp6.add_argument("--target-mac", required=True)
    p_tcp6.add_argument("--target-ip6", required=True)
    p_tcp6.add_argument("--target-port", type=int, default=9001)

    for name in ("tcp-ooo", "tcp-rto", "tcp-zero-window", "all"):
        p = sub.add_parser(name, help=f"Run {name} wire test.")
        p.add_argument("--iface", required=True)
        p.add_argument("--virtual-ip", default="192.168.8.249")
        p.add_argument("--virtual-mac", default="02:43:48:52:4e:01")
        p.add_argument("--target-ip", required=True)
        p.add_argument("--target-mac", required=True)
        p.add_argument("--target-port", type=int, default=9001)

    args = parser.parse_args()

    if args.cmd == "slaac":
        res = run_slaac_ra(args.iface, args.target_mac, args.target_ip6_ll, args.prefix)
    elif args.cmd == "ndp-ns":
        res = run_ndp_ns_test(args.iface, args.target_mac, args.target_ip6)
    elif args.cmd == "icmpv6-echo":
        res = run_icmpv6_echo_test(args.iface, args.target_mac, args.target_ip6, args.count)
    elif args.cmd == "udpv6-echo":
        res = run_udpv6_echo_test(args.iface, args.target_mac, args.target_ip6, args.target_port)
    elif args.cmd == "tcpv6-echo":
        res = run_tcpv6_echo_test(args.iface, args.target_mac, args.target_ip6, args.target_port)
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
