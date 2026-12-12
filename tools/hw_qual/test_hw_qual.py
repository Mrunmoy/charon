#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Unit and localhost integration self-tests for tools/hw_qual/."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

# Ensure tools/hw_qual is importable regardless of working directory
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

import common  # noqa: E402
import gen_certs  # noqa: E402
import host_services  # noqa: E402
import run_benchmarks  # noqa: E402
import run_endurance  # noqa: E402
import run_qualification  # noqa: E402
import tcp_wire_tests  # noqa: E402


class TestCommonUtilities(unittest.TestCase):
    def test_framed_packet_roundtrip_and_corruption_detection(self) -> None:
        pkt = common.build_framed_packet(seq=42, payload_len=256)
        ok, reason, seq = common.verify_framed_packet(pkt, expected_seq=42)
        self.assertTrue(ok, reason)
        self.assertEqual(seq, 42)

        # Wrong sequence
        ok_seq, _, _ = common.verify_framed_packet(pkt, expected_seq=43)
        self.assertFalse(ok_seq)

        # Flip one bit in payload -> CRC32 must catch it
        corrupted = bytearray(pkt)
        corrupted[20] ^= 0x01
        ok_crc, reason_crc, _ = common.verify_framed_packet(bytes(corrupted), expected_seq=42)
        self.assertFalse(ok_crc)
        self.assertIn("crc32", reason_crc)

    def test_latency_stats_explicit_not_wcet_label(self) -> None:
        stats = common.compute_latency_stats([1.0, 2.0, 3.0, 4.0, 5.0])
        self.assertEqual(stats["metric_type"], "observed_latency_ms_not_formal_wcet")
        self.assertEqual(stats["min_ms"], 1.0)
        self.assertEqual(stats["p50_ms"], 3.0)
        self.assertEqual(stats["max_ms"], 5.0)
        self.assertEqual(stats["count"], 5)


class TestCertGenerator(unittest.TestCase):
    def test_generate_pki_and_openssl_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            ca_crt, host_crt, host_key, hdr = gen_certs.generate_pki(out)
            self.assertTrue(ca_crt.is_file())
            self.assertTrue(host_crt.is_file())
            self.assertTrue(host_key.is_file())
            self.assertTrue(hdr.is_file())

            header_text = hdr.read_text(encoding="utf-8")
            self.assertIn("kCaCertPem", header_text)
            self.assertIn("kDeviceCertPem", header_text)
            self.assertIn("kDeviceKeyPem", header_text)
            self.assertIn("BEGIN CERTIFICATE", header_text)
            self.assertIn("BEGIN PRIVATE KEY", header_text)

            # Verify chain with OpenSSL CLI
            proc = subprocess.run(
                ["openssl", "verify", "-CAfile", str(ca_crt), str(host_crt), str(out / "device_server.crt")],
                capture_output=True,
                text=True,
                timeout=10,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)


class TestHostServicesLocalhost(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        cert_dir = Path(self.tmpdir.name) / "certs"
        self.ca_crt, host_crt, host_key, _ = gen_certs.generate_pki(cert_dir, host_ip4="127.0.0.1")
        self.mgr = host_services.HostServicesManager(
            bind_ip4="127.0.0.1",
            dns_port=0,
            http_port=0,
            https_port=0,
            dns_name="charon.test.local",
            dns_answer_ip4="127.0.0.1",
            dns_answer_ip6="fd43:4852:4e00::243",
            cert_file=host_crt,
            key_file=host_key,
            dns_log_file=Path(self.tmpdir.name) / "dns.jsonl",
        )
        self.mgr.start()

    def tearDown(self) -> None:
        self.mgr.stop()
        self.tmpdir.cleanup()

    def test_dns_a_aaaa_nxdomain_and_query_log(self) -> None:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2.0)
        try:
            # A query
            q_a = host_services.build_dns_query("charon.test.local", host_services.DNS_TYPE_A, txid=0x1111)
            s.sendto(q_a, ("127.0.0.1", self.mgr.dns_port))
            resp_a, _ = s.recvfrom(1024)
            txid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", resp_a[:12])
            self.assertEqual(txid, 0x1111)
            self.assertEqual(flags & 0x0F, 0)  # NOERROR
            self.assertEqual(an, 1)
            self.assertEqual(str(ipaddress.IPv4Address(resp_a[-4:])), "127.0.0.1")

            # AAAA query
            q_aaaa = host_services.build_dns_query("charon.test.local", host_services.DNS_TYPE_AAAA, txid=0x2222)
            s.sendto(q_aaaa, ("127.0.0.1", self.mgr.dns_port))
            resp_aaaa, _ = s.recvfrom(1024)
            self.assertEqual(str(ipaddress.IPv6Address(resp_aaaa[-16:])), "fd43:4852:4e00::243")

            # Unknown -> NXDOMAIN
            q_nx = host_services.build_dns_query("unknown.test.local", host_services.DNS_TYPE_A, txid=0x3333)
            s.sendto(q_nx, ("127.0.0.1", self.mgr.dns_port))
            resp_nx, _ = s.recvfrom(1024)
            self.assertEqual(struct.unpack("!H", resp_nx[2:4])[0] & 0x0F, 3)
        finally:
            s.close()

        # Verify HTTP /dns-log recorded all 3 queries
        code, data = common.http_get_json(f"http://127.0.0.1:{self.mgr.http_port}/dns-log")
        self.assertEqual(code, 200)
        self.assertEqual(len(data["queries"]), 3)

        # Clear log
        code_c, _ = common.http_post_json(f"http://127.0.0.1:{self.mgr.http_port}/dns-log/clear", {})
        self.assertEqual(code_c, 200)
        _, data2 = common.http_get_json(f"http://127.0.0.1:{self.mgr.http_port}/dns-log")
        self.assertEqual(len(data2["queries"]), 0)

    def test_http_ping_and_payload_crc32(self) -> None:
        code, body = common.http_get_json(f"http://127.0.0.1:{self.mgr.http_port}/ping")
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "ok")

        code_p, hdrs, raw = common.http_request(f"http://127.0.0.1:{self.mgr.http_port}/payload/2048")
        self.assertEqual(code_p, 200)
        self.assertEqual(len(raw), 2048)
        actual_crc = f"{zlib.crc32(raw) & 0xFFFFFFFF:08x}"
        self.assertEqual(hdrs.get("x-charon-crc32"), actual_crc)

    def test_https_tls12_and_tls13(self) -> None:
        for ver in (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=str(self.ca_crt))
            ctx.minimum_version = ver
            ctx.maximum_version = ver
            ctx.check_hostname = True

            code, hdrs, raw = common.http_request(
                f"https://127.0.0.1:{self.mgr.https_port}/payload/4096",
                ssl_context=ctx,
            )
            self.assertEqual(code, 200)
            self.assertEqual(len(raw), 4096)
            actual_crc = f"{zlib.crc32(raw) & 0xFFFFFFFF:08x}"
            self.assertEqual(hdrs.get("x-charon-crc32"), actual_crc)


class TestWirePacketBuilders(unittest.TestCase):
    def test_tcp_frame_build_and_parse(self) -> None:
        src_mac = tcp_wire_tests.mac_str_to_bytes("02:43:48:52:4e:01")
        dst_mac = tcp_wire_tests.mac_str_to_bytes("00:80:e1:12:34:56")
        frame = tcp_wire_tests.build_ipv4_tcp_frame(
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip="192.168.8.249",
            dst_ip="192.168.8.50",
            src_port=45000,
            dst_port=7000,
            seq=1000,
            ack=2000,
            flags=tcp_wire_tests.TCP_PSH | tcp_wire_tests.TCP_ACK,
            window=4096,
            payload=b"hello-charon",
        )
        parsed = tcp_wire_tests.parse_tcp_from_eth(
            frame,
            expected_src_ip="192.168.8.249",
            expected_dst_ip="192.168.8.50",
            expected_src_port=45000,
            expected_dst_port=7000,
        )
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["seq"], 1000)
        self.assertEqual(parsed["ack"], 2000)
        self.assertEqual(parsed["window"], 4096)
        self.assertEqual(parsed["payload"], b"hello-charon")

    def test_unicast_ra_frame_has_unicast_dst_mac(self) -> None:
        dst_mac = tcp_wire_tests.mac_str_to_bytes("00:80:e1:12:34:56")
        src_mac = tcp_wire_tests.mac_str_to_bytes("02:43:48:52:4e:02")
        frame = tcp_wire_tests.build_unicast_ra_frame(
            src_mac=src_mac,
            dst_mac=dst_mac,
            src_ip6_ll="fe80::43:48ff:fe52:4e02",
            dst_ip6_ll="fe80::280:e1ff:fe12:3456",
        )
        self.assertEqual(frame[0:6], dst_mac)
        self.assertEqual(frame[0] & 0x01, 0)  # Unicast MAC bit must be 0
        self.assertEqual(struct.unpack("!H", frame[12:14])[0], tcp_wire_tests.ETH_P_IPV6)
        self.assertEqual(frame[14 + 40], 134)  # ICMPv6 Type 134 = RA


class TestReportFormatters(unittest.TestCase):
    def test_qualification_markdown_formatter(self) -> None:
        md = run_qualification.render_qualification_markdown(
            {
                "metadata": {"board": "stm32f746g-disco", "ip4": "192.168.8.50", "iface": "enp0s31f6"},
                "summary": {"overall": "PASS", "passed": 1, "failed": 0, "skipped": 0},
                "results": [{"name": "arp_icmpv4_64b", "status": "PASS", "duration_s": 1.23, "summary": "5/5 OK"}],
            }
        )
        self.assertIn("stm32f746g-disco", md)
        self.assertIn("arp_icmpv4_64b", md)

    def test_benchmark_markdown_formatter(self) -> None:
        md = run_benchmarks.render_benchmark_markdown(
            {
                "metadata": {"board": "pynq-z2", "ip4": "192.168.8.51", "iface": "enp0s31f6"},
                "tcp_throughput": {"duration_s": 10.0, "tx_mbps": 45.1, "rx_mbps": 45.1, "bidirectional_mbps": 90.2},
                "udp_throughput": [
                    {"frame_size_bytes": 1400, "rx_mbps": 80.5, "rx_pps": 7187.5, "tx_pps": 7200.0, "loss_pct": 0.17, "corrupt_packets": 0}
                ],
                "observed_latency_not_formal_wcet": {
                    "icmpv4": common.compute_latency_stats([0.2, 0.3, 0.4]),
                    "udp_echo": common.compute_latency_stats([0.3, 0.4, 0.5]),
                    "tcp_echo": common.compute_latency_stats([0.4, 0.5, 0.6]),
                },
                "telemetry_after": {"heap_alloc_count": 0, "pool_free": 64, "pool_total": 64},
            }
        )
        self.assertIn("NOT Formal WCET", md)
        self.assertIn("pynq-z2", md)

    def test_endurance_markdown_formatter(self) -> None:
        md = run_endurance.render_endurance_markdown(
            {
                "elapsed_monotonic_s": 28800.1,
                "metadata": {"board": "stm32f746g-disco", "ip4": "192.168.8.50", "target_duration_s": 28800},
                "accounting": {"tcp_packets_sent": 500000, "tcp_packets_verified": 500000, "integrity_errors": 0, "resource_leaks": 0, "heap_alloc_max": 0},
                "verdict": {"status": "PASS", "reason": "0 integrity errors"},
            }
        )
        self.assertIn("PASS", md)
        self.assertIn("28800.1", md)


if __name__ == "__main__":
    unittest.main()
