#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Controlled host services for Charon physical Ethernet qualification.

Runs locally on unprivileged ports (default bind: 192.168.8.243):
  - UDP DNS responder (:5353): answers A/AAAA for charon.test.local and logs every query.
  - HTTP server (:8088): /ping, /payload/<size> (deterministic bytes + X-Charon-CRC32), /dns-log.
  - HTTPS server (:8443): TLS 1.2 & TLS 1.3 /ping and /payload/<size> using test PKI.
"""

from __future__ import annotations

import argparse
import http.server
import ipaddress
import json
import signal
import socket
import ssl
import struct
import threading
import time
import zlib
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

try:
    from .common import (
        DEFAULT_DNS_NAME,
        DEFAULT_DNS_PORT,
        DEFAULT_HOST_IP4,
        DEFAULT_HOST_IP6_ULA,
        DEFAULT_HTTP_PORT,
        DEFAULT_HTTPS_PORT,
        deterministic_bytes,
        utc_now_iso,
    )
except ImportError:
    from common import (  # type: ignore
        DEFAULT_DNS_NAME,
        DEFAULT_DNS_PORT,
        DEFAULT_HOST_IP4,
        DEFAULT_HOST_IP6_ULA,
        DEFAULT_HTTP_PORT,
        DEFAULT_HTTPS_PORT,
        deterministic_bytes,
        utc_now_iso,
    )

PAYLOAD_SEED = 0x5041594C
MAX_PAYLOAD_SIZE = 1024 * 1024  # 1 MiB cap

DNS_TYPE_A = 1
DNS_TYPE_AAAA = 28
DNS_CLASS_IN = 1


def _decode_dns_qname(packet: bytes, offset: int) -> Tuple[str, int]:
    """Decode an RFC 1035 domain name starting at `offset`. Returns (name_lower, next_offset)."""
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    seen_offsets = set()
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                raise ValueError("truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if ptr in seen_offsets:
                raise ValueError("DNS compression pointer loop")
            seen_offsets.add(ptr)
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = ptr
            continue
        pos += 1
        if pos + length > len(packet):
            raise ValueError("truncated DNS label")
        labels.append(packet[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels).lower(), end_pos


def build_dns_query(name: str, qtype: int = DNS_TYPE_A, txid: int = 0x1234) -> bytes:
    """Build a minimal standard DNS query packet (helper for tests & probes)."""
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname = bytearray()
    for label in name.strip(".").split("."):
        b = label.encode("ascii")
        qname.append(len(b))
        qname.extend(b)
    qname.append(0)
    return header + bytes(qname) + struct.pack("!HH", qtype, DNS_CLASS_IN)


class ControlledDnsServer:
    """Minimal authoritative UDP DNS responder with query logging."""

    def __init__(
        self,
        bind_ip: str,
        port: int,
        records_a: Dict[str, str],
        records_aaaa: Dict[str, str],
        log_file: Optional[Path] = None,
        max_log_entries: int = 4096,
    ) -> None:
        self.bind_ip = bind_ip
        self.requested_port = port
        self.records_a = {k.lower().rstrip("."): v for k, v in records_a.items()}
        self.records_aaaa = {k.lower().rstrip("."): v for k, v in records_aaaa.items()}
        self.log_file = log_file
        self._lock = threading.Lock()
        self._queries: Deque[Dict[str, Any]] = deque(maxlen=max_log_entries)
        self._stop = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self.bound_port: int = port

    def start(self) -> None:
        family = socket.AF_INET6 if ":" in self.bind_ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.bind_ip, self.requested_port))
        sock.settimeout(0.5)
        self._sock = sock
        self.bound_port = sock.getsockname()[1]
        self._stop.clear()
        self._thread = threading.Thread(target=self._serve, name="charon-dns", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def get_queries(self) -> List[Dict[str, Any]]:
        with self._lock:
            return list(self._queries)

    def clear_queries(self) -> None:
        with self._lock:
            self._queries.clear()

    def _record_query(self, entry: Dict[str, Any]) -> None:
        with self._lock:
            self._queries.append(entry)
        if self.log_file is not None:
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
            with self.log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")

    def _handle_packet(self, data: bytes, addr: Tuple[Any, ...]) -> Optional[bytes]:
        if len(data) < 12:
            return None
        txid, flags, qdcount, _, _, _ = struct.unpack("!HHHHHH", data[:12])
        if qdcount < 1:
            return None
        try:
            qname, next_off = _decode_dns_qname(data, 12)
        except ValueError:
            return None
        if next_off + 4 > len(data):
            return None
        qtype, qclass = struct.unpack("!HH", data[next_off : next_off + 4])
        question_wire = data[12 : next_off + 4]

        rd_bit = flags & 0x0100
        answer_wire = b""
        answer_text: Optional[str] = None
        rcode = 3  # NXDOMAIN
        ancount = 0

        if qclass == DNS_CLASS_IN:
            if qtype == DNS_TYPE_A and qname in self.records_a:
                answer_text = self.records_a[qname]
                rdata = ipaddress.IPv4Address(answer_text).packed
                answer_wire = struct.pack("!HHHLH", 0xC00C, DNS_TYPE_A, DNS_CLASS_IN, 60, 4) + rdata
                rcode = 0
                ancount = 1
            elif qtype == DNS_TYPE_AAAA and qname in self.records_aaaa:
                answer_text = self.records_aaaa[qname]
                rdata = ipaddress.IPv6Address(answer_text).packed
                answer_wire = struct.pack("!HHHLH", 0xC00C, DNS_TYPE_AAAA, DNS_CLASS_IN, 60, 16) + rdata
                rcode = 0
                ancount = 1
            elif qname in self.records_a or qname in self.records_aaaa:
                # Name exists, NOERROR with 0 answers for other qtypes
                rcode = 0

        resp_flags = 0x8400 | rd_bit | (rcode & 0x0F)  # QR=1, AA=1
        resp_header = struct.pack("!HHHHHH", txid, resp_flags, 1, ancount, 0, 0)

        self._record_query(
            {
                "ts": utc_now_iso(),
                "client_ip": addr[0],
                "client_port": addr[1],
                "txid": txid,
                "qname": qname,
                "qtype": qtype,
                "rcode": rcode,
                "answer": answer_text,
            }
        )
        return resp_header + question_wire + answer_wire

    def _serve(self) -> None:
        assert self._sock is not None
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            resp = self._handle_packet(data, addr)
            if resp:
                try:
                    self._sock.sendto(resp, addr)
                except OSError:
                    pass


class _QualHttpServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: Tuple[str, int],
        handler_cls: type[http.server.BaseHTTPRequestHandler],
        service_name: str,
        dns_server: Optional[ControlledDnsServer] = None,
    ) -> None:
        self.service_name = service_name
        self.dns_server = dns_server
        super().__init__(server_address, handler_cls)


class _QualHttpHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:
        # Keep stdout clean during automated qualification runs
        return

    def _send_bytes(self, code: int, body: bytes, content_type: str, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self._send_bytes(code, raw, "application/json")

    def do_GET(self) -> None:  # noqa: N802
        srv: _QualHttpServer = self.server  # type: ignore[assignment]
        path = self.path.split("?", 1)[0]

        if path == "/ping":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": srv.service_name,
                    "ts": utc_now_iso(),
                },
            )
            return

        if path.startswith("/payload/"):
            size_str = path[len("/payload/") :]
            try:
                size = int(size_str)
            except ValueError:
                self._send_json(400, {"error": "invalid payload size"})
                return
            if size < 0 or size > MAX_PAYLOAD_SIZE:
                self._send_json(400, {"error": f"size must be in [0, {MAX_PAYLOAD_SIZE}]"})
                return
            payload = deterministic_bytes(size, seed=PAYLOAD_SEED)
            crc = zlib.crc32(payload) & 0xFFFFFFFF
            self._send_bytes(
                200,
                payload,
                "application/octet-stream",
                extra_headers={
                    "X-Charon-CRC32": f"{crc:08x}",
                    "X-Charon-Size": str(size),
                },
            )
            return

        if path == "/dns-log" and srv.dns_server is not None:
            self._send_json(200, {"queries": srv.dns_server.get_queries()})
            return

        self._send_json(404, {"error": "not found", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        srv: _QualHttpServer = self.server  # type: ignore[assignment]
        path = self.path.split("?", 1)[0]
        content_len = int(self.headers.get("Content-Length", "0") or "0")
        if content_len > 0:
            _ = self.rfile.read(min(content_len, MAX_PAYLOAD_SIZE))

        if path == "/dns-log/clear" and srv.dns_server is not None:
            srv.dns_server.clear_queries()
            self._send_json(200, {"cleared": True})
            return

        self._send_json(404, {"error": "not found", "path": path})


class HostServicesManager:
    """Manages DNS (:5353), HTTP (:8088), and HTTPS (:8443) controlled endpoints."""

    def __init__(
        self,
        bind_ip4: str = DEFAULT_HOST_IP4,
        dns_port: int = DEFAULT_DNS_PORT,
        http_port: int = DEFAULT_HTTP_PORT,
        https_port: int = DEFAULT_HTTPS_PORT,
        dns_name: str = DEFAULT_DNS_NAME,
        dns_answer_ip4: Optional[str] = None,
        dns_answer_ip6: str = DEFAULT_HOST_IP6_ULA,
        cert_file: Optional[Path] = None,
        key_file: Optional[Path] = None,
        dns_log_file: Optional[Path] = None,
    ) -> None:
        certs_dir = Path(__file__).resolve().parent / "certs"
        self.bind_ip4 = bind_ip4
        self.cert_file = cert_file or (certs_dir / "host_server.crt")
        self.key_file = key_file or (certs_dir / "host_server.key")

        ans4 = dns_answer_ip4 or bind_ip4
        self.dns = ControlledDnsServer(
            bind_ip=bind_ip4,
            port=dns_port,
            records_a={dns_name: ans4},
            records_aaaa={dns_name: dns_answer_ip6},
            log_file=dns_log_file,
        )
        self._http_req_port = http_port
        self._https_req_port = https_port
        self._http_srv: Optional[_QualHttpServer] = None
        self._https_srv: Optional[_QualHttpServer] = None
        self._threads: List[threading.Thread] = []

    @property
    def dns_port(self) -> int:
        return self.dns.bound_port

    @property
    def http_port(self) -> int:
        assert self._http_srv is not None
        return self._http_srv.server_address[1]

    @property
    def https_port(self) -> int:
        assert self._https_srv is not None
        return self._https_srv.server_address[1]

    def start(self) -> None:
        self.dns.start()

        self._http_srv = _QualHttpServer(
            (self.bind_ip4, self._http_req_port),
            _QualHttpHandler,
            service_name="charon-hw-qual-http",
            dns_server=self.dns,
        )
        t_http = threading.Thread(
            target=self._http_srv.serve_forever, name="charon-http", daemon=True
        )
        t_http.start()
        self._threads.append(t_http)

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(certfile=str(self.cert_file), keyfile=str(self.key_file))

        self._https_srv = _QualHttpServer(
            (self.bind_ip4, self._https_req_port),
            _QualHttpHandler,
            service_name="charon-hw-qual-https",
            dns_server=None,
        )
        self._https_srv.socket = ctx.wrap_socket(self._https_srv.socket, server_side=True)
        t_https = threading.Thread(
            target=self._https_srv.serve_forever, name="charon-https", daemon=True
        )
        t_https.start()
        self._threads.append(t_https)

    def stop(self) -> None:
        self.dns.stop()
        for srv in (self._http_srv, self._https_srv):
            if srv is not None:
                srv.shutdown()
                srv.server_close()
        for t in self._threads:
            t.join(timeout=3.0)
        self._threads.clear()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Charon controlled host qualification services.")
    parser.add_argument("--bind-ip4", default=DEFAULT_HOST_IP4, help="IPv4 address to bind")
    parser.add_argument("--dns-port", type=int, default=DEFAULT_DNS_PORT, help="UDP DNS port")
    parser.add_argument("--http-port", type=int, default=DEFAULT_HTTP_PORT, help="HTTP port")
    parser.add_argument("--https-port", type=int, default=DEFAULT_HTTPS_PORT, help="HTTPS port")
    parser.add_argument("--dns-name", default=DEFAULT_DNS_NAME, help="DNS record name to serve")
    parser.add_argument("--dns-answer-ip4", default=None, help="A record IPv4 answer (defaults to --bind-ip4)")
    parser.add_argument("--dns-answer-ip6", default=DEFAULT_HOST_IP6_ULA, help="AAAA record IPv6 answer")
    parser.add_argument("--cert", type=Path, default=None, help="Server TLS certificate PEM")
    parser.add_argument("--key", type=Path, default=None, help="Server TLS private key PEM")
    parser.add_argument("--dns-log", type=Path, default=None, help="Optional JSONL file for DNS queries")
    args = parser.parse_args()

    mgr = HostServicesManager(
        bind_ip4=args.bind_ip4,
        dns_port=args.dns_port,
        http_port=args.http_port,
        https_port=args.https_port,
        dns_name=args.dns_name,
        dns_answer_ip4=args.dns_answer_ip4,
        dns_answer_ip6=args.dns_answer_ip6,
        cert_file=args.cert,
        key_file=args.key,
        dns_log_file=args.dns_log,
    )
    mgr.start()
    print(f"[{utc_now_iso()}] Charon host services running on {args.bind_ip4}:")
    print(f"  UDP DNS   : {args.bind_ip4}:{mgr.dns_port} ({args.dns_name} -> {args.dns_answer_ip4 or args.bind_ip4} / {args.dns_answer_ip6})")
    print(f"  HTTP      : http://{args.bind_ip4}:{mgr.http_port} (/ping, /payload/<size>, /dns-log)")
    print(f"  HTTPS     : https://{args.bind_ip4}:{mgr.https_port} (TLS 1.2 & 1.3)")

    stop_event = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)

    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    finally:
        print(f"[{utc_now_iso()}] Stopping Charon host services...")
        mgr.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
