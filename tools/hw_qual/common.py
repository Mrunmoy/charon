# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Shared utilities for Charon physical Ethernet host qualification harness."""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import math
import os
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.request
import zlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

FRAME_MAGIC = b"CHRN"
FRAME_HEADER_FMT = "!4sII"  # magic (4B), seq (4B), payload_len (4B)
FRAME_HEADER_SIZE = struct.calcsize(FRAME_HEADER_FMT)
FRAME_TRAILER_FMT = "!I"    # crc32 (4B)
FRAME_TRAILER_SIZE = struct.calcsize(FRAME_TRAILER_FMT)
FRAME_OVERHEAD = FRAME_HEADER_SIZE + FRAME_TRAILER_SIZE

DEFAULT_IFACE = "enp0s31f6"
DEFAULT_HOST_IP4 = "192.168.8.243"
DEFAULT_HOST_IP6_ULA = "fd43:4852:4e00::243"
DEFAULT_SLAAC_PREFIX = "fd43:4852:4e00::"
DEFAULT_DNS_NAME = "charon.test.local"
DEFAULT_DNS_PORT = 5353
DEFAULT_HTTP_PORT = 8088
DEFAULT_HTTPS_PORT = 8443
DEFAULT_BOARD_HTTP_PORT = 8080
DEFAULT_BOARD_HTTPS_PORT = 8443
DEFAULT_BOARD_UDP_ECHO_PORT = 9000
DEFAULT_BOARD_TCP_ECHO_PORT = 9001
DEFAULT_BOARD_TCP_SINK_PORT = 9002
DEFAULT_BOARD_TCP_SOURCE_PORT = 9003
DEFAULT_VIRTUAL_PEER_IP4 = "192.168.8.249"
DEFAULT_VIRTUAL_PEER_MAC = "02:43:48:52:4e:01"
DEFAULT_DOCKER_IMAGE = "charon-netlab:latest"


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def git_revision(cwd: Optional[Path] = None) -> str:
    """Return current git HEAD short hash + dirty marker, or 'unknown'."""
    try:
        out = subprocess.check_output(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=str(cwd) if cwd else None,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
        ).strip()
        dirty = subprocess.call(
            ["git", "diff", "--quiet"],
            cwd=str(cwd) if cwd else None,
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        return f"{out}-dirty" if dirty != 0 else out
    except Exception:
        return "unknown"


def sha256_file(path: Optional[Path]) -> Optional[str]:
    """Compute SHA-256 hex digest of a file, or None if not provided/missing."""
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    h = hashlib.sha256()
    with p.open("rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def deterministic_bytes(size: int, seed: int = 0) -> bytes:
    """Generate deterministic pseudo-random bytes of exact length `size`."""
    if size <= 0:
        return b""
    # Fast deterministic PRNG (xorshift32-like block fill via hashlib for >0 speed)
    out = bytearray()
    counter = 0
    while len(out) < size:
        block = hashlib.sha256(struct.pack("!II", seed & 0xFFFFFFFF, counter)).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:size])


def build_framed_packet(seq: int, payload_len: int, seed: int = 0xC4A204) -> bytes:
    """Build a framed packet: [CHRN][seq][len][deterministic payload][crc32]."""
    payload = deterministic_bytes(payload_len, seed=(seed ^ seq))
    header = struct.pack(FRAME_HEADER_FMT, FRAME_MAGIC, seq & 0xFFFFFFFF, payload_len)
    body = header + payload
    crc = zlib.crc32(body) & 0xFFFFFFFF
    return body + struct.pack(FRAME_TRAILER_FMT, crc)


def verify_framed_packet(data: bytes, expected_seq: Optional[int] = None) -> Tuple[bool, str, int]:
    """Verify framed packet magic, length, optional sequence number, and CRC32.

    Returns (ok, reason, seq).
    """
    if len(data) < FRAME_OVERHEAD:
        return False, f"packet too short ({len(data)} < {FRAME_OVERHEAD})", -1
    magic, seq, payload_len = struct.unpack(FRAME_HEADER_FMT, data[:FRAME_HEADER_SIZE])
    if magic != FRAME_MAGIC:
        return False, f"bad magic {magic!r}", seq
    expected_total = FRAME_OVERHEAD + payload_len
    if len(data) != expected_total:
        return False, f"length mismatch (got {len(data)}, expected {expected_total})", seq
    if expected_seq is not None and seq != (expected_seq & 0xFFFFFFFF):
        return False, f"sequence mismatch (got {seq}, expected {expected_seq})", seq
    expected_crc = struct.unpack(FRAME_TRAILER_FMT, data[-FRAME_TRAILER_SIZE:])[0]
    actual_crc = zlib.crc32(data[:-FRAME_TRAILER_SIZE]) & 0xFFFFFFFF
    if actual_crc != expected_crc:
        return False, f"crc32 mismatch (got 0x{actual_crc:08x}, expected 0x{expected_crc:08x})", seq
    return True, "ok", seq


def recv_exact(sock: socket.socket, n: int, deadline: Optional[float] = None) -> bytes:
    """Receive exactly `n` bytes from a stream socket or raise TimeoutError/EOFError."""
    buf = bytearray()
    while len(buf) < n:
        if deadline is not None:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"timed out after receiving {len(buf)}/{n} bytes")
            sock.settimeout(rem)
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"socket closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def compute_latency_stats(samples_ms: Sequence[float]) -> Dict[str, Any]:
    """Compute observed latency distribution (min, p50, p95, p99, max, mean, count).

    Explicitly tagged as observed latency, NOT formal WCET.
    """
    if not samples_ms:
        return {
            "metric_type": "observed_latency_ms_not_formal_wcet",
            "count": 0,
            "min_ms": None,
            "p50_ms": None,
            "p95_ms": None,
            "p99_ms": None,
            "max_ms": None,
            "mean_ms": None,
        }
    s = sorted(samples_ms)
    n = len(s)

    def pct(p: float) -> float:
        if n == 1:
            return s[0]
        k = (n - 1) * (p / 100.0)
        lo = math.floor(k)
        hi = math.ceil(k)
        if lo == hi:
            return s[lo]
        return s[lo] + (s[hi] - s[lo]) * (k - lo)

    return {
        "metric_type": "observed_latency_ms_not_formal_wcet",
        "count": n,
        "min_ms": round(s[0], 3),
        "p50_ms": round(pct(50.0), 3),
        "p95_ms": round(pct(95.0), 3),
        "p99_ms": round(pct(99.0), 3),
        "max_ms": round(s[-1], 3),
        "mean_ms": round(sum(s) / n, 3),
    }


def http_request(
    url: str,
    method: str = "GET",
    body: Optional[bytes] = None,
    json_body: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 5.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Dict[str, str], bytes]:
    """Perform an HTTP/HTTPS request and return (status_code, headers_lower, body_bytes)."""
    req_headers = dict(headers or {})
    data = body
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context) as resp:
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, resp_headers, resp.read()
    except urllib.error.HTTPError as e:
        resp_headers = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, resp_headers, e.read()


def http_get_json(
    url: str,
    timeout: float = 5.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Dict[str, Any]]:
    """GET a JSON endpoint, returning (status_code, parsed_dict)."""
    code, _, raw = http_request(url, method="GET", timeout=timeout, ssl_context=ssl_context)
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
    except Exception:
        parsed = {"_raw": raw.decode("utf-8", errors="replace")}
    return code, parsed


def http_post_json(
    url: str,
    payload: Dict[str, Any],
    timeout: float = 10.0,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[int, Dict[str, Any]]:
    """POST JSON to an endpoint, returning (status_code, parsed_dict)."""
    code, _, raw = http_request(
        url, method="POST", json_body=payload, timeout=timeout, ssl_context=ssl_context
    )
    try:
        parsed = json.loads(raw.decode("utf-8")) if raw else {}
    except Exception:
        parsed = {"_raw": raw.decode("utf-8", errors="replace")}
    return code, parsed


def extract_telemetry_fields(status: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize telemetry fields from board /status JSON across firmware revisions."""
    def pick(*keys: str, default: Any = None) -> Any:
        for k in keys:
            if k in status and status[k] is not None:
                return status[k]
            # Also search one level deep in common nested dicts
            for sub in ("telemetry", "stats", "pools", "memory", "net", "system", "cycles"):
                if isinstance(status.get(sub), dict) and k in status[sub]:
                    return status[sub][k]
        return default

    return {
        "uptime_ms": pick("uptime_ms", "uptime", "ticks_ms"),
        "ip4": pick("ip4", "ipv4", "ip", "dhcp_ip"),
        "ip6_ll": pick("ip6_ll", "ipv6_ll", "link_local"),
        "ip6_global": pick("ip6_global", "ipv6_global", "slaac_ip", "ip6_slaac"),
        "dhcp_bound": pick("dhcp_bound", "dhcp_ok", "dhcp_lease_active"),
        "link_up": pick("link_up", "phy_link_up"),
        "pkt_proc_cycles": pick("pkt_proc_avg_cycles", "pkt_proc_cycles", "rx_proc_cycles", "pkt_cycles"),
        "pkt_proc_max_cycles": pick("pkt_proc_max_cycles"),
        "cache_maint_cycles": pick("cache_maint_avg_cycles", "cache_maint_cycles", "cache_cycles"),
        "dma_cycles": pick("dma_rx_avg_cycles", "dma_cycles", "eth_dma_cycles"),
        "cpu_pct": pick("cpu_busy_pct", "cpu_pct", "cpu_load_pct", "cpu_utilization"),
        "pool_free": pick("pool_free", "pbuf_free", "buf_free"),
        "pool_min_free": pick("pool_min_free"),
        "pool_total": pick("pool_total", "pbuf_total", "buf_total"),
        "pool_exhausted": pick("pool_exhausted"),
        "pool_util_pct": pick("pool_util_pct", "pool_utilization"),
        "stack_hwm_bytes": pick("stack_hwm_bytes", "stack_hwm", "max_stack_bytes"),
        "stack_total_bytes": pick("stack_total_bytes"),
        "heap_alloc_count": pick("heap_alloc_count", "heap_allocs", "malloc_count", default=0),
        "dma_ownership_errors": pick("dma_ownership_errors", default=0),
        "active_tcp": pick("tcp_active", "active_tcp", "tcp_connections"),
        "tcp_retransmits": pick("tcp_retransmits"),
        "rx_packets": pick("rx_frames", "rx_packets", "rx_pkts"),
        "tx_packets": pick("tx_frames", "tx_packets", "tx_pkts"),
        "rx_drops": pick("rx_drops", "drops"),
        "ipv4_reasm_ok": pick("ipv4_reasm_ok"),
        "link_bounces": pick("link_drops", "link_bounces", "link_down_count"),
        "last_link_recovery_ms": pick("last_link_recovery_ms", "link_recovery_ms"),
    }


def check_docker_net_raw(image: str = DEFAULT_DOCKER_IMAGE) -> Tuple[bool, str]:
    """Check whether docker with --net=host --cap-add=NET_RAW is available."""
    try:
        proc = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "--net=host",
                "--cap-add=NET_RAW",
                "--entrypoint",
                "python3",
                image,
                "-c",
                "import socket; s=socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.close(); print('OK')",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0 and "OK" in proc.stdout:
            return True, f"docker NET_RAW available ({image})"
        return False, f"docker exited {proc.returncode}: {(proc.stderr or proc.stdout).strip()[:200]}"
    except FileNotFoundError:
        return False, "docker binary not found"
    except Exception as exc:
        return False, f"docker check failed: {exc}"


def find_working_docker_image(preferred: str = DEFAULT_DOCKER_IMAGE) -> Optional[str]:
    """Return the first locally available docker image that supports Python3 + NET_RAW."""
    candidates = [preferred, "charon-netlab:latest", "python:3-alpine", "ubuntu:24.04"]
    seen = set()
    for img in candidates:
        if not img or img in seen:
            continue
        seen.add(img)
        ok, _ = check_docker_net_raw(img)
        if ok:
            return img
    return None


@dataclass
class TestResult:
    """Single qualification test result."""

    name: str
    status: str  # "PASS", "FAIL", "SKIP"
    duration_s: float
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class UartCapture:
    """Background UART logger with fault-keyword detection."""

    FAULT_KEYWORDS = (
        "hardfault",
        "memmanage",
        "busfault",
        "usagefault",
        "assertion failed",
        "assert(",
        "panic",
        "stack overflow",
        "watchdog reset",
        "data abort",
        "prefetch abort",
    )

    def __init__(self, device: str, log_path: Path, baud: int = 115200) -> None:
        self.device = device
        self.log_path = Path(log_path)
        self.baud = baud
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.line_count = 0
        self.fault_lines: List[str] = []
        self.error: Optional[str] = None

    def start(self) -> bool:
        try:
            import serial  # type: ignore
        except ImportError:
            self.error = "pyserial not installed"
            return False
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="uart-capture", daemon=True)
        self._thread.start()
        return True

    def _run(self) -> None:
        import serial  # type: ignore

        try:
            with serial.Serial(self.device, self.baud, timeout=0.5) as ser, self.log_path.open(
                "a", encoding="utf-8", errors="replace"
            ) as fh:
                while not self._stop.is_set():
                    raw = ser.readline()
                    if not raw:
                        continue
                    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                    ts = utc_now_iso()
                    fh.write(f"[{ts}] {line}\n")
                    fh.flush()
                    lower = line.lower()
                    with self._lock:
                        self.line_count += 1
                        if any(k in lower for k in self.FAULT_KEYWORDS):
                            self.fault_lines.append(f"[{ts}] {line}")
        except Exception as exc:
            with self._lock:
                self.error = str(exc)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "device": self.device,
                "baud": self.baud,
                "log_path": str(self.log_path),
                "line_count": self.line_count,
                "fault_count": len(self.fault_lines),
                "fault_lines": list(self.fault_lines[-20:]),
                "error": self.error,
            }


def write_json(path: Path, data: Any) -> None:
    """Atomically write pretty JSON to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=False)
        fh.write("\n")
    os.replace(tmp, path)
