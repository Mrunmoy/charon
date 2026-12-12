#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Flash and run Charon bare-metal qualification ELF on PYNQ-Z2 (Zynq-7020) via OpenOCD."""

from __future__ import annotations

import argparse
import fcntl
import glob
import os
import select
import shutil
import subprocess
import sys
import termios
import time
from pathlib import Path

DEFAULT_OPENOCD = "/nix/store/5s4vkiz7h58s25k2q89cp4hx067063yi-openocd-0.12.0/bin/openocd"
DEFAULT_CFG = "/home/mrumoy/sandbox/cpp/hephaestus/hw_tests/openocd/pynq_z2.cfg"
DEFAULT_UART = "/dev/serial/by-id/usb-Xilinx_TUL_1234-tul-if01-port0"


def find_openocd(explicit: str | None) -> str:
    if explicit and os.access(explicit, os.X_OK):
        return explicit
    if os.access(DEFAULT_OPENOCD, os.X_OK):
        return DEFAULT_OPENOCD
    found = shutil.which("openocd")
    if found:
        return found
    candidates = sorted(
        c
        for c in glob.glob("/nix/store/*-openocd-[0-9]*/bin/openocd")
        if os.access(c, os.X_OK) and "rp2040" not in c and "esp32" not in c
    )
    if candidates:
        return candidates[-1]
    raise FileNotFoundError("OpenOCD 0.12.0 binary not found")


def configure_raw_serial(fd: int) -> None:
    attrs = termios.tcgetattr(fd)
    attrs[0] &= ~(
        termios.IGNBRK
        | termios.BRKINT
        | termios.PARMRK
        | termios.ISTRIP
        | termios.INLCR
        | termios.IGNCR
        | termios.ICRNL
        | termios.IXON
        | termios.IXOFF
        | termios.IXANY
    )
    attrs[1] &= ~termios.OPOST
    attrs[2] &= ~(termios.CSIZE | termios.PARENB | termios.CSTOPB | termios.CRTSCTS)
    attrs[2] |= termios.CS8 | termios.CREAD | termios.CLOCAL
    attrs[3] &= ~(
        termios.ECHO
        | termios.ECHONL
        | termios.ICANON
        | termios.ISIG
        | termios.IEXTEN
    )
    attrs[4] = termios.B115200
    attrs[5] = termios.B115200
    attrs[6][termios.VMIN] = 0
    attrs[6][termios.VTIME] = 0
    termios.tcsetattr(fd, termios.TCSANOW, attrs)
    termios.tcflush(fd, termios.TCIOFLUSH)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)


def flash_pynq(
    openocd_bin: str,
    cfg_path: str,
    elf_path: Path,
    uart_port: str,
    capture_sec: float,
    stop_pattern: str | None,
) -> int:
    fd = os.open(uart_port, os.O_RDONLY | os.O_NOCTTY | os.O_NONBLOCK)
    # Exact Hephaestus run_pynq_hw.py halt/SCTLR/WDT/L2/GIC/load_image/CPSR/resume sequence.
    openocd_cmds = [
        "gdb_port 0",
        "telnet_port 0",
        "tcl_port 0",
        "adapter speed 2000",
        "init",
        "catch { targets zynq.cpu1; halt }",
        "targets zynq.cpu0",
        "halt",
        "set _sctlr [arm mrc 15 0 1 0 0]; arm mcr 15 0 1 0 0 [expr {$_sctlr & ~0x1807}]",
        "reg cpsr 0x000001d3",
        "mww 0xF8005008 0x1999",
        "mww 0xF8005000 0x00ABC040",
        "mww 0xF8F02100 0",
        "mww 0xF8F01180 0xFFFFFFFF; mww 0xF8F01184 0xFFFFFFFF; mww 0xF8F01188 0xFFFFFFFF",
        "mww 0xF8F01280 0xFFFFFFFF; mww 0xF8F01284 0xFFFFFFFF; mww 0xF8F01288 0xFFFFFFFF",
        "for {set _i 0} {$_i < 16} {incr _i} { set _iar [read_memory 0xF8F0010C 32 1]; if {($_iar & 0x3FF) >= 1020} { break }; mww 0xF8F00110 $_iar }",
        f"load_image {elf_path}",
        "resume 0x00100000",
        "shutdown",
    ]
    try:
        configure_raw_serial(fd)
        cmd = [openocd_bin, "-f", cfg_path]
        for c in openocd_cmds:
            cmd.extend(["-c", c])

        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            sys.stderr.write(f"OpenOCD failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}\n")
            return proc.returncode

        if capture_sec <= 0.0:
            return 0

        captured = bytearray()
        deadline = time.monotonic() + capture_sec
        while time.monotonic() < deadline:
            rlist, _, _ = select.select([fd], [], [], 0.2)
            if not rlist:
                continue
            try:
                chunk = os.read(fd, 4096)
            except BlockingIOError:
                chunk = b""
            if chunk:
                captured.extend(chunk)
                sys.stdout.write(chunk.decode("utf-8", errors="replace"))
                sys.stdout.flush()
                if stop_pattern and stop_pattern in captured.decode("utf-8", errors="replace"):
                    time.sleep(0.15)
                    while True:
                        r2, _, _ = select.select([fd], [], [], 0.05)
                        if not r2:
                            break
                        more = os.read(fd, 4096)
                        if not more:
                            break
                        captured.extend(more)
                        sys.stdout.write(more.decode("utf-8", errors="replace"))
                        sys.stdout.flush()
                    break
    finally:
        os.close(fd)
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Flash and run PYNQ-Z2 Charon firmware.")
    parser.add_argument(
        "--elf",
        default="build/pynq-z2/charon_pynq_z2_qual.elf",
        help="Path to ELF image to load at 0x00100000.",
    )
    parser.add_argument("--openocd", default=None, help="Explicit OpenOCD binary path.")
    parser.add_argument("--cfg", default=DEFAULT_CFG, help="OpenOCD board config path.")
    parser.add_argument("--uart", default=DEFAULT_UART, help="PYNQ-Z2 UART device path.")
    parser.add_argument(
        "--capture",
        type=float,
        default=15.0,
        help="Seconds to capture UART after resume (0 to exit immediately after flash).",
    )
    parser.add_argument(
        "--stop-on",
        default=None,
        help="Optional substring in UART output to stop capturing early.",
    )
    args = parser.parse_args(argv)

    elf_path = Path(args.elf).resolve()
    if not elf_path.is_file():
        sys.stderr.write(f"ELF not found: {elf_path}\n")
        return 2

    openocd_bin = find_openocd(args.openocd)
    return flash_pynq(openocd_bin, args.cfg, elf_path, args.uart, args.capture, args.stop_on)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
