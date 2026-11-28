#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Verify that compiled charon library archives reference no heap allocation symbols."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


FORBIDDEN_SYMBOLS: frozenset[str] = frozenset(
    {
        "malloc",
        "calloc",
        "realloc",
        "free",
        "aligned_alloc",
        "posix_memalign",
        "strdup",
        "strndup",
        # Itanium C++ ABI allocating operator new / delete
        "_Znwm",
        "_Znwj",
        "_Znam",
        "_Znaj",
        "_ZnwmSt11align_val_t",
        "_ZnamSt11align_val_t",
        "_ZnwmRKSt9nothrow_t",
        "_ZnamRKSt9nothrow_t",
        "_ZdlPv",
        "_ZdlPvm",
        "_ZdaPv",
        "_ZdaPvm",
        "_ZdlPvSt11align_val_t",
        "_ZdaPvSt11align_val_t",
        # Exception / RTTI runtime hooks (must not appear in -fno-exceptions -fno-rtti libs)
        "__cxa_throw",
        "__cxa_allocate_exception",
        "__cxa_begin_catch",
        "__dynamic_cast",
    }
)


def check_archive(path: Path) -> list[str]:
    proc = subprocess.run(
        ["nm", "-u", "--defined-only=no", str(path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        # Fallback for nm versions without --defined-only=no
        proc = subprocess.run(
            ["nm", "-u", str(path)],
            capture_output=True,
            text=True,
            check=True,
        )

    violations: list[str] = []
    current_obj = str(path.name)
    for line in proc.stdout.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.endswith(":"):
            current_obj = stripped[:-1]
            continue
        parts = stripped.split()
        sym = parts[-1]
        # Strip GLIBC version suffix (e.g., malloc@GLIBC_2.2.5)
        base_sym = sym.split("@", 1)[0]
        if base_sym in FORBIDDEN_SYMBOLS:
            violations.append(f"{path.name}({current_obj}): forbidden undefined symbol '{sym}'")
    return violations


def main(argv: list[str]) -> int:
    if not argv:
        print("Usage: check_no_alloc.py <archive-or-object> [...]", file=sys.stderr)
        return 2

    all_violations: list[str] = []
    for item in argv:
        path = Path(item)
        if not path.exists():
            print(f"Missing target file: {path}", file=sys.stderr)
            return 2
        all_violations.extend(check_archive(path))

    if all_violations:
        print("Dynamic allocation / exception / RTTI verification FAILED:", file=sys.stderr)
        for v in all_violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(f"Verified zero dynamic allocation / exception / RTTI symbols across {len(argv)} archive(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
