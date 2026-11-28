#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Unit tests for tools/check_no_alloc.py (including ILP32 ARM symbol detection)."""

from __future__ import annotations

import unittest

import check_no_alloc


class CheckNoAllocTest(unittest.TestCase):
    def test_detects_ilp32_arm_sized_delete_and_aligned_new(self) -> None:
        sample_nm = (
            "tcp_layer.cpp.obj:\n"
            "         U _ZdlPvj\n"
            "         U _ZnwjSt11align_val_t\n"
            "         U __cxa_end_cleanup\n"
            "         U memcpy\n"
        )
        violations = check_no_alloc.parse_nm_output("libcharon_tcp.a", sample_nm)
        self.assertEqual(len(violations), 3)
        self.assertIn("_ZdlPvj", violations[0])
        self.assertIn("_ZnwjSt11align_val_t", violations[1])
        self.assertIn("__cxa_end_cleanup", violations[2])

    def test_accepts_clean_embedded_symbols(self) -> None:
        sample_nm = (
            "checksum.cpp.obj:\n"
            "         U memcpy\n"
            "         U memset\n"
        )
        self.assertEqual(check_no_alloc.parse_nm_output("libcharon_core.a", sample_nm), [])


if __name__ == "__main__":
    unittest.main()
