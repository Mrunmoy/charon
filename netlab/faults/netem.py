#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>

"""Linux tc/netem & link-state fault injection controller for Charon NetLab.

Note: Linux tc netem draws per-packet loss/reorder/duplication decisions from the
kernel PRNG (iproute2 < 5.14 does not expose a netem seed parameter). The recorded
seed governs deterministic payload generation and fault-schedule orchestration.
"""

from __future__ import annotations

import subprocess
import time
from dataclasses import asdict, dataclass
from typing import Any


@dataclass
class FaultEvent:
    """Recorded fault injection or removal event for experiment timelines."""

    timestamp_s: float
    action: str
    device: str
    params: dict[str, Any]


class FaultController:
    """Applies, clears, and records Linux tc/netem and link-state faults inside an isolated netns."""

    def __init__(self, seed: int = 1) -> None:
        self._t0 = time.monotonic()
        self._seed = seed
        self._events: list[FaultEvent] = []

    @property
    def seed(self) -> int:
        return self._seed

    def timeline(self) -> list[dict[str, Any]]:
        return [asdict(e) for e in self._events]

    def _run(self, cmd: list[str]) -> None:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
        if res.returncode != 0:
            raise RuntimeError(f"Fault command {' '.join(cmd)} failed: {res.stderr.strip()}")

    def _record(self, action: str, device: str, params: dict[str, Any]) -> None:
        self._events.append(
            FaultEvent(
                timestamp_s=round(time.monotonic() - self._t0, 4),
                action=action,
                device=device,
                params=params,
            )
        )

    def apply_netem(
        self,
        device: str,
        *,
        delay_ms: float = 0.0,
        jitter_ms: float = 0.0,
        loss_pct: float = 0.0,
        loss_corr_pct: float = 0.0,
        duplicate_pct: float = 0.0,
        reorder_pct: float = 0.0,
        reorder_corr_pct: float = 0.0,
        corrupt_pct: float = 0.0,
        rate_kbit: int = 0,
    ) -> None:
        cmd = ["tc", "qdisc", "replace", "dev", device, "root", "netem"]
        params: dict[str, Any] = {}
        if delay_ms > 0.0:
            cmd += ["delay", f"{delay_ms}ms"]
            params["delay_ms"] = delay_ms
            if jitter_ms > 0.0:
                cmd += [f"{jitter_ms}ms"]
                params["jitter_ms"] = jitter_ms
        if loss_pct > 0.0:
            cmd += ["loss", f"{loss_pct}%"]
            params["loss_pct"] = loss_pct
            if loss_corr_pct > 0.0:
                cmd += [f"{loss_corr_pct}%"]
                params["loss_corr_pct"] = loss_corr_pct
        if duplicate_pct > 0.0:
            cmd += ["duplicate", f"{duplicate_pct}%"]
            params["duplicate_pct"] = duplicate_pct
        if reorder_pct > 0.0:
            # netem requires a non-zero delay when reordering.
            if delay_ms <= 0.0:
                cmd += ["delay", "10ms"]
                params["delay_ms"] = 10.0
            cmd += ["reorder", f"{reorder_pct}%"]
            params["reorder_pct"] = reorder_pct
            if reorder_corr_pct > 0.0:
                cmd += [f"{reorder_corr_pct}%"]
                params["reorder_corr_pct"] = reorder_corr_pct
        if corrupt_pct > 0.0:
            cmd += ["corrupt", f"{corrupt_pct}%"]
            params["corrupt_pct"] = corrupt_pct
        if rate_kbit > 0:
            cmd += ["rate", f"{rate_kbit}kbit"]
            params["rate_kbit"] = rate_kbit

        self._run(cmd)
        self._record("apply_netem", device, params)

    def clear_netem(self, device: str) -> None:
        res = subprocess.run(
            ["tc", "qdisc", "del", "dev", device, "root"],
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        # Ignore "Cannot delete qdisc with handle of zero" when already clean.
        if res.returncode != 0 and "Cannot delete qdisc" not in res.stderr and "No such file" not in res.stderr:
            raise RuntimeError(f"Failed to clear netem on {device}: {res.stderr.strip()}")
        self._record("clear_netem", device, {})

    def set_link_state(self, device: str, up: bool) -> None:
        state = "up" if up else "down"
        self._run(["ip", "link", "set", device, state])
        self._record("link_state", device, {"up": up})

    def set_mtu(self, device: str, mtu: int) -> None:
        self._run(["ip", "link", "set", device, "mtu", str(mtu)])
        self._record("set_mtu", device, {"mtu": mtu})
