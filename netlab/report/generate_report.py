#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Standalone self-contained HTML & consolidated JSON report generator for Charon NetLab.

Reads `summary.json` and any suite reports (`netlab_*_report.json`) in an
artifacts directory and produces:
  - `netlab_report.html`: zero-dependency dark-mode report with KPI cards,
    protocol/test results matrix, Charon vs lwIP 2.2.0 head-to-head table,
    multi-device scale & overhead table, inline SVG soak RSS/throughput charts,
    and fault-injection timeline.
  - `netlab_consolidated.json`: single machine-readable artifact combining
    run metadata, git revision, suite summaries, and detailed suite payloads.
"""

from __future__ import annotations

import argparse
import datetime
import html
import json
import subprocess
import sys
from pathlib import Path
from typing import Any


def git_rev_short(repo_root: Path) -> str:
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            cwd=str(repo_root),
            check=True,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        return res.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def load_json_safe(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError, ValueError):
        return None


def svg_sparkline(points: list[tuple[float, float]], *, stroke: str, label: str, unit: str) -> str:
    if len(points) < 2:
        return f"<p class='muted'>Not enough data points for {html.escape(label)} chart.</p>"
    w, h, pad = 520, 120, 18
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    dx = max(max_x - min_x, 1e-6)
    dy = max(max_y - min_y, 1e-6)

    coords: list[str] = []
    for x, y in points:
        px = pad + ((x - min_x) / dx) * (w - 2 * pad)
        py = (h - pad) - ((y - min_y) / dy) * (h - 2 * pad)
        coords.append(f"{px:.1f},{py:.1f}")

    return (
        f"<div class='chart-box'>"
        f"<div class='chart-title'>{html.escape(label)} "
        f"<span class='muted'>(min {min_y:.1f} / max {max_y:.1f} {html.escape(unit)})</span></div>"
        f"<svg viewBox='0 0 {w} {h}' width='100%' height='{h}' role='img' aria-label='{html.escape(label)}'>"
        f"<rect x='0' y='0' width='{w}' height='{h}' rx='6' fill='#0f172a'/>"
        f"<polyline fill='none' stroke='{stroke}' stroke-width='2.2' points='{' '.join(coords)}'/>"
        f"</svg></div>"
    )


def safe_get(obj: Any, *keys: str, default: Any = "n/a") -> Any:
    cur = obj
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            return default
        cur = cur[k]
    return default if cur is None else cur


def render_html(consolidated: dict[str, Any]) -> str:
    meta = consolidated["metadata"]
    suites_data: dict[str, dict[str, Any]] = consolidated["suites"]
    overall_ok = bool(consolidated["overall_passed"])

    total_tests = 0
    passed_tests = 0
    skipped_tests = 0
    for sdata in suites_data.values():
        for t in sdata.get("tests", []):
            total_tests += 1
            if t.get("skipped"):
                skipped_tests += 1
            elif t.get("passed"):
                passed_tests += 1
    failed_tests = total_tests - passed_tests - skipped_tests

    badge_cls = "pass" if overall_ok else "fail"
    badge_txt = "PASS" if overall_ok else "FAIL"

    # Suite test matrix rows
    test_rows: list[str] = []
    for sname, sdata in suites_data.items():
        for t in sdata.get("tests", []):
            if t.get("skipped"):
                st_cls, st_txt = "skip", "SKIP"
            elif t.get("passed"):
                st_cls, st_txt = "pass", "PASS"
            else:
                st_cls, st_txt = "fail", "FAIL"
            test_rows.append(
                f"<tr><td><code>{html.escape(sname)}</code></td>"
                f"<td><code>{html.escape(str(t.get('name', '')))}</code></td>"
                f"<td><span class='badge {st_cls}'>{st_txt}</span></td>"
                f"<td>{html.escape(str(t.get('detail', '')))}</td></tr>"
            )

    # Optional M6 Charon vs lwIP comparison section
    compare_html = ""
    cmp_rep = suites_data.get("compare")
    if cmp_rep and isinstance(cmp_rep.get("comparison"), dict):
        try:
            c = cmp_rep["comparison"].get("charon", {})
            lw = cmp_rep["comparison"].get("lwip", {})
            if c.get("passed") and lw.get("passed"):
                compare_html = f"""
                <section>
                  <h2>Head-to-Head Comparison: Charon vs lwIP 2.2.0</h2>
                  <table>
                    <thead><tr><th>Metric</th><th>Charon</th><th>lwIP 2.2.0</th></tr></thead>
                    <tbody>
                      <tr><td>ICMP RTT median / p99 (ms)</td><td>{safe_get(c, 'icmp', 'rtt_ms', 'median')} / {safe_get(c, 'icmp', 'rtt_ms', 'p99')}</td><td>{safe_get(lw, 'icmp', 'rtt_ms', 'median')} / {safe_get(lw, 'icmp', 'rtt_ms', 'p99')}</td></tr>
                      <tr><td>UDP RTT median / p99 (ms)</td><td>{safe_get(c, 'udp_echo', 'rtt_ms', 'median')} / {safe_get(c, 'udp_echo', 'rtt_ms', 'p99')}</td><td>{safe_get(lw, 'udp_echo', 'rtt_ms', 'median')} / {safe_get(lw, 'udp_echo', 'rtt_ms', 'p99')}</td></tr>
                      <tr><td>TCP 256 KiB Bulk (Mbps)</td><td><strong>{safe_get(c, 'tcp_bulk_256k', 'mbps')}</strong></td><td>{safe_get(lw, 'tcp_bulk_256k', 'mbps')}</td></tr>
                      <tr><td>TCP 4x16 KiB Concurrent (Mbps)</td><td><strong>{safe_get(c, 'tcp_concurrent_4x16k', 'mbps')}</strong></td><td>{safe_get(lw, 'tcp_concurrent_4x16k', 'mbps')}</td></tr>
                      <tr><td>TCP 32 KiB tc/netem Fault (Mbps)</td><td><strong>{safe_get(c, 'tcp_fault_netem_32k', 'mbps')}</strong></td><td>{safe_get(lw, 'tcp_fault_netem_32k', 'mbps')}</td></tr>
                      <tr><td>Process RSS (KiB)</td><td>{safe_get(c, 'resources', 'rss_kib')}</td><td>{safe_get(lw, 'resources', 'rss_kib')}</td></tr>
                    </tbody>
                  </table>
                </section>
                """
        except (KeyError, TypeError, ValueError) as exc:
            compare_html = f"<section><h2>Head-to-Head Comparison</h2><p class='muted'>Section unavailable ({html.escape(str(exc))}).</p></section>"

    # Optional M5 Scale section
    scale_html = ""
    sc_rep = suites_data.get("scale")
    if sc_rep and isinstance(sc_rep.get("scale"), dict) and isinstance(sc_rep.get("overhead"), dict):
        try:
            sc = sc_rep["scale"]
            ov = sc_rep["overhead"]
            lat = sc_rep.get("latency_ms", {})
            scale_html = f"""
            <section>
              <h2>Multi-Device Scale &amp; Resource Accounting ({safe_get(sc, 'devices')} Devices)</h2>
              <div class="kpi-grid">
                <div class="kpi"><div class="kpi-label">Devices Verified</div><div class="kpi-val">{safe_get(sc, 'devices')}</div></div>
                <div class="kpi"><div class="kpi-label">Aggregate TCP</div><div class="kpi-val">{safe_get(sc, 'aggregate_tcp_mbps')} Mbps</div></div>
                <div class="kpi"><div class="kpi-label">Charon RSS (median / total)</div><div class="kpi-val">{safe_get(ov, 'charon_devices', 'rss_kib_median')} / {safe_get(ov, 'charon_devices', 'rss_kib_total')} KiB</div></div>
                <div class="kpi"><div class="kpi-label">Lab Harness RSS</div><div class="kpi-val">{safe_get(ov, 'harness', 'rss_kib')} KiB</div></div>
              </div>
              <p class="muted">UDP RTT median/p95/p99: {safe_get(lat, 'udp_rtt', 'median')} / {safe_get(lat, 'udp_rtt', 'p95')} / {safe_get(lat, 'udp_rtt', 'p99')} ms &nbsp;|&nbsp;
              TCP transfer median/p95/p99: {safe_get(lat, 'tcp_transfer', 'median')} / {safe_get(lat, 'tcp_transfer', 'p95')} / {safe_get(lat, 'tcp_transfer', 'p99')} ms</p>
            </section>
            """
        except (KeyError, TypeError, ValueError) as exc:
            scale_html = f"<section><h2>Multi-Device Scale</h2><p class='muted'>Section unavailable ({html.escape(str(exc))}).</p></section>"

    # Optional M7 Soak section with inline SVG charts & fault timeline
    soak_html = ""
    sk_rep = suites_data.get("soak")
    if sk_rep and isinstance(sk_rep.get("soak"), dict):
        try:
            sk = sk_rep["soak"]
            ts = sk_rep.get("timeseries", [])
            rss_pts = [(float(p["t_s"]), float(p["rss_kib_total"])) for p in ts if "t_s" in p and "rss_kib_total" in p]
            mb_pts = [(float(p["t_s"]), float(p["total_tcp_bytes"]) / (1024.0 * 1024.0)) for p in ts if "t_s" in p and "total_tcp_bytes" in p]
            ft_rows = []
            for ev in sk_rep.get("fault_timeline", [])[:50]:
                ft_rows.append(
                    f"<tr><td>{html.escape(str(ev.get('timestamp_s', ev.get('elapsed_s', ''))))}</td>"
                    f"<td><code>{html.escape(str(ev.get('action', '')))}</code></td>"
                    f"<td><code>{html.escape(str(ev.get('device', '')))}</code></td>"
                    f"<td><code>{html.escape(json.dumps(ev.get('params', {})))}</code></td></tr>"
                )
            tcp_v = safe_get(sk, "total_tcp_bytes_verified", default=0)
            udp_v = safe_get(sk, "total_udp_pkts_verified", default=0)
            tcp_str = f"{tcp_v:,} B" if isinstance(tcp_v, int) else str(tcp_v)
            udp_str = f"{udp_v:,} pkts" if isinstance(udp_v, int) else str(udp_v)
            soak_html = f"""
            <section>
              <h2>Continuous Soak &amp; Watchdog ({safe_get(sk, 'devices')} Devices, {safe_get(sk, 'elapsed_s')}s)</h2>
              <div class="kpi-grid">
                <div class="kpi"><div class="kpi-label">TCP Verified</div><div class="kpi-val">{tcp_str}</div></div>
                <div class="kpi"><div class="kpi-label">UDP Verified</div><div class="kpi-val">{udp_str}</div></div>
                <div class="kpi"><div class="kpi-label">Data Corruptions</div><div class="kpi-val">{safe_get(sk, 'corruptions')}</div></div>
                <div class="kpi"><div class="kpi-label">Worst Pool Free</div><div class="kpi-val">{safe_get(sk, 'pool_min_available_worst')}/{safe_get(sk, 'pool_capacity')}</div></div>
              </div>
              <div class="chart-grid">
                {svg_sparkline(mb_pts, stroke="#38bdf8", label="Cumulative Verified TCP Data", unit="MiB")}
                {svg_sparkline(rss_pts, stroke="#34d399", label="Total Charon Device RSS", unit="KiB")}
              </div>
              <h3>Injected Fault Timeline ({len(sk_rep.get('fault_timeline', []))} events)</h3>
              <table>
                <thead><tr><th>Time</th><th>Action</th><th>Device</th><th>Parameters</th></tr></thead>
                <tbody>{''.join(ft_rows) if ft_rows else "<tr><td colspan='4' class='muted'>No faults injected.</td></tr>"}</tbody>
              </table>
            </section>
            """
        except (KeyError, TypeError, ValueError) as exc:
            soak_html = f"<section><h2>Continuous Soak</h2><p class='muted'>Section unavailable ({html.escape(str(exc))}).</p></section>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Charon NetLab Verification Report</title>
  <style>
    :root {{ --bg:#0b1120; --card:#111827; --border:#1f2937; --fg:#e5e7eb; --muted:#9ca3af; --pass:#10b981; --fail:#ef4444; --skip:#f59e0b; }}
    * {{ box-sizing:border-box; }}
    body {{ margin:0; padding:24px; background:var(--bg); color:var(--fg); font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; line-height:1.5; }}
    .wrap {{ max-width:1160px; margin:0 auto; }}
    header {{ display:flex; justify-content:space-between; align-items:center; border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:20px; }}
    h1 {{ margin:0; font-size:1.6rem; }}
    h2 {{ margin:24px 0 12px; font-size:1.2rem; color:#f9fafb; }}
    h3 {{ margin:16px 0 8px; font-size:1rem; color:#d1d5db; }}
    .badge {{ display:inline-block; padding:3px 10px; border-radius:999px; font-weight:700; font-size:0.78rem; letter-spacing:0.04em; }}
    .badge.pass {{ background:rgba(16,185,129,0.18); color:var(--pass); border:1px solid rgba(16,185,129,0.4); }}
    .badge.fail {{ background:rgba(239,68,68,0.18); color:var(--fail); border:1px solid rgba(239,68,68,0.4); }}
    .badge.skip {{ background:rgba(245,158,11,0.18); color:var(--skip); border:1px solid rgba(245,158,11,0.4); }}
    .kpi-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:16px; }}
    .kpi {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:14px; }}
    .kpi-label {{ font-size:0.8rem; color:var(--muted); }}
    .kpi-val {{ font-size:1.35rem; font-weight:700; margin-top:4px; }}
    .chart-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); gap:14px; margin:14px 0; }}
    .chart-box {{ background:var(--card); border:1px solid var(--border); border-radius:10px; padding:12px; }}
    .chart-title {{ font-size:0.88rem; margin-bottom:8px; font-weight:600; }}
    table {{ width:100%; border-collapse:collapse; background:var(--card); border:1px solid var(--border); border-radius:10px; overflow:hidden; font-size:0.88rem; }}
    th, td {{ text-align:left; padding:9px 12px; border-bottom:1px solid var(--border); vertical-align:top; }}
    th {{ background:#162033; color:#cbd5e1; font-weight:600; }}
    code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:0.84em; color:#93c5fd; }}
    .muted {{ color:var(--muted); font-size:0.85rem; }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>Charon NetLab Verification Report</h1>
        <div class="muted">Generated {html.escape(meta['generated_utc'])} &nbsp;|&nbsp; git <code>{html.escape(meta['git_sha'])}</code> &nbsp;|&nbsp; kernel <code>{html.escape(meta['kernel'])}</code> ({html.escape(meta['arch'])})</div>
      </div>
      <span class="badge {badge_cls}" style="font-size:0.95rem;padding:6px 16px;">OVERALL {badge_txt}</span>
    </header>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Suites Executed</div><div class="kpi-val">{len(suites_data)}</div></div>
      <div class="kpi"><div class="kpi-label">Tests Passed</div><div class="kpi-val" style="color:var(--pass)">{passed_tests} / {total_tests}</div></div>
      <div class="kpi"><div class="kpi-label">Tests Failed</div><div class="kpi-val" style="color:{'var(--fail)' if failed_tests else 'var(--fg)'}">{failed_tests}</div></div>
      <div class="kpi"><div class="kpi-label">Tests Skipped</div><div class="kpi-val">{skipped_tests}</div></div>
    </div>

    {compare_html}
    {scale_html}
    {soak_html}

    <section>
      <h2>Detailed Test Matrix</h2>
      <table>
        <thead><tr><th>Suite</th><th>Test</th><th>Status</th><th>Details</th></tr></thead>
        <tbody>{''.join(test_rows) if test_rows else "<tr><td colspan='4' class='muted'>No test reports found.</td></tr>"}</tbody>
      </table>
    </section>
  </div>
</body>
</html>
"""


def generate_reports(artifacts_dir: Path, repo_root: Path | None = None) -> tuple[Path, Path]:
    summary = load_json_safe(artifacts_dir / "summary.json") or {}
    suites: dict[str, dict[str, Any]] = {}
    for p in sorted(artifacts_dir.glob("netlab_*_report.json")):
        m = p.name.removeprefix("netlab_").removesuffix("_report.json")
        data = load_json_safe(p)
        if data is not None:
            suites[m] = data

    overall_passed = bool(summary.get("passed")) if "passed" in summary else all(
        bool(s.get("passed")) for s in suites.values()
    )
    if not suites:
        overall_passed = False

    root = repo_root or Path(__file__).resolve().parent.parent.parent
    consolidated = {
        "metadata": {
            "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "git_sha": git_rev_short(root),
            "kernel": str(summary.get("kernel", "unknown")),
            "arch": str(summary.get("arch", "unknown")),
            "in_docker": bool(summary.get("in_docker", False)),
            "package_manifest": summary.get("package_manifest", {}),
        },
        "overall_passed": overall_passed,
        "summary": summary,
        "suites": suites,
    }

    json_path = artifacts_dir / "netlab_consolidated.json"
    html_path = artifacts_dir / "netlab_report.html"
    json_path.write_text(json.dumps(consolidated, indent=2) + "\n", encoding="utf-8")
    html_path.write_text(render_html(consolidated), encoding="utf-8")
    return html_path, json_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate standalone HTML & JSON NetLab reports")
    parser.add_argument("--artifacts-dir", required=True, help="Directory containing NetLab JSON reports")
    args = parser.parse_args()

    artifacts_dir = Path(args.artifacts_dir).resolve()
    if not artifacts_dir.exists():
        print(f"ERROR: artifacts directory not found: {artifacts_dir}", file=sys.stderr)
        return 2

    html_path, json_path = generate_reports(artifacts_dir)
    print(f"Standalone HTML report: {html_path}")
    print(f"Consolidated JSON report: {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
