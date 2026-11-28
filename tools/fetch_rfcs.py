#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Automated, repeatable RFC acquisition and manifest generator for charon.

Downloads authoritative plain-text RFCs, JSON metadata, and verified errata
from rfc-editor.org into ``references/``, validates downloads, records SHA-256
checksums, and emits ``references/manifest.json`` and ``docs/RFC_MANIFEST.md``.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


RFC_TXT_URL = "https://www.rfc-editor.org/rfc/rfc{num}.txt"
RFC_JSON_URL = "https://www.rfc-editor.org/rfc/rfc{num}.json"
RFC_ERRATA_URL = "https://www.rfc-editor.org/errata.json"
USER_AGENT = "charon-rfc-fetcher/1.0 (+https://github.com/Mrunmoy)"


@dataclass(frozen=True)
class RfcSpec:
    number: int
    protocol: str
    applicability: str


ACTIVE_RFCS: tuple[RfcSpec, ...] = (
    # General Internet Host Requirements
    RfcSpec(1122, "General", "Mandatory — host communication layer requirements"),
    RfcSpec(1123, "General", "Mandatory — host application/support requirements"),
    RfcSpec(2119, "General", "Normative requirement keywords"),
    RfcSpec(8174, "General", "Normative keyword capitalization clarification"),
    # Ethernet and Address Resolution
    RfcSpec(894, "Ethernet", "Mandatory — IPv4 over Ethernet framing"),
    RfcSpec(826, "ARP", "Mandatory — Ethernet ARP"),
    RfcSpec(5227, "ARP / ACD", "Mandatory (M4) — IPv4 address conflict detection"),
    RfcSpec(2464, "Ethernet / IPv6", "Mandatory (M6) — IPv6 over Ethernet"),
    RfcSpec(6085, "Ethernet / IPv6", "Recommended (M6) — IPv6 multicast MAC mapping"),
    RfcSpec(8064, "IPv6", "Recommended (M6) — Stable IPv6 interface identifiers"),
    # IPv4 and ICMPv4
    RfcSpec(791, "IPv4", "Mandatory (M2) — IPv4 datagram format and processing"),
    RfcSpec(792, "ICMPv4", "Mandatory (M2) — ICMPv4 echo and error messages"),
    RfcSpec(919, "IPv4", "Mandatory (M2) — IPv4 broadcasting"),
    RfcSpec(922, "IPv4", "Mandatory (M2) — Subnet broadcasting"),
    RfcSpec(1071, "Checksum", "Mandatory (M2) — Internet checksum computation"),
    RfcSpec(1141, "Checksum", "Recommended — Incremental checksum update"),
    RfcSpec(1624, "Checksum", "Recommended — Incremental checksum correction"),
    RfcSpec(1191, "IPv4", "Optional/M7 — IPv4 Path MTU Discovery"),
    RfcSpec(1812, "IPv4", "Reference (M7) — IPv4 router requirements where applicable"),
    RfcSpec(6864, "IPv4", "Mandatory (M2) — Updated IPv4 identification field semantics"),
    RfcSpec(1112, "IPv4 Multicast", "Mandatory (M7) — Host extensions for IPv4 multicast"),
    RfcSpec(6633, "ICMPv4", "Mandatory (M2) — Deprecation of ICMP Source Quench"),
    RfcSpec(6918, "ICMPv4", "Mandatory (M2) — Deprecated ICMPv4 message types"),
    # IPv6, ICMPv6, NDP, SLAAC
    RfcSpec(8200, "IPv6", "Mandatory (M6) — IPv6 core specification"),
    RfcSpec(9673, "IPv6", "Recommended (M6) — IPv6 Hop-by-Hop options processing"),
    RfcSpec(8201, "IPv6", "Mandatory (M6) — IPv6 Path MTU Discovery"),
    RfcSpec(4291, "IPv6", "Mandatory (M6) — IPv6 addressing architecture"),
    RfcSpec(5952, "IPv6", "Mandatory (M6) — IPv6 text representation"),
    RfcSpec(4443, "ICMPv6", "Mandatory (M6) — ICMPv6"),
    RfcSpec(4861, "NDP", "Mandatory (M6) — Neighbor Discovery for IPv6"),
    RfcSpec(5942, "NDP", "Recommended (M6) — IPv6 subnet model"),
    RfcSpec(4862, "SLAAC", "Mandatory (M6) — IPv6 Stateless Address Autoconfiguration"),
    RfcSpec(7527, "NDP / SLAAC", "Recommended (M6) — Enhanced Duplicate Address Detection"),
    RfcSpec(7217, "SLAAC", "Recommended (M6) — Semantically opaque IIDs"),
    RfcSpec(8981, "SLAAC", "Optional (M6) — Temporary address extensions"),
    RfcSpec(8106, "NDP / DNS", "Optional (M6) — IPv6 RA options for DNS"),
    RfcSpec(6724, "IPv6", "Mandatory (M6) — Default address selection"),
    # UDP
    RfcSpec(768, "UDP", "Mandatory (M3) — User Datagram Protocol"),
    RfcSpec(8085, "UDP", "Mandatory (M3) — UDP usage guidelines"),
    # TCP
    RfcSpec(9293, "TCP", "Mandatory (M5) — TCP core specification (obsoletes 793/6429/6528/6691)"),
    RfcSpec(5681, "TCP", "Mandatory (M5) — TCP congestion control"),
    RfcSpec(6298, "TCP", "Mandatory (M5) — Computing TCP retransmission timer"),
    RfcSpec(7323, "TCP", "Mandatory (M5) — Window scaling and timestamps"),
    RfcSpec(2018, "TCP", "Mandatory (M5) — Selective acknowledgements (SACK)"),
    RfcSpec(6675, "TCP", "Mandatory (M5) — SACK-based loss recovery"),
    RfcSpec(6582, "TCP", "Mandatory (M5) — NewReno fast recovery"),
    RfcSpec(5961, "TCP", "Mandatory (M5) — Robustness against blind in-window attacks"),
    # DHCP
    RfcSpec(2131, "DHCPv4", "Mandatory (M4) — DHCPv4 client"),
    RfcSpec(2132, "DHCPv4", "Mandatory (M4) — DHCPv4 options"),
    RfcSpec(3396, "DHCPv4", "Mandatory (M4) — DHCPv4 option concatenation"),
    RfcSpec(4361, "DHCPv4", "Recommended (M4) — Node-specific client identifiers"),
    RfcSpec(6842, "DHCPv4", "Recommended (M4) — Client ID in DHCP replies"),
    RfcSpec(9915, "DHCPv6", "Mandatory (M6) — DHCPv6 (STD 102, obsoletes RFC 8415)"),
    # DNS
    RfcSpec(1034, "DNS", "Mandatory (M4) — DNS concepts and facilities"),
    RfcSpec(1035, "DNS", "Mandatory (M4) — DNS implementation and specification"),
    RfcSpec(2181, "DNS", "Mandatory (M4) — DNS clarifications"),
    RfcSpec(2308, "DNS", "Mandatory (M4) — Negative caching"),
    RfcSpec(3596, "DNS", "Mandatory (M6) — DNS AAAA records for IPv6"),
    RfcSpec(4343, "DNS", "Mandatory (M4) — DNS case insensitivity clarification"),
    RfcSpec(6891, "DNS", "Mandatory (M4) — EDNS(0)"),
    RfcSpec(7766, "DNS", "Optional (M4/M5) — DNS transport over TCP"),
    RfcSpec(6762, "mDNS", "Optional (M7) — Multicast DNS"),
    RfcSpec(6763, "DNS-SD", "Optional (M7) — DNS-Based Service Discovery"),
    # Multicast (IGMP / MLD)
    RfcSpec(2236, "IGMP", "Mandatory (M7) — IGMPv2 compatibility"),
    RfcSpec(9776, "IGMP", "Mandatory (M7) — IGMPv3 (STD 100, obsoletes RFC 3376)"),
    RfcSpec(2710, "MLD", "Mandatory (M6/M7) — MLDv1 compatibility"),
    RfcSpec(9777, "MLD", "Mandatory (M6/M7) — MLDv2 (STD 101, obsoletes RFC 3810)"),
    RfcSpec(4604, "Multicast", "Optional (M7) — SSM semantics for IGMPv3/MLDv2"),
    # AutoIP, SNTP/NTP, HTTP, TLS
    RfcSpec(3927, "AutoIP", "Optional (M7) — Dynamic IPv4 link-local addresses"),
    RfcSpec(5905, "SNTP / NTP", "Optional (M7) — NTPv4 / SNTPv4 (obsoletes RFC 4330)"),
    RfcSpec(9109, "SNTP / NTP", "Optional (M7) — NTPv4 port randomization"),
    RfcSpec(9110, "HTTP", "Optional (M7) — HTTP Semantics"),
    RfcSpec(9112, "HTTP", "Optional (M7) — HTTP/1.1"),
    RfcSpec(9846, "TLS", "Integration boundary (M7) — TLS 1.3 (obsoletes RFC 8446)"),
)

OBSOLETED_SEED_RFCS: list[dict[str, str]] = [
    {
        "rfc": "RFC 6429",
        "protocol": "TCP",
        "replaced_by": "RFC 9293",
        "reason": "Zero-window / persist condition folded into RFC 9293",
    },
    {
        "rfc": "RFC 6528",
        "protocol": "TCP",
        "replaced_by": "RFC 9293",
        "reason": "ISN generation folded into RFC 9293",
    },
    {
        "rfc": "RFC 6691",
        "protocol": "TCP",
        "replaced_by": "RFC 9293",
        "reason": "MSS calculation folded into RFC 9293",
    },
    {
        "rfc": "RFC 8415",
        "protocol": "DHCPv6",
        "replaced_by": "RFC 9915",
        "reason": "Obsoleted by Internet Standard STD 102 (Jan 2026)",
    },
    {
        "rfc": "RFC 3376",
        "protocol": "IGMPv3",
        "replaced_by": "RFC 9776",
        "reason": "Obsoleted by Internet Standard STD 100 (Mar 2025)",
    },
    {
        "rfc": "RFC 3810",
        "protocol": "MLDv2",
        "replaced_by": "RFC 9777",
        "reason": "Obsoleted by Internet Standard STD 101 (Mar 2025)",
    },
    {
        "rfc": "RFC 4330",
        "protocol": "SNTP",
        "replaced_by": "RFC 5905",
        "reason": "SNTPv4 incorporated into NTPv4 RFC 5905 Section 14",
    },
    {
        "rfc": "RFC 8446",
        "protocol": "TLS 1.3",
        "replaced_by": "RFC 9846",
        "reason": "Obsoleted by updated TLS 1.3 specification (Jul 2026)",
    },
]

NON_RFC_STANDARDS: list[dict[str, str]] = [
    {
        "id": "IEEE Std 802.3-2022",
        "protocol": "Ethernet",
        "title": "IEEE Standard for Ethernet",
        "status": "Restricted IEEE Standard (available via IEEE GET Program)",
        "url": "https://ieeexplore.ieee.org/browse/standards/get-program/page/series?id=68",
        "applicability": "Mandatory (M2) — Ethernet II frame format, FCS, MAC addressing",
        "local_availability": "Unavailable in repo (copyrighted; do not redistribute)",
    },
    {
        "id": "IEEE Std 802.1Q-2022",
        "protocol": "VLAN",
        "title": "IEEE Standard for Local and Metropolitan Area Networks—Bridges and Bridged Networks",
        "status": "Restricted IEEE Standard (available via IEEE GET Program)",
        "url": "https://ieeexplore.ieee.org/browse/standards/get-program/page/series?id=68",
        "applicability": "Optional (M7) — 802.1Q VLAN tagging (TPID 0x8100, TCI)",
        "local_availability": "Unavailable in repo (copyrighted; do not redistribute)",
    },
    {
        "id": "OASIS MQTT v3.1.1",
        "protocol": "MQTT",
        "title": "MQTT Version 3.1.1",
        "status": "OASIS Open Standard (Oct 2014)",
        "url": "http://docs.oasis-open.org/mqtt/mqtt/v3.1.1/os/mqtt-v3.1.1-os.html",
        "applicability": "Optional (M7) — Embedded MQTT client",
        "local_availability": "External open HTML specification",
    },
    {
        "id": "OASIS MQTT v5.0",
        "protocol": "MQTT",
        "title": "MQTT Version 5.0",
        "status": "OASIS Open Standard (Mar 2019)",
        "url": "https://docs.oasis-open.org/mqtt/mqtt/v5.0/os/mqtt-v5.0-os.html",
        "applicability": "Optional (M7) — Embedded MQTT v5 client",
        "local_availability": "External open HTML specification",
    },
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def download_file(url: str, dest: Path, force: bool = False, timeout: int = 30) -> bool:
    """Download ``url`` to ``dest``. Returns True if newly downloaded, False if cached."""
    if dest.exists() and dest.stat().st_size > 0 and not force:
        return False
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    tmp = dest.with_suffix(dest.suffix + ".tmp")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} for {url}")
        data = resp.read()
        if not data:
            raise RuntimeError(f"Empty response for {url}")
        tmp.write_bytes(data)
    tmp.replace(dest)
    return True


def fetch_single_rfc(
    spec: RfcSpec, rfcs_dir: Path, meta_dir: Path, force: bool
) -> dict[str, Any]:
    txt_url = RFC_TXT_URL.format(num=spec.number)
    json_url = RFC_JSON_URL.format(num=spec.number)
    txt_path = rfcs_dir / f"rfc{spec.number}.txt"
    json_path = meta_dir / f"rfc{spec.number}.json"

    downloaded_txt = download_file(txt_url, txt_path, force=force)
    download_file(json_url, json_path, force=force)

    meta = json.loads(json_path.read_text(encoding="utf-8"))
    return {
        "rfc": spec.number,
        "doc_id": f"RFC{spec.number}",
        "protocol": spec.protocol,
        "title": meta.get("title", "").strip(),
        "status": meta.get("status", meta.get("pub_status", "UNKNOWN")).strip(),
        "pub_date": meta.get("pub_date", "").strip(),
        "obsoletes": [x.strip() for x in meta.get("obsoletes", []) if x.strip()],
        "obsoleted_by": [x.strip() for x in meta.get("obsoleted_by", []) if x.strip()],
        "updates": [x.strip() for x in meta.get("updates", []) if x.strip()],
        "updated_by": [x.strip() for x in meta.get("updated_by", []) if x.strip()],
        "errata_url": meta.get("errata_url"),
        "source_url": txt_url,
        "metadata_url": json_url,
        "sha256": sha256_file(txt_path),
        "bytes": txt_path.stat().st_size,
        "local_path": f"references/rfcs/rfc{spec.number}.txt",
        "applicability": spec.applicability,
        "downloaded_now": downloaded_txt,
    }


def load_verified_errata(errata_path: Path, force: bool) -> dict[str, list[dict[str, str]]]:
    download_file(RFC_ERRATA_URL, errata_path, force=force, timeout=60)
    raw = json.loads(errata_path.read_text(encoding="utf-8"))
    by_doc: dict[str, list[dict[str, str]]] = {}
    for entry in raw:
        if entry.get("errata_status_code") != "Verified":
            continue
        doc_id = str(entry.get("doc-id", "")).strip()
        if not doc_id:
            continue
        by_doc.setdefault(doc_id, []).append(
            {
                "id": str(entry.get("errata_id", "")),
                "type": str(entry.get("errata_type_code", "")),
                "section": str(entry.get("section", "")).strip(),
            }
        )
    return by_doc


def render_markdown_manifest(
    records: list[dict[str, Any]], generated_at: str
) -> str:
    lines: list[str] = [
        "# Charon RFC & Standards Manifest",
        "",
        f"Generated: `{generated_at}` by `tools/fetch_rfcs.py`.",
        "",
        "All RFCs are fetched directly from authoritative `rfc-editor.org` plain-text and JSON metadata endpoints, with verified errata indexed from `https://www.rfc-editor.org/errata.json`.",
        "",
        "## 1. Active RFC Corpus",
        "",
        f"Total active RFCs downloaded: **{len(records)}**.",
        "",
        "| RFC | Protocol | Title | Status | Obsoletes | Updated By | Verified Errata | Applicability | Local Path |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    for r in records:
        obsoletes = ", ".join(r["obsoletes"]) or "—"
        updated_by = ", ".join(r["updated_by"]) or "—"
        errata_list = r.get("verified_errata", [])
        if errata_list:
            ids = ", ".join(e["id"] for e in errata_list[:5])
            suffix = f" (+{len(errata_list) - 5} more)" if len(errata_list) > 5 else ""
            errata_col = f"{len(errata_list)} ({ids}{suffix})"
        else:
            errata_col = "0"
        title = r["title"].replace("|", "\\|")
        lines.append(
            f"| RFC {r['rfc']} | {r['protocol']} | {title} | {r['status']} "
            f"| {obsoletes} | {updated_by} | {errata_col} | {r['applicability']} "
            f"| `{r['local_path']}` |"
        )

    lines.extend(
        [
            "",
            "## 2. Obsoleted Seed RFCs (Replaced by Current Standards)",
            "",
            "| Seed RFC | Protocol | Replaced By | Notes |",
            "|---|---|---|---|",
        ]
    )
    for obs in OBSOLETED_SEED_RFCS:
        lines.append(
            f"| {obs['rfc']} | {obs['protocol']} | {obs['replaced_by']} | {obs['reason']} |"
        )

    lines.extend(
        [
            "",
            "## 3. Non-RFC Standards & Restricted Normative Dependencies",
            "",
            "| Standard | Protocol | Title | Status | Applicability | Local Availability |",
            "|---|---|---|---|---|---|",
        ]
    )
    for std in NON_RFC_STANDARDS:
        lines.append(
            f"| {std['id']} | {std['protocol']} | {std['title']} | {std['status']} "
            f"| {std['applicability']} | {std['local_availability']} |"
        )

    lines.extend(
        [
            "",
            "## 4. Verification & Checksums",
            "",
            "Full SHA-256 checksums, source URLs, byte sizes, and complete verified errata records are stored in `references/manifest.json`.",
            "",
        ]
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch authoritative RFCs for charon.")
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download files even if already cached locally",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=8,
        help="Concurrent download workers",
    )
    args = parser.parse_args()

    repo_root: Path = args.repo_root.resolve()
    ref_dir = repo_root / "references"
    rfcs_dir = ref_dir / "rfcs"
    meta_dir = ref_dir / "metadata"
    errata_path = ref_dir / "errata.json"
    docs_dir = repo_root / "docs"
    docs_dir.mkdir(parents=True, exist_ok=True)

    print(f"Fetching {len(ACTIVE_RFCS)} authoritative RFCs into {rfcs_dir} ...")

    records: list[dict[str, Any]] = []
    errors: list[str] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        future_map = {
            pool.submit(fetch_single_rfc, spec, rfcs_dir, meta_dir, args.force): spec
            for spec in ACTIVE_RFCS
        }
        for fut in concurrent.futures.as_completed(future_map):
            spec = future_map[fut]
            try:
                records.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                errors.append(f"RFC {spec.number}: {exc}")

    if errors:
        print("Errors during RFC fetch:", file=sys.stderr)
        for err in sorted(errors):
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("Fetching and indexing verified RFC errata ...")
    errata_by_doc = load_verified_errata(errata_path, force=args.force)

    # Preserve canonical ACTIVE_RFCS order.
    order = {spec.number: idx for idx, spec in enumerate(ACTIVE_RFCS)}
    records.sort(key=lambda r: order[r["rfc"]])

    flagged_obsolete: list[str] = []
    for rec in records:
        rec["verified_errata"] = errata_by_doc.get(rec["doc_id"], [])
        if rec["obsoleted_by"]:
            flagged_obsolete.append(
                f"RFC {rec['rfc']} obsoleted by {', '.join(rec['obsoleted_by'])}"
            )

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    manifest_json = {
        "generated_at": generated_at,
        "rfc_count": len(records),
        "rfcs": records,
        "obsoleted_seed_rfcs": OBSOLETED_SEED_RFCS,
        "non_rfc_standards": NON_RFC_STANDARDS,
    }
    (ref_dir / "manifest.json").write_text(
        json.dumps(manifest_json, indent=2) + "\n", encoding="utf-8"
    )
    (docs_dir / "RFC_MANIFEST.md").write_text(
        render_markdown_manifest(records, generated_at), encoding="utf-8"
    )

    newly = sum(1 for r in records if r["downloaded_now"])
    print(f"Success: {len(records)} RFCs verified ({newly} downloaded, {len(records) - newly} cached).")
    if flagged_obsolete:
        print("Notice — RFCs with obsoleted_by metadata:")
        for item in flagged_obsolete:
            print(f"  * {item}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
