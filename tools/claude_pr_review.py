#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Mrunmoy <mrunmoy@gmail.com>
"""Automated PR reviewer using local Claude Code CLI and GitHub inline review API."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
MAX_DIFF_CHARS = 120_000


def run_cmd(cmd: list[str], stdin_text: str | None = None) -> str:
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Command failed ({proc.returncode}): {' '.join(cmd)}\n"
            f"stdout: {proc.stdout}\nstderr: {proc.stderr}"
        )
    return proc.stdout


def parse_diff_with_line_numbers(diff_text: str) -> tuple[str, dict[str, set[int]]]:
    """Annotate added/context lines with right-side line numbers and collect valid lines."""
    valid_lines: dict[str, set[int]] = {}
    annotated: list[str] = []
    current_file: str | None = None
    right_line = 0

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            annotated.append(raw_line)
            continue
        if raw_line.startswith("+++ b/"):
            current_file = raw_line[6:].strip()
            valid_lines.setdefault(current_file, set())
            annotated.append(raw_line)
            continue
        if raw_line.startswith("--- "):
            annotated.append(raw_line)
            continue

        m = HUNK_RE.match(raw_line)
        if m:
            right_line = int(m.group(1))
            annotated.append(raw_line)
            continue

        if current_file is None:
            annotated.append(raw_line)
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            valid_lines[current_file].add(right_line)
            annotated.append(f"[L{right_line}] {raw_line}")
            right_line += 1
        elif raw_line.startswith(" "):
            valid_lines[current_file].add(right_line)
            annotated.append(f"[L{right_line}] {raw_line}")
            right_line += 1
        elif raw_line.startswith("-"):
            annotated.append(f"[DEL] {raw_line}")
        else:
            annotated.append(raw_line)

    return "\n".join(annotated), valid_lines


def extract_json_object(raw: str) -> dict[str, Any]:
    """Extract the review JSON object from Claude's response."""
    text = raw.strip()
    if text.startswith("```"):
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()

    try:
        parsed = json.loads(text)
        if isinstance(parsed, dict) and "result" in parsed and isinstance(parsed["result"], str):
            return extract_json_object(parsed["result"])
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    start = text.find("{")
    end = text.rfind("}")
    if start != -1 and end != -1 and end > start:
        return json.loads(text[start : end + 1])

    raise RuntimeError(f"Could not parse JSON from Claude output:\n{raw[:1000]}")


def build_prompt(coding_standard: str, annotated_diff: str) -> str:
    return f"""You are reviewing a pull request for the `charon` embedded C++20 networking stack.

Review strictly against the project coding standard and embedded safety rules below:
- Zero dynamic memory allocation in library code (no malloc/new/std::vector/std::string/std::function).
- Compiles with -fno-exceptions and -fno-rtti.
- SOLID & Single Responsibility; slim function parameter lists.
- Error codes must trickle up to callers without unnecessary translation; NEVER ignore error returns.
- No relative `#include` paths (`..`); all shared headers via CMake.
- Bounds-checked packet parsing (no packed-struct type punning, no UB, no unaligned access).
- Naming & formatting: snake_case types/functions, m_ members, k_ constants, Allman braces, Doxygen in headers.
- Tests under `<module>/tests/` with their own `CMakeLists.txt`, no real-time sleeps.
- No AI attribution anywhere.

--- CODING STANDARD ---
{coding_standard}

--- ANNOTATED PR DIFF ---
Each added or context line is prefixed with `[L<number>]` giving the exact right-side line number in that file.
{annotated_diff}

--- OUTPUT FORMAT ---
Respond with ONLY a single valid JSON object (no markdown fences, no extra prose) matching:
{{
  "summary": "Concise markdown summary of the review (2-5 bullets).",
  "event": "COMMENT",
  "comments": [
    {{
      "path": "relative/path/from/repo/root",
      "line": 42,
      "body": "Specific, actionable inline review comment."
    }}
  ]
}}

Rules for JSON output:
- Use `"event": "REQUEST_CHANGES"` ONLY for real bugs, safety violations, ignored errors, or hard constraint violations; otherwise use `"event": "COMMENT"`.
- Only attach inline comments to `[L<number>]` lines present in the diff.
- Keep comments high-signal and concise (max 15 inline comments). If everything looks solid, return an empty `comments` list and a brief positive summary.
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Claude inline PR review.")
    parser.add_argument("--repo", required=True, help="owner/repo")
    parser.add_argument("--pr", required=True, type=int, help="Pull request number")
    parser.add_argument("--commit", required=True, help="Head commit SHA")
    args = parser.parse_args()

    diff_text = run_cmd(["gh", "pr", "diff", str(args.pr), "--repo", args.repo])
    if not diff_text.strip():
        print("Empty diff; skipping review.")
        return 0

    annotated_diff, valid_lines = parse_diff_with_line_numbers(diff_text)
    if len(annotated_diff) > MAX_DIFF_CHARS:
        annotated_diff = (
            annotated_diff[:MAX_DIFF_CHARS] + "\n... [diff truncated due to size limit] ..."
        )

    std_path = Path("docs/CODING_STANDARD.md")
    coding_standard = std_path.read_text(encoding="utf-8") if std_path.exists() else ""

    prompt = build_prompt(coding_standard, annotated_diff)
    claude_raw = run_cmd(["claude", "-p", "--output-format", "text"], stdin_text=prompt)
    review = extract_json_object(claude_raw)

    summary = str(review.get("summary", "Automated review complete.")).strip()
    event = str(review.get("event", "COMMENT")).upper()
    if event not in {"COMMENT", "REQUEST_CHANGES"}:
        event = "COMMENT"

    inline_comments: list[dict[str, Any]] = []
    fallback_notes: list[str] = []

    for item in review.get("comments", [])[:15]:
        path = str(item.get("path", "")).strip()
        body = str(item.get("body", "")).strip()
        try:
            line = int(item.get("line", 0))
        except (TypeError, ValueError):
            line = 0

        if not path or not body:
            continue

        if path in valid_lines and line in valid_lines[path]:
            inline_comments.append(
                {
                    "path": path,
                    "line": line,
                    "side": "RIGHT",
                    "body": body,
                }
            )
        else:
            fallback_notes.append(f"- `{path}:{line}` — {body}")

    if fallback_notes:
        summary += "\n\n### Additional Notes\n" + "\n".join(fallback_notes)

    payload: dict[str, Any] = {
        "commit_id": args.commit,
        "body": summary,
        "event": event,
        "comments": inline_comments,
    }

    # Note: GitHub forbids REQUEST_CHANGES on your own PR when using the PR author's token;
    # fall back to COMMENT if needed.
    try:
        run_cmd(
            [
                "gh",
                "api",
                "-X",
                "POST",
                f"repos/{args.repo}/pulls/{args.pr}/reviews",
                "--input",
                "-",
            ],
            stdin_text=json.dumps(payload),
        )
    except RuntimeError as exc:
        if event != "COMMENT" and "422" in str(exc):
            payload["event"] = "COMMENT"
            run_cmd(
                [
                    "gh",
                    "api",
                    "-X",
                    "POST",
                    f"repos/{args.repo}/pulls/{args.pr}/reviews",
                    "--input",
                    "-",
                ],
                stdin_text=json.dumps(payload),
            )
        else:
            raise

    print(
        f"Posted PR #{args.pr} review ({payload['event']}) with {len(inline_comments)} inline comment(s)."
    )
    return 0


if __name__ == "__main__":
    # Ensure gh uses GITHUB_TOKEN from Actions environment cleanly.
    if "GITHUB_TOKEN" in os.environ and "GH_TOKEN" not in os.environ:
        os.environ["GH_TOKEN"] = os.environ["GITHUB_TOKEN"]
    raise SystemExit(main())
