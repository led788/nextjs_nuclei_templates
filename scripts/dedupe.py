#!/usr/bin/env python3
"""Validate template IDs, duplicates and basic policy; write reports/duplicates.md."""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "reports" / "duplicates.md"
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def load(path: Path) -> dict:
    with path.open(encoding="utf-8", errors="replace") as fh:
        data = yaml.safe_load(fh)
    return data if isinstance(data, dict) else {}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--apply", action="store_true", help="kept for update.sh compatibility")
    parser.parse_args()

    templates = sorted((ROOT / "templates").rglob("*.yaml"))
    ids: dict[str, list[str]] = {}
    errors: list[str] = []
    warnings: list[str] = []
    for path in templates:
        rel = path.relative_to(ROOT).as_posix()
        try:
            data = load(path)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{rel}: YAML parse error: {exc}")
            continue
        tid = str(data.get("id") or "").strip()
        if not tid:
            errors.append(f"{rel}: missing id")
            continue
        if not ID_RE.match(tid):
            errors.append(f"{rel}: invalid id `{tid}`")
        ids.setdefault(tid, []).append(rel)
        info = data.get("info") or {}
        if not info.get("name"):
            warnings.append(f"{rel}: missing info.name")
        if not info.get("severity"):
            warnings.append(f"{rel}: missing info.severity")
        tags = info.get("tags") or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(",")]
        if not tags:
            errors.append(f"{rel}: missing info.tags")
        if "intrusive" in path.parts and "intrusive" not in tags:
            errors.append(f"{rel}: intrusive directory file must have the `intrusive` tag")
        if "intrusive" in tags and "intrusive" not in path.parts:
            warnings.append(f"{rel}: tagged intrusive but not under templates/intrusive")
        is_cve = tid.startswith("CVE-")
        if is_cve and not info.get("reference"):
            errors.append(f"{rel}: CVE template has no info.reference")
        if is_cve and not (info.get("classification") or {}).get("cve-id"):
            warnings.append(f"{rel}: CVE template has no classification.cve-id")

    duplicates = {tid: paths for tid, paths in ids.items() if len(paths) > 1}
    for tid, paths in duplicates.items():
        errors.append(f"duplicate id `{tid}`: {', '.join(paths)}")

    lines = [
        "# Duplicate and policy check",
        "",
        f"Templates scanned: {len(templates)}; unique IDs: {len(ids)}; errors: {len(errors)}; warnings: {len(warnings)}",
        "",
    ]
    if errors:
        lines += ["## Errors", ""] + [f"- {e}" for e in errors] + [""]
    if warnings:
        lines += ["## Warnings", ""] + [f"- {w}" for w in warnings] + [""]
    if not errors and not warnings:
        lines += ["No duplicate IDs or policy errors found.", ""]
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text("\n".join(lines), encoding="utf-8")

    print(f"[dedupe] templates={len(templates)} unique_ids={len(ids)} errors={len(errors)} warnings={len(warnings)}")
    print(f"[report] {REPORT}")
    if errors:
        for e in errors:
            print("ERROR:", e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
