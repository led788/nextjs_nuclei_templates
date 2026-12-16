#!/usr/bin/env python3
"""Detect the runtime Next.js/React version from JS chunks and match advisories.

The script is intentionally dependency-free (stdlib only) so it can run on a
remote scanner host. It fetches the page, downloads referenced /_next/static JS
chunks and looks for the version markers emitted by Next.js/React production
bundles (`window.next = {version: "..."}`, React DOM renderer bundle).

The detected version is matched against data/advisories.json (OSV/GitHub
Advisory ranges). Medium/low advisories are ignored by default; pass
--severity critical,high,medium,low to include them.

Example:
    python3 scripts/check_nextjs_version.py --url https://example.com/
    python3 scripts/check_nextjs_version.py --url https://example.com/ --pretty
"""
from __future__ import annotations

import argparse
import concurrent.futures
import gzip
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urljoin, urlparse

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_ADVISORIES = ROOT / "data" / "advisories.json"
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36"
)
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

NEXT_VERSION_PATTERNS = [
    re.compile(r'window\.next\s*=\s*\{\s*version\s*:\s*"([^"]+)"'),
    re.compile(r'version:"([^"]+)",(?:appDir|router|emitter):'),
    re.compile(r'"next"\s*,\s*"(\d+\.\d+\.\d+(?:[-+][\w.+-]+)?")\s*[,)]'),
]
# Pages Router main chunk: window.next={version:n.version,...}; the bundle keeps
# the actual version in a nearby variable: z="14.2.23".
NEXT_MAIN_CHUNK_VERSION = re.compile(r'(?:^|[,;(])[A-Za-z_$][\w$]{0,3}\s*=\s*"(1[0-9]\.\d+\.\d+(?:[-+][\w.+-]+)?)"')
REACT_VERSION_PATTERNS = [
    re.compile(r'version:"([^"]+)",rendererPackageName:"react-dom"'),
    re.compile(r'rendererPackageName:"react-dom"[^}]{0,120}?version:"([^"]+)"'),
    re.compile(r'\.version="([^"]+)"[^;]{0,200}(?:__SECRET_INTERNALS|__CLIENT_INTERNALS)'),
]
SCRIPT_RE = re.compile(r'''(?:src|href)=["']([^"']*?/_next/static/[^"']+?\.js(?:\?[^"']*)?)["']''', re.I)
INLINE_CHUNK_RE = re.compile(r'''(/_next/static/[^"'\s\\]+?\.js)''')


def parse_version(value: str | None) -> tuple[tuple[int, ...], tuple] | None:
    """Semver-ish parser: (numeric core tuple, prerelease identifier tuple)."""
    if not value:
        return None
    value = value.strip().lstrip("v")
    value = value.split("+", 1)[0]
    main, sep, pre = value.partition("-")
    parts = main.split(".")
    if not parts or not parts[0].isdigit():
        return None
    core = []
    for part in parts[:3]:
        try:
            core.append(int(part))
        except ValueError:
            return None
    while len(core) < 3:
        core.append(0)
    if not sep:
        return tuple(core), ()
    pre_parts = []
    for token in pre.split("."):
        pre_parts.append((0, int(token)) if token.isdigit() else (1, token))
    return tuple(core), tuple(pre_parts)


def _cmp_pre(a: tuple, b: tuple) -> int:
    if a == b:
        return 0
    if not a:
        return 1  # release > prerelease
    if not b:
        return -1
    for x, y in zip(a, b):
        if x == y:
            continue
        if x[0] != y[0]:
            return -1 if x[0] < y[0] else 1  # numeric < alphanumeric
        return -1 if x[1] < y[1] else 1
    return -1 if len(a) < len(b) else 1 if len(a) > len(b) else 0


def compare_versions(left: str, right: str) -> int:
    lv, rv = parse_version(left), parse_version(right)
    if lv is None or rv is None:
        raise ValueError(f"unsupported version: {left!r} / {right!r}")
    if lv[0] != rv[0]:
        return -1 if lv[0] < rv[0] else 1
    return _cmp_pre(lv[1], rv[1])


def version_in_range(version: str, expression: str) -> bool:
    """Check simple comma-separated semver comparators from GitHub Advisory API."""
    if parse_version(version) is None:
        return False
    for raw in expression.split(","):
        part = raw.strip()
        if not part:
            continue
        m = re.match(r"^(>=|<=|==|=|>|<)?\s*v?(.+)$", part)
        if not m:
            return False
        op, target = m.group(1) or "=", m.group(2).strip()
        if parse_version(target) is None:
            return False
        cmp = compare_versions(version, target)
        if op == "=" and cmp != 0:
            return False
        if op in ("==",) and cmp != 0:
            return False
        if op == ">=" and cmp < 0:
            return False
        if op == ">" and cmp <= 0:
            return False
        if op == "<=" and cmp > 0:
            return False
        if op == "<" and cmp >= 0:
            return False
    return True


def _fetch(url: str, timeout: float, *, max_bytes: int = 6_000_000, verify_tls: bool = True) -> tuple[bytes, str]:
    context = ssl.create_default_context()
    if not verify_tls:
        context = ssl._create_unverified_context()  # noqa: SLF001
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
        body = response.read(max_bytes)
        encoding = (response.headers.get("Content-Encoding") or "").lower()
        content_type = response.headers.get("Content-Type") or ""
    if encoding == "gzip":
        body = gzip.decompress(body)
    elif encoding == "deflate":
        body = zlib.decompress(body)
    return body, content_type


def _decode(body: bytes, content_type: str = "") -> str:
    charset = "utf-8"
    m = re.search(r"charset=([\w-]+)", content_type, re.I)
    if m:
        charset = m.group(1)
    try:
        return body.decode(charset, "ignore")
    except LookupError:
        return body.decode("utf-8", "ignore")


def _first(patterns: list[re.Pattern], text: str) -> str | None:
    for pattern in patterns:
        m = pattern.search(text)
        if m:
            return m.group(1).strip()
    return None


def detect_versions(url: str, *, timeout: float = 12.0, max_chunks: int = 60, workers: int = 8) -> dict:
    """Fetch the page and JS chunks, return detected Next.js/React versions."""
    result = {
        "url": url,
        "versions": {"next": None, "react": None},
        "chunks_seen": 0,
        "chunks_fetched": 0,
        "error": None,
    }
    try:
        body, content_type = _fetch(url, timeout)
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"page fetch failed: {type(exc).__name__}: {exc}"
        return result
    html = _decode(body, content_type)
    result["versions"]["next"] = _first(NEXT_VERSION_PATTERNS, html)
    result["versions"]["react"] = _first(REACT_VERSION_PATTERNS, html)

    origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}"
    script_urls: list[str] = []
    for value in SCRIPT_RE.findall(html) + INLINE_CHUNK_RE.findall(html):
        absolute = urljoin(origin + "/", value.replace("\\/", "/"))
        if urlparse(absolute).netloc == urlparse(url).netloc and absolute not in script_urls:
            script_urls.append(absolute)
    result["chunks_seen"] = len(script_urls)
    if not script_urls or (result["versions"]["next"] and result["versions"]["react"]):
        return result

    # Prioritize likely runtime/main/framework chunks first.
    script_urls.sort(key=lambda u: (
        0 if re.search(r"/(?:main(?:-app)?|framework|webpack|runtime|app)/?[^/]*\.js", u) else 1,
        0 if not re.search(r"/chunks/\d", u) else 1,
    ))
    candidates = script_urls[:max_chunks]

    def fetch_chunk(chunk_url: str) -> str:
        try:
            chunk_body, chunk_ct = _fetch(chunk_url, timeout, max_bytes=8_000_000)
            result["chunks_fetched"] += 1
            return _decode(chunk_body, chunk_ct)
        except Exception:  # noqa: BLE001
            return ""

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(fetch_chunk, u) for u in candidates]
            for fut in concurrent.futures.as_completed(futures):
                text = fut.result()
                if not text:
                    continue
                if not result["versions"]["next"]:
                    result["versions"]["next"] = _first(NEXT_VERSION_PATTERNS, text)
                    if not result["versions"]["next"] and "window.next" in text:
                        m = NEXT_MAIN_CHUNK_VERSION.search(text)
                        if m:
                            result["versions"]["next"] = m.group(1)
                if not result["versions"]["react"]:
                    result["versions"]["react"] = _first(REACT_VERSION_PATTERNS, text)
                if result["versions"]["next"] and result["versions"]["react"]:
                    break
    except Exception as exc:  # noqa: BLE001
        result["error"] = f"chunk scan failed: {type(exc).__name__}: {exc}"
    return result


def load_advisories(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        return data.get("advisories") or []
    return data if isinstance(data, list) else []


def _extract_cve(advisory: dict) -> str | None:
    if advisory.get("cve"):
        return str(advisory["cve"])
    text = " ".join(str(x) for x in (advisory.get("references") or []))
    m = re.search(r"CVE-\d{4}-\d{4,}", text)
    return m.group(0) if m else None


def match_advisories(
    versions: dict[str, str | None],
    advisories: list[dict],
    *,
    package: str = "next",
    severities: set[str] | None = None,
) -> list[dict]:
    """Return critical/high advisories affecting the detected package version."""
    version = versions.get(package) if package in ("next",) else versions.get(package) or versions.get("react")
    if not version:
        return []
    allow = severities if severities is not None else {"critical", "high"}
    matches: list[dict] = []
    for advisory in advisories:
        severity = str(advisory.get("severity") or "unknown").lower()
        if severities is not None and severity not in allow:
            continue
        if severities is None and severity not in allow:
            continue
        packages = advisory.get("packages") or []
        if package not in packages and not any(str(p).startswith(f"{package}-") for p in packages):
            continue
        matched_range = None
        for rng in advisory.get("ranges") or []:
            if rng.get("package") != package:
                continue
            expression = rng.get("vulnerable")
            if expression and version_in_range(version, expression):
                matched_range = expression
                break
        if not matched_range:
            continue
        matches.append(
            {
                "id": advisory.get("id"),
                "cve": _extract_cve(advisory),
                "aliases": advisory.get("aliases") or [],
                "severity": severity,
                "summary": advisory.get("summary") or "",
                "description": advisory.get("description") or "",
                "package": package,
                "version": version,
                "matched_range": matched_range,
                "fixed": advisory.get("fixed") or [],
                "url": advisory.get("url"),
                "references": advisory.get("references") or [],
                "cvss": advisory.get("cvss") or {},
                "epss": advisory.get("epss") or {},
                "known_exploited": bool(advisory.get("known_exploited")),
            }
        )
    return sorted(matches, key=lambda x: (-SEVERITY_RANK.get(x["severity"], 0), x["id"] or ""))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--url", required=True)
    parser.add_argument("--advisories", type=Path, default=DEFAULT_ADVISORIES)
    parser.add_argument("--package", default="next")
    parser.add_argument("--severity", default="critical,high", help="comma-separated severities to match")
    parser.add_argument("--timeout", type=float, default=12.0)
    parser.add_argument("--max-chunks", type=int, default=60)
    parser.add_argument("--pretty", action="store_true")
    args = parser.parse_args()

    t0 = time.monotonic()
    report = detect_versions(args.url, timeout=args.timeout, max_chunks=args.max_chunks)
    advisories = load_advisories(args.advisories)
    allowed = {s.strip().lower() for s in args.severity.split(",") if s.strip()}
    matches = match_advisories(report["versions"], advisories, package=args.package, severities=allowed)
    report.update(
        {
            "checked_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "advisories_file": str(args.advisories),
            "package": args.package,
            "severity_filter": sorted(allowed),
            "duration_ms": int((time.monotonic() - t0) * 1000),
            "matches": matches,
        }
    )
    print(json.dumps(report, ensure_ascii=False, indent=2 if args.pretty else None))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
