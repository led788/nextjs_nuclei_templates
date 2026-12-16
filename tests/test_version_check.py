#!/usr/bin/env python3
"""Tests for runtime Next.js/React version detection and advisory matching."""
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import check_nextjs_version as cv  # noqa: E402


def test_semver_ranges():
    assert cv.version_in_range("15.5.27", ">= 10.0.0, <= 15.5.27")
    assert not cv.version_in_range("15.5.28", ">= 10.0.0, <= 15.5.27")
    assert cv.version_in_range("14.2.23", ">= 14.0.0, < 14.2.25")
    assert cv.version_in_range("15.5.28", ">= 15.5.0, < 15.5.29")
    assert cv.version_in_range("15.0.0-canary.10", ">= 15.0.0-canary.0, < 15.0.6")
    assert not cv.version_in_range("15.0.0-canary.10", ">= 15.0.0, < 15.0.6")
    assert cv.version_in_range("12.2.3", "= 12.2.3")
    assert not cv.version_in_range("12.2.4", "= 12.2.3")


def test_match_advisories_current_ranges():
    advisories = cv.load_advisories(ROOT / "data" / "advisories.json")
    m = {a["id"] for a in cv.match_advisories({"next": "15.5.27"}, advisories)}
    assert "GHSA-2464-fhr4-w9xw" in m  # SVG image optimization RCE, fixed 15.5.28
    svg = next(a for a in cv.match_advisories({"next": "15.5.27"}, advisories) if a["id"] == "GHSA-2464-fhr4-w9xw")
    assert svg["cve"] == "CVE-2026-96889"
    assert "GHSA-p3m5-59mp-jv5r" in m  # Server Actions DoS, fixed 15.5.28
    assert "GHSA-2xp9-vwfh-vxw4" not in m  # fixed 15.5.24

    m28 = {a["id"] for a in cv.match_advisories({"next": "15.5.28"}, advisories)}
    assert "GHSA-2464-fhr4-w9xw" not in m28
    assert "GHSA-p3m5-59mp-jv5r" not in m28
    assert m28 == set()  # only medium advisories remain on 15.5.28

    m14 = {a["id"] for a in cv.match_advisories({"next": "14.2.23"}, advisories)}
    assert "GHSA-f82v-jwr5-mffw" in m14  # CVE-2025-29927 middleware bypass
    assert "GHSA-2464-fhr4-w9xw" in m14

    # medium/low are opt-in
    med = cv.match_advisories({"next": "15.5.28"}, advisories, severities={"medium", "low"})
    assert med, "15.5.28 still has medium advisories fixed in 15.5.29"
    assert all(a["severity"] in {"medium", "low"} for a in med)


def test_legacy_pages_router_main_chunk_version():
    text = "window.next={version:n.version,get router(){return n.router}};z=\"14.2.23\",G=()=>{}"
    m = cv.NEXT_MAIN_CHUNK_VERSION.search(text)
    assert m and m.group(1) == "14.2.23"


def test_detects_version_from_mock_chunks():
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "tests" / "mock_server.py"), "--mode", "positive", "--port", "18082"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    try:
        report = cv.detect_versions("http://127.0.0.1:18082/", timeout=5)
    finally:
        proc.terminate()
    assert report["versions"]["next"] == "15.5.7", report
    assert report["versions"]["react"] == "19.2.0", report
    matches = cv.match_advisories(report["versions"], cv.load_advisories(ROOT / "data" / "advisories.json"))
    assert matches, "15.5.7 has critical/high Next.js advisories"


def test_cli_outputs_json():
    proc = subprocess.Popen(
        [sys.executable, str(ROOT / "tests" / "mock_server.py"), "--mode", "positive", "--port", "18083"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    try:
        out = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "check_nextjs_version.py"), "--url", "http://127.0.0.1:18083/"],
            capture_output=True, text=True, timeout=30,
        )
    finally:
        proc.terminate()
    assert out.returncode == 0, out.stderr
    data = json.loads(out.stdout)
    assert data["versions"]["next"] == "15.5.7"
    assert data["matches"] and any(m["package"] == "next" for m in data["matches"])
