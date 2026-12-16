#!/usr/bin/env python3
"""Smoke-test curated templates against local positive/negative fixtures."""
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable

# Templates exercised against the mock server (positive must match, negative must not).
# OAST-dependent CVE-2024-34351 is validated with `nuclei -validate` and requires interactsh.
CASES = [
    "templates/nextjs/detect/nextjs-detect.yaml",
    "templates/nextjs/detect/nextjs-app-router-detect.yaml",
    "templates/nextjs/exposure/nextjs-source-map-exposure.yaml",
    "templates/nextjs/exposure/nextjs-config-exposure.yaml",
    "templates/nextjs/exposure/nextjs-env-exposure.yaml",
    "templates/nextjs/exposure/nextjs-public-env-exposure.yaml",
    "templates/nextjs/vuln/CVE-2020-5284.yaml",
    "templates/nextjs/vuln/CVE-2025-29927.yaml",
    "templates/nextjs/vuln/CVE-2026-94486.yaml",
    "templates/react/detect/react-detect.yaml",
    "templates/react/detect/react-server-components-detect.yaml",
    "templates/react/vuln/CVE-2025-55184.yaml",
    "templates/intrusive/CVE-2025-55182.yaml",
    "templates/intrusive/nextjs/nextjs-middleware-cache.yaml",
]


def start(mode, port):
    proc = subprocess.Popen(
        [PY, str(ROOT / "tests/mock_server.py"), "--mode", mode, "--port", str(port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    time.sleep(0.5)
    return proc


def run_nuclei(target, template):
    cmd = [
        "nuclei",
        "-u",
        target,
        "-t",
        str(ROOT / template),
        "-jsonl",
        "-silent",
        "-nc",
        "-timeout",
        "5",
        "-retries",
        "0",
        "-no-interactsh",
    ]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    lines = [line for line in out.stdout.splitlines() if line.strip()]
    return len(lines), out.stderr.strip()


def main():
    pos = start("positive", 18080)
    neg = start("negative", 18081)
    failures = []
    try:
        for template in CASES:
            if not (ROOT / template).exists():
                failures.append((template, "missing"))
                print(f"FAIL {template}: missing")
                continue
            p_count, p_err = run_nuclei("http://127.0.0.1:18080", template)
            n_count, n_err = run_nuclei("http://127.0.0.1:18081", template)
            ok = p_count > 0 and n_count == 0
            print(f"{'OK  ' if ok else 'FAIL'} {template}: positive={p_count} negative={n_count}")
            if not ok:
                failures.append((template, f"positive={p_count} negative={n_count}", p_err, n_err))
    finally:
        pos.terminate()
        neg.terminate()
    if failures:
        print("\nFailures:")
        for item in failures:
            print(item)
        sys.exit(1)
    print(f"\nAll {len(CASES)} template smoke tests passed.")


if __name__ == "__main__":
    main()
