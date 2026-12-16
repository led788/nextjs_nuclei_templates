#!/usr/bin/env python3
"""Refresh Next.js / React advisory data and regenerate the coverage report.

Sources:
  * GitHub Advisory Database API (GHSA / CVE / CVSS / EPSS / affected ranges)
  * OSV.dev API (cross-check, aliases, additional references)
  * CISA KEV catalog (optional, when reachable)
  * EPSS (values come from GitHub Advisory API, fallback API is optional)

The script is idempotent: existing rows are updated in place. It writes
data/advisories.json and docs/coverage.md. Use --offline to rebuild
docs/coverage.md from the saved JSON without network access.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"
DOCS = ROOT / "docs"
UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36"

PACKAGES = [
    "next",
    "react",
    "react-dom",
    "react-server-dom-webpack",
    "react-server-dom-turbopack",
    "react-server-dom-parcel",
]

GITHUB_API = "https://api.github.com/advisories"
OSV_API = "https://api.osv.dev/v1/query"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}

# Curated coverage map: advisory id/alias -> (template ids, coverage level).
# Coverage levels:
#   external       safe network check that demonstrates the issue
#   intrusive      exploit-style template in templates/intrusive (explicit authorization)
#   version-check  checks a leaked runtime version; confirms range but depends on app/runtime
#   oast           requires an out-of-band callback (interactsh/OAST)
#   partial        detects a related behavior/exposure, not full exploit confirmation
#   not-covered    no reliable external template (app-specific, DoS, cache, rare conditions)
TEMPLATE_COVERAGE: dict[str, tuple[list[str], str]] = {
    "CVE-2025-29927": (["CVE-2025-29927"], "external"),
    "CVE-2025-55182": (["CVE-2025-55182"], "intrusive"),
    "CVE-2025-55184": (["CVE-2025-55184"], "version-check"),
    "CVE-2025-55183": ([], "not-covered"),
    "CVE-2025-67779": (["CVE-2025-55184"], "version-check"),
    "CVE-2026-23864": (["CVE-2025-55184"], "version-check"),
    "CVE-2026-23869": (["CVE-2025-55184"], "version-check"),
    "CVE-2026-23870": (["CVE-2025-55184"], "version-check"),
    "CVE-2026-44907": (["CVE-2025-55184"], "version-check"),
    "CVE-2026-126187": ([], "not-covered"),
    "CVE-2017-16877": (["CVE-2017-16877"], "external"),
    "CVE-2018-6184": (["CVE-2018-6184"], "external"),
    "CVE-2020-5284": (["CVE-2020-5284"], "external"),
    "CVE-2024-34351": (["CVE-2024-34351"], "oast"),
    "CVE-2026-44578": (["CVE-2026-44578"], "external"),
    "CVE-2024-46982": (["nextjs-middleware-cache"], "intrusive"),
    "CVE-2025-49005": (["nextjs-middleware-cache"], "partial"),
    "CVE-2025-49826": (["nextjs-middleware-cache"], "partial"),
    "CVE-2026-94486": (["CVE-2026-94486"], "external"),
}

COVERAGE_HINTS = {
    "external": "safe network check",
    "intrusive": "intrusive template, explicit authorization required",
    "version-check": "runtime version check (patched versions are not always distinguishable)",
    "oast": "requires interactsh/OAST callback",
    "partial": "related behavior only",
    "not-covered": "no reliable remote check; track via package lockfile/SCM",
}


def fetch_json(url: str, *, body: dict | None = None, retries: int = 3, timeout: int = 40):
    last: Exception | None = None
    for attempt in range(retries):
        try:
            headers = {"User-Agent": UA, "Accept": "application/vnd.github+json"}
            data = None
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                headers["Content-Type"] = "application/json"
            request = urllib.request.Request(url, data=data, headers=headers)
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(1 + attempt * 2)
    raise RuntimeError(f"failed to fetch {url}: {last}")


def normalize_severity(value: str | None) -> str:
    value = (value or "").strip().lower()
    if value in ("moderate", "medium"):
        return "medium"
    if value in ("critical", "high", "low"):
        return value
    return "unknown"


def cvss_of(advisory: dict) -> dict:
    severities = advisory.get("cvss_severities") or {}
    for key, version in (("cvss_v4", "4.0"), ("cvss_v3", "3.1")):
        item = severities.get(key) or {}
        score = item.get("score")
        if item.get("vector_string") or (score is not None and score > 0):
            return {"version": version, "score": score, "vector": item.get("vector_string")}
    cvss = advisory.get("cvss") or {}
    score = cvss.get("score")
    if cvss.get("vector_string") or (score is not None and score > 0):
        return {"version": "3.x", "score": score, "vector": cvss.get("vector_string")}
    return {"version": None, "score": None, "vector": None}


def identifiers_of(advisory: dict) -> list[str]:
    ids = {advisory.get("ghsa_id"), advisory.get("cve_id")}
    for item in advisory.get("identifiers") or []:
        ids.add(item.get("value"))
    return sorted(i for i in ids if i)


def base_entry_from_github(advisory: dict) -> dict:
    ghsa = advisory.get("ghsa_id")
    cve = advisory.get("cve_id")
    ranges = []
    packages = set()
    fixed = set()
    for vuln in advisory.get("vulnerabilities") or []:
        pkg = (vuln.get("package") or {}).get("name")
        if pkg:
            packages.add(pkg)
        if vuln.get("first_patched_version"):
            fixed.add(str(vuln["first_patched_version"]))
        ranges.append(
            {
                "package": pkg,
                "vulnerable": vuln.get("vulnerable_version_range"),
                "patched": vuln.get("first_patched_version"),
            }
        )
    epss = advisory.get("epss") or {}
    return {
        "id": ghsa,
        "cve": cve,
        "aliases": identifiers_of(advisory),
        "packages": sorted(packages),
        "published": (advisory.get("published_at") or "")[:10] or None,
        "updated": (advisory.get("updated_at") or "")[:10] or None,
        "summary": advisory.get("summary") or "",
        "description": advisory.get("description") or "",
        "severity": normalize_severity(advisory.get("severity")),
        "cvss": cvss_of(advisory),
        "epss": {"percentage": epss.get("percentage"), "percentile": epss.get("percentile")},
        "cwes": [c.get("cwe_id") for c in advisory.get("cwes") or [] if c.get("cwe_id")],
        "ranges": ranges,
        "fixed": sorted(fixed),
        "references": advisory.get("references") or [],
        "url": advisory.get("html_url") or f"https://github.com/advisories/{ghsa}",
        "sources": ["github"],
        "known_exploited": False,
    }


def fetch_github() -> dict[str, dict]:
    out: dict[str, dict] = {}
    for package in PACKAGES:
        page = 1
        while True:
            url = f"{GITHUB_API}?ecosystem=npm&affects={package}&per_page=100&page={page}"
            print(f"[github] {package} page {page}", file=sys.stderr)
            try:
                batch = fetch_json(url)
            except RuntimeError as exc:
                print(f"[warn] GitHub advisory API failed for {package}: {exc}", file=sys.stderr)
                break
            if not isinstance(batch, list) or not batch:
                break
            for advisory in batch:
                ghsa = advisory.get("ghsa_id")
                if not ghsa:
                    continue
                if ghsa not in out:
                    out[ghsa] = base_entry_from_github(advisory)
                else:
                    cur = out[ghsa]
                    packages = set(cur["packages"])
                    for vuln in advisory.get("vulnerabilities") or []:
                        pkg = (vuln.get("package") or {}).get("name")
                        if pkg:
                            packages.add(pkg)
                        cur["ranges"].append(
                            {
                                "package": pkg,
                                "vulnerable": vuln.get("vulnerable_version_range"),
                                "patched": vuln.get("first_patched_version"),
                            }
                        )
                        if vuln.get("first_patched_version"):
                            cur["fixed"] = sorted(set(cur["fixed"]) | {str(vuln["first_patched_version"])})
                    cur["packages"] = sorted(packages)
                    cur["references"] = sorted(set(cur["references"]) | set(advisory.get("references") or []))
                    if "github" not in cur["sources"]:
                        cur["sources"].append("github")
            if len(batch) < 100:
                break
            page += 1
    return out


def merge_osv(entries: dict[str, dict]) -> None:
    by_id: dict[str, dict] = {}
    by_alias: dict[str, str] = {}
    for key, entry in entries.items():
        by_id[entry["id"]] = entry
        for alias in entry.get("aliases", []):
            by_alias[alias] = key
    for package in PACKAGES:
        print(f"[osv] {package}", file=sys.stderr)
        try:
            data = fetch_json(OSV_API, body={"package": {"name": package, "ecosystem": "npm"}})
        except RuntimeError as exc:
            print(f"[warn] OSV failed for {package}: {exc}", file=sys.stderr)
            continue
        for vuln in data.get("vulns") or []:
            aliases = sorted(set(vuln.get("aliases") or []) | {vuln.get("id")})
            ids = [i for i in aliases if i]
            target = None
            for identifier in ids:
                if identifier in by_id:
                    target = by_id[identifier]
                    break
                if identifier in by_alias:
                    target = by_id.get(by_alias[identifier])
                    break
            if target is None:
                cve = next((a for a in ids if a.startswith("CVE-")), None)
                target = {
                    "id": vuln.get("id"),
                    "cve": cve,
                    "aliases": ids,
                    "packages": [package],
                    "published": (vuln.get("published") or "")[:10] or None,
                    "updated": (vuln.get("modified") or "")[:10] or None,
                    "summary": vuln.get("summary") or "",
                    "description": vuln.get("details") or "",
                    "severity": normalize_severity((vuln.get("database_specific") or {}).get("severity")),
                    "cvss": {"version": None, "score": None, "vector": None},
                    "epss": {"percentage": None, "percentile": None},
                    "cwes": [],
                    "ranges": [],
                    "fixed": [],
                    "references": [r.get("url") for r in vuln.get("references") or [] if r.get("url")],
                    "url": f"https://osv.dev/vulnerability/{vuln.get('id')}",
                    "sources": ["osv"],
                    "known_exploited": False,
                }
                entries[target["id"]] = target
                by_id[target["id"]] = target
                for identifier in ids:
                    by_alias[identifier] = target["id"]
            else:
                if "osv" not in target["sources"]:
                    target["sources"].append("osv")
                target["aliases"] = sorted(set(target.get("aliases", [])) | set(ids))
                if not target.get("description") and vuln.get("details"):
                    target["description"] = vuln["details"]
                if package not in target["packages"]:
                    target["packages"] = sorted(set(target["packages"]) | {package})
                refs = set(target.get("references") or [])
                refs |= {r.get("url") for r in vuln.get("references") or [] if r.get("url")}
                target["references"] = sorted(refs)
                for affected in vuln.get("affected") or []:
                    for rng in affected.get("ranges") or []:
                        for event in rng.get("events") or []:
                            if event.get("fixed") and str(event["fixed"]) not in target["fixed"]:
                                target["fixed"] = sorted(set(target["fixed"]) | {str(event["fixed"])})


def mark_kev(entries: dict[str, dict]) -> None:
    try:
        kev = fetch_json(KEV_URL, retries=1, timeout=30)
    except RuntimeError as exc:
        print(f"[warn] CISA KEV not refreshed: {exc}", file=sys.stderr)
        return
    kev_cves = {v.get("cveID") for v in kev.get("vulnerabilities") or [] if v.get("cveID")}
    for entry in entries.values():
        cves = {entry.get("cve")} | {a for a in entry.get("aliases", []) if a.startswith("CVE-")}
        if cves & kev_cves:
            entry["known_exploited"] = True
            if "cisa-kev" not in entry["sources"]:
                entry["sources"].append("cisa-kev")


def coverage_for(entry: dict) -> tuple[list[str], str]:
    for identifier in [entry.get("cve"), entry.get("id"), *entry.get("aliases", [])]:
        if identifier and identifier in TEMPLATE_COVERAGE:
            return TEMPLATE_COVERAGE[identifier]
    # All Next.js advisories include semver ranges; the runtime version check
    # (scripts/check_nextjs_version.py) verifies them against the detected version.
    if "next" in (entry.get("packages") or []) and entry.get("ranges"):
        return ["nextjs-version-advisory"], "version-advisory"
    return [], "not-covered"


def write_coverage(advisories: list[dict]) -> None:
    docs = [
        "# Coverage: Next.js / React advisories vs Nuclei templates",
        "",
        "Generated by `scripts/update_advisories.py` from `data/advisories.json`.",
        "",
        "Legend: **external** — safe network check; **intrusive** — exploit-style template in",
        "`templates/intrusive` (explicit authorization required); **version-check** — template",
        "checks a leaked runtime version and range; **version-advisory** — `scripts/check_nextjs_version.py`",
        "detects the runtime Next.js version from JS chunks and matches OSV/GitHub advisory ranges;",
        "**oast** — requires an interactsh/OAST callback; **partial** — detects a related behavior only;",
        "**not-covered** — no reliable remote check (app-specific, package-only or rare conditions),",
        "track via lockfile/SBOM.",
        "",
    ]
    by_sev: dict[str, int] = {}
    by_cov: dict[str, int] = {}
    for item in advisories:
        by_sev[item["severity"]] = by_sev.get(item["severity"], 0) + 1
        templates, level = coverage_for(item)
        by_cov[level] = by_cov.get(level, 0) + 1
    docs += [
        f"Total advisories: **{len(advisories)}** "
        f"({', '.join(f'{k}: {v}' for k, v in sorted(by_sev.items(), key=lambda x: -SEVERITY_ORDER.get(x[0], 0)))})",
        "",
        "Coverage: " + ", ".join(f"**{k}** {v}" for k, v in sorted(by_cov.items())),
        "",
        "## Advisories",
        "",
        "| Advisory | CVE / aliases | Packages | Published | Severity | CVSS | EPSS | KEV | Fixed | Coverage | Templates |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for item in sorted(advisories, key=lambda x: (x.get("published") or "", x["id"])):
        templates, level = coverage_for(item)
        al = ", ".join(a for a in item.get("aliases", []) if a != item["id"])
        cvss = item.get("cvss") or {}
        epss = item.get("epss") or {}
        cvss_text = f"{cvss.get('score')} ({cvss.get('version')})" if cvss.get("score") is not None else "-"
        epss_text = f"{epss.get('percentage')}" if epss.get("percentage") is not None else "-"
        fixed = ", ".join(item.get("fixed") or []) or "-"
        if len(fixed) > 80:
            fixed = fixed[:77] + "…"
        name = f"[{item['id']}]({item.get('url', '')})"
        docs.append(
            "| {id} | {aliases} | {packages} | {published} | {severity} | {cvss} | {epss} | {kev} | {fixed} | {level} | {templates} |".format(
                id=name,
                aliases=al or item.get("cve") or "-",
                packages=", ".join(item.get("packages") or []) or "-",
                published=item.get("published") or "-",
                severity=item.get("severity") or "unknown",
                cvss=cvss_text,
                epss=epss_text,
                kev="yes" if item.get("known_exploited") else "-",
                fixed=fixed,
                level=level,
                templates=", ".join(f"`{t}`" for t in templates) or "-",
            )
        )
    docs.append("")
    (DOCS / "coverage.md").write_text("\n".join(docs), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--offline", action="store_true", help="rebuild coverage from data/advisories.json")
    args = parser.parse_args()
    DATA.mkdir(exist_ok=True)
    DOCS.mkdir(exist_ok=True)
    out_path = DATA / "advisories.json"
    old = json.loads(out_path.read_text(encoding="utf-8")) if out_path.exists() else {}

    if args.offline:
        advisories = old.get("advisories", [])
        if not advisories:
            print("data/advisories.json is empty — run without --offline first", file=sys.stderr)
            return 1
        write_coverage(advisories)
        print(f"[offline] coverage rebuilt for {len(advisories)} advisories")
        return 0

    entries = fetch_github()
    merge_osv(entries)
    mark_kev(entries)
    for entry in entries.values():
        entry["sources"] = sorted(set(entry.get("sources", [])))
    advisories = sorted(entries.values(), key=lambda x: (x.get("published") or "", x["id"]))

    by_sev: dict[str, int] = {}
    by_pkg: dict[str, int] = {}
    for item in advisories:
        by_sev[item["severity"]] = by_sev.get(item["severity"], 0) + 1
        for pkg in item.get("packages", []):
            by_pkg[pkg] = by_pkg.get(pkg, 0) + 1
    payload = {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": {
            "github_advisories": GITHUB_API,
            "osv": OSV_API,
            "cisa_kev": KEV_URL,
            "epss": "values from GitHub Advisory API (percentage/percentile)",
        },
        "packages": PACKAGES,
        "stats": {
            "total": len(advisories),
            "by_severity": dict(sorted(by_sev.items(), key=lambda x: -SEVERITY_ORDER.get(x[0], 0))),
            "by_package": dict(sorted(by_pkg.items(), key=lambda x: -x[1])),
            "known_exploited": sum(1 for a in advisories if a.get("known_exploited")),
        },
        "advisories": advisories,
    }
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    write_coverage(advisories)
    print(f"[advisories] {len(advisories)} advisories -> data/advisories.json, docs/coverage.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
