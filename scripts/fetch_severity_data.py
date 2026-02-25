#!/usr/bin/env python3
"""Fetch CVSS severity data for CVEs in evaluation_results.csv.

Sources (in order of preference):
  1. NVD API  — returns score + severity directly; retries on 429
  2. OSV API  — returns CVSS vector; score computed locally
  3. GHSA via OSV — fallback using GHSA ID from CSV row

Adds `cvss_score` and `severity` columns to the CSV.

Usage:
  uv run python scripts/fetch_severity_data.py [--dry-run] [--force]
"""

import argparse
import csv
import math
import os
import sys
import time
from collections import Counter

import requests

CSV_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "evaluation_results.csv",
)
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={}"
OSV_URL = "https://api.osv.dev/v1/vulns/{}"

NVD_DELAY = 0.7       # seconds between NVD requests (50 req/30s limit without API key)
OSV_DELAY = 0.5       # seconds between OSV requests
NVD_RETRY_DELAY = 8.0 # wait after 429 before retrying NVD
TIMEOUT = 20

# GitHub Advisory database uses "MODERATE"; normalise to standard CVSS label
_SEVERITY_ALIASES = {"MODERATE": "MEDIUM"}

# ---------------------------------------------------------------------------
# CVSS v3 vector score parser
# https://www.first.org/cvss/v3.1/specification-document Section 7
# ---------------------------------------------------------------------------

_AV  = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC  = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}  # Scope: Unchanged
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}  # Scope: Changed
_UI  = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}


def parse_cvss3_vector(vector: str) -> float | None:
    try:
        parts = vector.split("/")
        m = {k: v for part in parts[1:] if ":" in part for k, v in [part.split(":", 1)]}
        scope_changed = m["S"] == "C"
        pr_map = _PR_C if scope_changed else _PR_U
        esc = 8.22 * _AV[m["AV"]] * _AC[m["AC"]] * pr_map[m["PR"]] * _UI[m["UI"]]
        iss = 1.0 - (1.0 - _CIA[m["C"]]) * (1.0 - _CIA[m["I"]]) * (1.0 - _CIA[m["A"]])
        if scope_changed:
            isc = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
            base = min(1.08 * (max(isc, 0) + esc), 10.0)
        else:
            isc = 6.42 * iss
            base = min(max(isc, 0) + esc, 10.0)
        return math.ceil(base * 10) / 10 if isc > 0 else 0.0
    except (KeyError, ValueError):
        return None


def score_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def normalise_severity(raw: str) -> str:
    upper = raw.upper()
    return _SEVERITY_ALIASES.get(upper, upper)


# ---------------------------------------------------------------------------
# API helpers
# ---------------------------------------------------------------------------


def _get(url: str, retry_on_429: bool = False) -> dict | None:
    headers = {"User-Agent": "forge-research/1.0", "Accept": "application/json"}
    try:
        resp = requests.get(url, headers=headers, timeout=TIMEOUT)
        if resp.status_code == 404:
            return None
        if resp.status_code == 429:
            if retry_on_429:
                print(f"    429 rate limit, waiting {NVD_RETRY_DELAY}s ...", end=" ", flush=True)
                time.sleep(NVD_RETRY_DELAY)
                resp = requests.get(url, headers=headers, timeout=TIMEOUT)
            if resp.status_code != 200:
                print(f"    HTTP {resp.status_code}: {url}", file=sys.stderr)
                return None
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException as e:
        print(f"    Error fetching {url}: {e}", file=sys.stderr)
        return None


def from_nvd(cve_id: str) -> tuple[float | None, str | None]:
    data = _get(NVD_URL.format(cve_id), retry_on_429=True)
    time.sleep(NVD_DELAY)
    if not data or data.get("totalResults", 0) == 0:
        return None, None
    metrics = data["vulnerabilities"][0]["cve"].get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30"):
        if key in metrics:
            d = metrics[key][0]["cvssData"]
            score = float(d["baseScore"])
            return score, (d.get("baseSeverity") or score_to_severity(score)).upper()
    if "cvssMetricV2" in metrics:
        score = float(metrics["cvssMetricV2"][0]["cvssData"]["baseScore"])
        return score, score_to_severity(score)
    return None, None


def from_osv(id_: str) -> tuple[float | None, str | None]:
    data = _get(OSV_URL.format(id_))
    time.sleep(OSV_DELAY)
    if not data:
        return None, None
    for entry in data.get("severity", []):
        if "CVSS_V3" in entry.get("type", ""):
            score = parse_cvss3_vector(entry.get("score", ""))
            if score is not None:
                return score, score_to_severity(score)
    # Categorical fallback from GitHub Advisory database_specific
    db_severity = data.get("database_specific", {}).get("severity")
    return None, normalise_severity(db_severity) if db_severity else None


def fetch_severity(cve_id: str, ghsa_id: str) -> tuple[float | None, str | None, str]:
    score, severity = from_nvd(cve_id)
    if severity:
        return score, severity, "NVD"
    score, severity = from_osv(cve_id)
    if severity:
        return score, severity, "OSV"
    if ghsa_id:
        score, severity = from_osv(ghsa_id)
        if severity:
            return score, severity, "GHSA"
    return None, None, "NOT_FOUND"


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def run(dry_run: bool, force: bool) -> None:
    if not os.path.isfile(CSV_PATH):
        sys.exit(f"ERROR: CSV not found at {CSV_PATH}")

    with open(CSV_PATH, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        rows = list(reader)

    for col in ("cvss_score", "severity"):
        if col not in fieldnames:
            fieldnames.append(col)

    print(f"Loaded {len(rows)} CVEs | mode={'DRY RUN' if dry_run else 'LIVE'} | force={force}")
    print("-" * 60)

    updated = skipped = not_found = 0

    for idx, row in enumerate(rows, 1):
        cve_id = row.get("cve_id", "").strip()
        ghsa_id = row.get("ghsa_id", "").strip()

        if not cve_id:
            print(f"[{idx:3d}] SKIP  — no CVE ID")
            skipped += 1
            continue

        if row.get("severity") and row.get("cvss_score") and not force:
            print(f"[{idx:3d}] SKIP  {cve_id} — severity={row['severity']} score={row['cvss_score']}")
            skipped += 1
            continue

        print(f"[{idx:3d}] FETCH {cve_id} ...", end=" ", flush=True)
        score, severity, source = fetch_severity(cve_id, ghsa_id)

        if severity is None:
            print("NOT FOUND")
            not_found += 1
        else:
            score_str = f"{score:.1f}" if score is not None else ""
            print(f"severity={severity}  score={score_str}  [{source}]")
            if not dry_run:
                row["severity"] = severity
                row["cvss_score"] = score_str
                updated += 1
            else:
                print(f"       [DRY RUN] would set severity={severity}, cvss_score={score_str}")

    print("-" * 60)
    print(f"Updated: {updated}  Skipped: {skipped}  Not found: {not_found}")

    if dry_run:
        print("[DRY RUN] No changes written.")
        return

    with open(CSV_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        for row in rows:
            row.setdefault("cvss_score", "")
            row.setdefault("severity", "")
            writer.writerow(row)

    print(f"\nSaved: {CSV_PATH}")
    print("\nSeverity distribution:")
    counts = Counter(r.get("severity", "") for r in rows)
    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", ""):
        if counts[level]:
            print(f"  {level or '(empty)':10s}: {counts[level]}")

    print("\nSanity check (expected ~15C / 48H / 22M / 5L):")
    for level, exp in (("CRITICAL", 15), ("HIGH", 48), ("MEDIUM", 22), ("LOW", 5)):
        actual = counts.get(level, 0)
        diff = actual - exp
        flag = "  <-- LARGE DEVIATION" if abs(diff) > 5 else ""
        print(f"  {level:10s}: got {actual:3d}, expected ~{exp:3d} (diff {diff:+d}){flag}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Fetch CVSS severity data for evaluation_results.csv")
    parser.add_argument("--dry-run", action="store_true", help="Print without modifying CSV")
    parser.add_argument("--force", action="store_true", help="Re-fetch even if data exists")
    args = parser.parse_args()
    run(dry_run=args.dry_run, force=args.force)
