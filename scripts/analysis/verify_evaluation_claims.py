#!/usr/bin/env python3
"""
Comprehensive verification of all numerical claims in 05_evaluation.tex
against evaluation_results.csv.
"""

import pandas as pd
import numpy as np
import re
from pathlib import Path

DATA_DIR = Path.home() / "dev_research/forge-research-data"
CSV_PATH = DATA_DIR / "evaluation_results.csv"

# ─────────────────────────────────────────────
# Load and inspect
# ─────────────────────────────────────────────
df = pd.read_csv(CSV_PATH)
print("=" * 70)
print("COLUMNS:", df.columns.tolist())
print(f"ROWS: {len(df)}")
print("=" * 70)

results = []

def report(claim_id, description, claimed, actual, status, note=""):
    results.append({
        "id": claim_id,
        "description": description,
        "claimed": claimed,
        "actual": actual,
        "status": status,
        "note": note,
    })
    marker = "OK " if status == "VERIFIED" else ("*** " if status == "INACCURATE" else "??? ")
    print(f"{marker}[{claim_id}] {description}")
    print(f"     Claimed: {claimed}  |  Actual: {actual}  |  {status}")
    if note:
        print(f"     Note: {note}")
    print()


# ─────────────────────────────────────────────
# Helper: extract year from cve_id
# ─────────────────────────────────────────────
def extract_year(cve_id):
    m = re.match(r"CVE-(\d{4})-", str(cve_id))
    return int(m.group(1)) if m else None

df["cve_year"] = df["cve_id"].apply(extract_year)

# ─────────────────────────────────────────────
# Helper: map package → framework name
# ─────────────────────────────────────────────
FRAMEWORK_MAP = [
    # Order matters: more specific first
    ("undertow",        "Undertow"),
    ("tomcat",          "Tomcat"),
    ("jetty",           "Jetty"),
    ("struts",          "Struts"),
    ("xstream",         "XStream"),
    ("spring-security", "Spring Security"),
    ("spring-boot",     "Spring Boot"),
    ("spring",          "Spring"),
    ("netty",           "Netty"),
    ("bcprov",          "BouncyCastle"),
    ("bouncycastle",    "BouncyCastle"),
    ("jackson",         "Jackson"),
    ("httpclient",      "HttpClient"),
    ("logback",         "Logback"),
    ("kafka",           "Kafka"),
    ("cxf",             "CXF"),
    ("pdfbox",          "PDFBox"),
    ("xalan",           "Xalan"),
    ("xerces",          "Xerces"),
    ("commons-compress","Commons Compress"),
    ("commons-beanutils","Commons BeanUtils"),
    ("resteasy",        "RESTEasy"),
    ("axis",            "Axis"),
    ("dom4j",           "dom4j"),
    ("hibernate",       "Hibernate"),
]

SPRING_GROUP = {"Spring Security", "Spring Boot", "Spring"}

def extract_framework(pkg):
    pkg_lower = str(pkg).lower()
    for key, name in FRAMEWORK_MAP:
        if key in pkg_lower:
            return name
    return "Other"

df["framework"] = df["package"].apply(extract_framework)

# Consolidate Spring variants
df["framework_grouped"] = df["framework"].apply(
    lambda f: "Spring" if f in SPRING_GROUP else f
)

# ─────────────────────────────────────────────
# 1. Total CVEs
# ─────────────────────────────────────────────
total = len(df)
report(1, "Total CVEs tested", "90", total,
       "VERIFIED" if total == 90 else "INACCURATE")

# ─────────────────────────────────────────────
# 2. Unique packages
# ─────────────────────────────────────────────
unique_pkgs = df["package"].nunique()
report(2, "32+ Java packages", "32+", unique_pkgs,
       "VERIFIED" if unique_pkgs >= 32 else "INACCURATE",
       f"Unique package values: {unique_pkgs}")

# ─────────────────────────────────────────────
# 3. 54% from 2023-2025
# ─────────────────────────────────────────────
recent = df[df["cve_year"].between(2023, 2025)]
pct_recent = len(recent) / total * 100
report(3, "54% from 2023-2025", "54%", f"{pct_recent:.1f}% ({len(recent)}/{total})",
       "VERIFIED" if abs(pct_recent - 54.0) < 1.0 else "INACCURATE",
       f"Year distribution:\n{df['cve_year'].value_counts().sort_index().to_string()}")

# ─────────────────────────────────────────────
# 4. 17 vulnerability types
# ─────────────────────────────────────────────
# Normalize: strip whitespace
df["vuln_type_norm"] = df["vulnerability_type"].str.strip()
unique_vuln_types = df["vuln_type_norm"].nunique()
report(4, "17 vulnerability types", "17", unique_vuln_types,
       "VERIFIED" if unique_vuln_types == 17 else "INACCURATE",
       f"Types:\n{df['vuln_type_norm'].value_counts().to_string()}")

# ─────────────────────────────────────────────
# 5. Severity (15 CRITICAL, 48 HIGH, 22 MEDIUM, 5 LOW)
# ─────────────────────────────────────────────
has_severity = "severity" in df.columns
if has_severity:
    sev_counts = df["severity"].value_counts()
    report(5, "Severity breakdown 15 CRITICAL, 48 HIGH, 22 MEDIUM, 5 LOW",
           "15/48/22/5", str(sev_counts.to_dict()),
           "VERIFIED" if (sev_counts.get("CRITICAL",0)==15 and sev_counts.get("HIGH",0)==48) else "INACCURATE")
else:
    report(5, "Severity breakdown (15 CRITICAL, 48 HIGH, 22 MEDIUM, 5 LOW)",
           "15/48/22/5", "N/A", "UNVERIFIABLE",
           "No 'severity' column in CSV. Cannot verify from data alone.")

# ─────────────────────────────────────────────
# 6. 61% (55/90) vuln_func_verified
# ─────────────────────────────────────────────
yes_count = (df["vuln_func_verified"].astype(str).str.strip().str.lower() == "yes").sum()
pct_yes = yes_count / total * 100
report(6, "61% (55/90) have security-researcher-verified fix commits",
       "55 (61.1%)", f"{yes_count} ({pct_yes:.1f}%)",
       "VERIFIED" if yes_count == 55 else "INACCURATE")

# ─────────────────────────────────────────────
# 7. Remaining 35 CVEs without verified commits
# ─────────────────────────────────────────────
no_count = total - yes_count
report(7, "Remaining 35 CVEs without verified fix commits", "35", no_count,
       "VERIFIED" if no_count == 35 else "INACCURATE")

# ─────────────────────────────────────────────
# Table 1 - Framework distribution
# ─────────────────────────────────────────────
fw_counts = df["framework_grouped"].value_counts()
print("Framework distribution (grouped):")
print(fw_counts.to_string())
print()

TABLE1 = [
    (8,  "Spring Framework", 15),
    (9,  "Undertow",         11),
    (10, "Tomcat",           11),
    (11, "XStream",          6),
    (12, "Struts",           6),
    (13, "Jetty",            4),
]

for claim_id, fw, claimed_count in TABLE1:
    actual_count = fw_counts.get(fw, 0)
    report(claim_id, f"Table 1: {fw} CVEs", str(claimed_count), actual_count,
           "VERIFIED" if actual_count == claimed_count else "INACCURATE")

# 14. Others (26 packages): 37 CVEs
major_frameworks = {"Spring", "Undertow", "Tomcat", "XStream", "Struts", "Jetty"}
others_df = df[~df["framework_grouped"].isin(major_frameworks)]
others_count = len(others_df)
others_pkg_count = others_df["package"].nunique()
report(14, "Others (26 packages): 37 CVEs", "37 CVEs, 26 packages",
       f"{others_count} CVEs, {others_pkg_count} packages",
       "VERIFIED" if others_count == 37 else "INACCURATE",
       f"Other frameworks: {others_df['framework_grouped'].value_counts().to_string()}")

# ─────────────────────────────────────────────
# Overall Results
# ─────────────────────────────────────────────
exploitable = (df["score"] >= 0.9).sum()
partially   = ((df["score"] >= 0.7) & (df["score"] < 0.9)).sum()
total_success = (df["score"] >= 0.7).sum()

pct_exploitable = exploitable / total * 100
pct_partially   = partially / total * 100
pct_success     = total_success / total * 100

report(15, "Exploitable: 68 (75.6%) — score >= 0.9", "68 (75.6%)",
       f"{exploitable} ({pct_exploitable:.1f}%)",
       "VERIFIED" if exploitable == 68 else "INACCURATE")

report(16, "Partially Exploitable: 12 (13.3%) — 0.7 <= score < 0.9", "12 (13.3%)",
       f"{partially} ({pct_partially:.1f}%)",
       "VERIFIED" if partially == 12 else "INACCURATE")

report(17, "Total Success: 80 (88.9%) — score >= 0.7", "80 (88.9%)",
       f"{total_success} ({pct_success:.1f}%)",
       "VERIFIED" if total_success == 80 else "INACCURATE")

# ─────────────────────────────────────────────
# 18. Average Cost
# ─────────────────────────────────────────────
report(18, "Average Cost: $0.22 per CVE", "$0.22", "N/A", "UNVERIFIABLE",
       "No cost column in CSV. Cost derived from Azure OpenAI usage metrics externally.")

# ─────────────────────────────────────────────
# 19. Average Time: 14.1 min
# ─────────────────────────────────────────────
avg_time = df["test_duration_min"].mean()
report(19, "Average Time: 14.1 min", "14.1 min", f"{avg_time:.2f} min",
       "VERIFIED" if abs(avg_time - 14.1) < 0.15 else "INACCURATE",
       f"Median: {df['test_duration_min'].median():.1f} min, "
       f"Min: {df['test_duration_min'].min()}, Max: {df['test_duration_min'].max()}")

# ─────────────────────────────────────────────
# 20. Build Success: 88/90 (97.8%)
# ─────────────────────────────────────────────
# Infer: build failures = score 0.0 or validation_result indicating no build
not_built = (df["score"] == 0.0).sum()
built = total - not_built
pct_built = built / total * 100
report(20, "Build Success: 88/90 (97.8%)", "88 (97.8%)",
       f"{built} ({pct_built:.1f}%) — inferred from score > 0",
       "VERIFIED" if built == 88 else "INACCURATE",
       f"Rows with score==0.0: {not_built}. "
       f"validation_result value_counts:\n{df['validation_result'].value_counts().to_string()}")

# ─────────────────────────────────────────────
# 21. Error Recovery: 19/20 (95%)
# ─────────────────────────────────────────────
report(21, "Error Recovery: 19/20 (95.0%)", "19/20 (95.0%)", "N/A", "UNVERIFIABLE",
       "Error recovery data not in CSV. Would need ReAct agent logs.")

# ─────────────────────────────────────────────
# 22. 92% cost reduction vs CVE-GENIE
# ─────────────────────────────────────────────
cost_forge = 0.22
cost_genie = 2.77
reduction = (cost_genie - cost_forge) / cost_genie * 100
report(22, "92% cost reduction vs CVE-GENIE $2.77", "92%", f"{reduction:.1f}%",
       "VERIFIED" if abs(reduction - 92.0) < 0.5 else "INACCURATE",
       f"(2.77-0.22)/2.77 = {reduction:.4f}")

# ─────────────────────────────────────────────
# 23. Templates reduce LLM calls 15-25 → 4-7
# ─────────────────────────────────────────────
report(23, "Templates reduce LLM calls from 15-25 to 4-7", "15-25 → 4-7", "N/A",
       "UNVERIFIABLE", "Architecture claim, not measurable from CSV.")

# ─────────────────────────────────────────────
# 24. 22% faster than CVE-GENIE 18 min
# ─────────────────────────────────────────────
time_forge = 14.1
time_genie = 18.0
speedup = (time_genie - time_forge) / time_genie * 100
report(24, "22% faster than CVE-GENIE ~18 min", "22%", f"{speedup:.1f}%",
       "VERIFIED" if abs(speedup - 22.0) < 0.5 else "INACCURATE",
       f"(18-14.1)/18 = {speedup:.4f}")

# ─────────────────────────────────────────────
# 25. Time distribution: blueprint 2-4, build 5-8, exploit/val 2-3
# ─────────────────────────────────────────────
report(25, "Time distribution by phase (blueprint 2-4, build 5-8, exploit/val 2-3)",
       "2-4, 5-8, 2-3 min", "N/A", "UNVERIFIABLE",
       "Phase-level timing not in CSV (single total duration only).")

# ─────────────────────────────────────────────
# Framework Success Rates
# ─────────────────────────────────────────────
print("=" * 70)
print("FRAMEWORK SUCCESS RATES (detailed):")
print("=" * 70)
fw_success = df.groupby("framework_grouped").agg(
    count=("score", "count"),
    success=("score", lambda x: (x >= 0.7).sum()),
).assign(rate=lambda d: d["success"] / d["count"] * 100)
fw_success = fw_success.sort_values("count", ascending=False)
print(fw_success.to_string())
print()

# 26. Ten frameworks achieve 100%
pct_100_frameworks = (fw_success["rate"] == 100.0)
count_100 = pct_100_frameworks.sum()
frameworks_100 = fw_success[pct_100_frameworks].index.tolist()
report(26, "Ten frameworks achieve 100% success", "10",
       f"{count_100} ({frameworks_100})",
       "VERIFIED" if count_100 == 10 else "INACCURATE")

# 27. XStream (6/6), Jetty (4/4), Netty (3/3), BouncyCastle (3/3), Jackson (3/3)
specific_fws = [
    ("XStream", 6, 6),
    ("Jetty", 4, 4),
    ("Netty", 3, 3),
    ("BouncyCastle", 3, 3),
    ("Jackson", 3, 3),
]
for fw, claimed_success, claimed_total in specific_fws:
    row = fw_success.loc[fw] if fw in fw_success.index else None
    if row is None:
        report(27, f"{fw} {claimed_success}/{claimed_total}", f"{claimed_success}/{claimed_total}",
               "NOT FOUND", "INACCURATE")
    else:
        actual = f"{int(row['success'])}/{int(row['count'])}"
        claimed = f"{claimed_success}/{claimed_total}"
        ok = (row["success"] == claimed_success and row["count"] == claimed_total)
        report(27, f"{fw}: {claimed_success}/{claimed_total} (100%)", claimed, actual,
               "VERIFIED" if ok else "INACCURATE")

# 28. Five with 2 CVEs each achieving 100%
fws_with_2 = fw_success[(fw_success["count"] == 2) & (fw_success["rate"] == 100.0)]
report(28, "Five frameworks with 2 CVEs each at 100%", "5",
       f"{len(fws_with_2)} ({fws_with_2.index.tolist()})",
       "VERIFIED" if len(fws_with_2) == 5 else "INACCURATE")

# 29. Spring 86.7%, Struts 83.3%, Undertow 81.8%, Tomcat 81.8%
fw_claimed = [
    ("Spring",    86.7),
    ("Struts",    83.3),
    ("Undertow",  81.8),
    ("Tomcat",    81.8),
]
for fw, claimed_rate in fw_claimed:
    if fw in fw_success.index:
        actual_rate = fw_success.loc[fw, "rate"]
        actual_counts = f"{int(fw_success.loc[fw, 'success'])}/{int(fw_success.loc[fw, 'count'])}"
        ok = abs(actual_rate - claimed_rate) < 0.5
        report(29, f"{fw}: {claimed_rate}%", f"{claimed_rate}%",
               f"{actual_rate:.1f}% ({actual_counts})",
               "VERIFIED" if ok else "INACCURATE")
    else:
        report(29, f"{fw}: {claimed_rate}%", f"{claimed_rate}%", "NOT FOUND", "INACCURATE")

# 30. Kafka 50%, CXF 50%
for fw, claimed_rate in [("Kafka", 50.0), ("CXF", 50.0)]:
    if fw in fw_success.index:
        actual_rate = fw_success.loc[fw, "rate"]
        actual_counts = f"{int(fw_success.loc[fw, 'success'])}/{int(fw_success.loc[fw, 'count'])}"
        ok = abs(actual_rate - claimed_rate) < 1.0
        report(30, f"{fw}: {claimed_rate}%", f"{claimed_rate}%",
               f"{actual_rate:.1f}% ({actual_counts})",
               "VERIFIED" if ok else "INACCURATE")
    else:
        report(30, f"{fw}: {claimed_rate}%", f"{claimed_rate}%", "NOT FOUND", "INACCURATE")

# ─────────────────────────────────────────────
# Vulnerability Type Analysis
# ─────────────────────────────────────────────
print("=" * 70)
print("VULNERABILITY TYPE SUCCESS RATES (detailed):")
print("=" * 70)

# Normalize types with broader grouping for the paper categories
def normalize_vuln_type(vt):
    vt = str(vt).strip().lower()
    if "deserializ" in vt:
        return "Deserialization"
    if "race condition" in vt or "toctou" in vt:
        return "Race Condition"
    if "path traversal" in vt or "directory traversal" in vt:
        return "Path Traversal"
    if "request smuggl" in vt or "http smuggl" in vt:
        return "HTTP Smuggling"
    if "denial of service" in vt or "dos" in vt or "resource exhaust" in vt or "infinite loop" in vt or "memory leak" in vt or "thread exhaust" in vt or "buffer" in vt and "leak" in vt:
        return "DoS"
    if "ssrf" in vt or "server-side request forgery" in vt:
        return "SSRF"
    if "remote code execution" in vt or "rce" in vt or "command inject" in vt:
        return "RCE"
    if "xxe" in vt or "xml external entity" in vt:
        return "XXE"
    if "ssl" in vt or "tls" in vt or "hostname" in vt or "certif" in vt:
        return "SSL/TLS Bypass"
    if "xss" in vt or "cross-site scripting" in vt:
        return "XSS"
    if "auth" in vt and ("bypass" in vt or "bypass" in vt):
        return "Auth Bypass"
    if "header inject" in vt or "response splitting" in vt or "crlf" in vt:
        return "Header Injection"
    if "information disclosure" in vt or "info disclos" in vt:
        return "Info Disclosure"
    if "expression language" in vt or " el injection" in vt:
        return "EL Injection"
    if "cryptograph" in vt or "cipher" in vt or "aes" in vt or "side-channel" in vt:
        return "Cryptographic Flaw"
    if "xml inject" in vt:
        return "XML Injection"
    if "security constraint" in vt or "access control" in vt or "bypass" in vt:
        return "Security Bypass"
    return vt.title()

df["vuln_type_paper"] = df["vuln_type_norm"].apply(normalize_vuln_type)

vt_success = df.groupby("vuln_type_paper").agg(
    count=("score", "count"),
    success=("score", lambda x: (x >= 0.7).sum()),
).assign(rate=lambda d: d["success"] / d["count"] * 100)
vt_success = vt_success.sort_values("count", ascending=False)
print(vt_success.to_string())
print()

# Also show raw types to understand what's happening with SSRF
print("Raw vulnerability types containing 'ssrf' or 'server-side request':")
ssrf_mask = df["vuln_type_norm"].str.lower().str.contains("ssrf|server.side request forgery", na=False)
print(df[ssrf_mask][["cve_id", "package", "vuln_type_norm", "score"]].to_string())
print()

# 31. Twelve types achieve 100%
count_100_types = (vt_success["rate"] == 100.0).sum()
types_100 = vt_success[vt_success["rate"] == 100.0].index.tolist()
report(31, "Twelve vulnerability types achieve 100%", "12",
       f"{count_100_types} ({types_100})",
       "VERIFIED" if count_100_types == 12 else "INACCURATE")

# 32. Deserialization 10/10, race conditions 6/6, path traversal 4/4, HTTP smuggling 3/3
specific_types = [
    ("Deserialization", 10, 10),
    ("Race Condition",   6,  6),
    ("Path Traversal",   4,  4),
    ("HTTP Smuggling",   3,  3),
]
for vt, claimed_s, claimed_t in specific_types:
    if vt in vt_success.index:
        row = vt_success.loc[vt]
        actual = f"{int(row['success'])}/{int(row['count'])}"
        claimed = f"{claimed_s}/{claimed_t}"
        ok = (row["success"] == claimed_s and row["count"] == claimed_t)
        report(32, f"{vt}: {claimed_s}/{claimed_t} (100%)", claimed, actual,
               "VERIFIED" if ok else "INACCURATE")
    else:
        report(32, f"{vt}: claimed {claimed_s}/{claimed_t}", f"{claimed_s}/{claimed_t}",
               "NOT FOUND in normalized types", "INACCURATE",
               f"Available types: {list(vt_success.index)}")

# 33. DoS 86.7% (26/30)
if "DoS" in vt_success.index:
    dos_row = vt_success.loc["DoS"]
    dos_str = f"{int(dos_row['success'])}/{int(dos_row['count'])} ({dos_row['rate']:.1f}%)"
    ok = (dos_row["success"] == 26 and dos_row["count"] == 30)
    report(33, "DoS: 86.7% (26/30)", "86.7% (26/30)", dos_str,
           "VERIFIED" if ok else "INACCURATE")
else:
    report(33, "DoS: 86.7% (26/30)", "86.7% (26/30)", "DoS category not found", "INACCURATE",
           f"Available types: {list(vt_success.index)}")

# 34. SSRF — KNOWN WRONG. Verify actual.
if "SSRF" in vt_success.index:
    ssrf_row = vt_success.loc["SSRF"]
    ssrf_str = f"{int(ssrf_row['success'])}/{int(ssrf_row['count'])} ({ssrf_row['rate']:.1f}%)"
    report(34, "CRITICAL: SSRF (0/2) — KNOWN WRONG in paper", "0/2 (0%)", ssrf_str,
           "INACCURATE" if ssrf_row["success"] != 0 or ssrf_row["count"] != 2 else "VERIFIED",
           "Paper states 0/2 but this is suspected wrong. Show correct values.")
else:
    # Check raw
    ssrf_raw = df[ssrf_mask]
    if len(ssrf_raw) > 0:
        ssrf_success_actual = (ssrf_raw["score"] >= 0.7).sum()
        report(34, "CRITICAL: SSRF (0/2) — KNOWN WRONG in paper", "0/2 (0%)",
               f"{ssrf_success_actual}/{len(ssrf_raw)} from raw type matching",
               "INACCURATE",
               f"SSRF CVEs:\n{ssrf_raw[['cve_id','vuln_type_norm','score']].to_string()}")
    else:
        report(34, "CRITICAL: SSRF (0/2) — KNOWN WRONG in paper", "0/2 (0%)",
               "SSRF category not found in normalized types", "UNVERIFIABLE")

# ─────────────────────────────────────────────
# Ablation — GitHub Context
# ─────────────────────────────────────────────
verified_yes = df[df["vuln_func_verified"].astype(str).str.strip().str.lower() == "yes"]
verified_no  = df[~(df["vuln_func_verified"].astype(str).str.strip().str.lower() == "yes")]

yes_rate = (verified_yes["score"] >= 0.7).mean() * 100
no_rate  = (verified_no["score"] >= 0.7).mean() * 100
gap      = yes_rate - no_rate

# 35. 55 CVEs with verified → 100%
report(35, "55 CVEs with verified fix commits: 100% success", "100%",
       f"{yes_rate:.1f}% ({int((verified_yes['score']>=0.7).sum())}/{len(verified_yes)})",
       "VERIFIED" if yes_rate == 100.0 and len(verified_yes) == 55 else "INACCURATE")

# 36. 71.4% for remaining 35
report(36, "71.4% for remaining 35 CVEs", "71.4%",
       f"{no_rate:.1f}% ({int((verified_no['score']>=0.7).sum())}/{len(verified_no)})",
       "VERIFIED" if abs(no_rate - 71.4) < 0.5 else "INACCURATE")

# 37. 28.6pp gap
report(37, "28.6pp gap between verified and unverified", "28.6pp",
       f"{gap:.1f}pp",
       "VERIFIED" if abs(gap - 28.6) < 0.5 else "INACCURATE")

# 38. Error Recovery: 20 errors across 16 CVEs
report(38, "20 build or runtime errors across 16 CVEs", "20 errors, 16 CVEs",
       "N/A", "UNVERIFIABLE", "Error recovery data not in CSV.")

# 39. 19/20 (95%) resolved
report(39, "19/20 (95%) errors resolved", "95%", "N/A", "UNVERIFIABLE",
       "Error recovery data not in CSV.")

# 40. API incompatibilities 6/6, compilation 8/8, runtime 4/4
report(40, "Error breakdown: API incompatibilities 6/6, compilation 8/8, runtime 4/4",
       "6/6, 8/8, 4/4", "N/A", "UNVERIFIABLE",
       "Detailed error-type breakdown not in CSV.")

# 41. Without recovery, ~72% success (~17pp contribution)
report(41, "Without recovery, success ~72% (recovery contributes ~17pp)", "~72%", "N/A",
       "UNVERIFIABLE", "Counterfactual estimate, not directly in data.")

# ─────────────────────────────────────────────
# 42. 37.9pp higher than CVE-GENIE
# ─────────────────────────────────────────────
diff = 88.9 - 51.0
report(42, "37.9pp higher success than CVE-GENIE (88.9% vs 51%)", "37.9pp",
       f"{diff:.1f}pp",
       "VERIFIED" if abs(diff - 37.9) < 0.1 else "INACCURATE")

# ─────────────────────────────────────────────
# SUMMARY TABLE
# ─────────────────────────────────────────────
print()
print("=" * 70)
print("VERIFICATION SUMMARY")
print("=" * 70)

verified_count = sum(1 for r in results if r["status"] == "VERIFIED")
inaccurate_count = sum(1 for r in results if r["status"] == "INACCURATE")
unverifiable_count = sum(1 for r in results if r["status"] == "UNVERIFIABLE")

print(f"VERIFIED:     {verified_count}")
print(f"INACCURATE:   {inaccurate_count}")
print(f"UNVERIFIABLE: {unverifiable_count}")
print(f"TOTAL:        {len(results)}")
print()

print("INACCURATE CLAIMS:")
for r in results:
    if r["status"] == "INACCURATE":
        print(f"  [{r['id']}] {r['description']}")
        print(f"       Claimed: {r['claimed']}")
        print(f"       Actual:  {r['actual']}")
        if r['note']:
            print(f"       Note: {r['note'][:200]}")
        print()

print("UNVERIFIABLE CLAIMS:")
for r in results:
    if r["status"] == "UNVERIFIABLE":
        print(f"  [{r['id']}] {r['description']} — {r['note'][:120]}")
print()
