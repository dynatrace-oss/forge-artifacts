#!/usr/bin/env python3
"""
Deep-dive investigation of the INACCURATE claims to understand root causes
and determine correct values for paper corrections.
"""
import pandas as pd
import numpy as np
import re
from pathlib import Path

DATA_DIR = Path.home() / "dev_research/forge-research-data"
df = pd.read_csv(DATA_DIR / "evaluation_results.csv")

def extract_year(cve_id):
    m = re.match(r"CVE-(\d{4})-", str(cve_id))
    return int(m.group(1)) if m else None

df["cve_year"] = df["cve_id"].apply(extract_year)

# ── ISSUE 8: Spring mapping returning 17 not 15 ────────────────────────────
print("=" * 70)
print("ISSUE: SPRING FRAMEWORK — all Spring-related packages")
print("=" * 70)
spring_mask = df["package"].str.lower().str.contains("spring", na=False)
spring_df = df[spring_mask][["cve_id", "package", "score"]].sort_values("package")
print(spring_df.to_string())
print(f"\nTotal Spring-related rows: {len(spring_df)}")

# Group further
df["pkg_lower"] = df["package"].str.lower()
def classify_spring(pkg):
    pkg = str(pkg).lower()
    if "spring-security" in pkg or "spring.security" in pkg:
        return "Spring Security"
    if "spring-boot" in pkg or "spring.boot" in pkg:
        return "Spring Boot"
    if "spring" in pkg:
        return "Spring Framework"
    return "Other"

spring_df2 = df[spring_mask].copy()
spring_df2["spring_subtype"] = spring_df2["package"].apply(classify_spring)
print()
print("Spring subtype counts:")
print(spring_df2["spring_subtype"].value_counts().to_string())
print()
for subtype, sub_df in spring_df2.groupby("spring_subtype"):
    print(f"  {subtype}:")
    for _, row in sub_df.iterrows():
        print(f"    {row['cve_id']} | {row['package']} | score={row['score']}")
    print()

# ── The paper says "Spring Framework: 15" — likely means the broad Spring group ──
# Check if paper treats ALL spring variants as "Spring Framework"
# The actual data has 17 rows with "spring" in package
# Paper claims 15 — let's see which 2 might be excluded or miscounted

# ── ISSUE 14: Others count ────────────────────────────────────────────────
print("=" * 70)
print("ISSUE: OTHERS count — paper says 37 CVEs, 26 packages")
print("=" * 70)
FRAMEWORK_MAP = [
    ("undertow",        "Undertow"),
    ("tomcat",          "Tomcat"),
    ("jetty",           "Jetty"),
    ("struts",          "Struts"),
    ("xstream",         "XStream"),
    ("spring",          "Spring"),
]
def extract_framework_6(pkg):
    pkg_lower = str(pkg).lower()
    for key, name in FRAMEWORK_MAP:
        if key in pkg_lower:
            return name
    return "Other"

df["fw6"] = df["package"].apply(extract_framework_6)
print("Distribution with only 6-framework grouping:")
print(df["fw6"].value_counts().to_string())
others6 = df[df["fw6"] == "Other"]
print(f"\nOthers count: {len(others6)}")
print(f"Others unique packages: {others6['package'].nunique()}")
print(f"\nOthers packages:")
for pkg, count in others6["package"].value_counts().items():
    print(f"  {pkg}: {count}")

# ── ISSUE 4: Vulnerability types — paper says 17 ─────────────────────────
print()
print("=" * 70)
print("ISSUE: VULN TYPES — paper says 17, raw data has 79 unique strings")
print("=" * 70)
# The figure generation script should have its own normalization
# Check the figure generation script
print("\nLooking at raw vulnerability types and what they'd normalize to...")
print("(The paper uses a coarser normalization than raw CSV values)")

# Let's look at what the generate_all_figures.py script uses
FIG_SCRIPT = Path.home() / "dev_research/forge/scratchpad/paper/scripts/generate_all_figures.py"
if FIG_SCRIPT.exists():
    with open(FIG_SCRIPT) as f:
        fig_content = f.read()
    # Find the vuln type normalization
    import re as RE
    # Extract the section
    idx = fig_content.find("vuln_type")
    print(f"Found 'vuln_type' at index {idx} in figure script")
    # Print surrounding context
    print(fig_content[max(0,idx-200):idx+1000])
else:
    print("Figure script not found")

# ── ISSUE 26/28/29: Framework 100% count mismatch ─────────────────────────
print()
print("=" * 70)
print("ISSUE: Framework 100% success count — claims say 10, but data shows more")
print("The paper likely only counts frameworks with >=2 CVEs")
print("=" * 70)
# The paper specifically names: XStream(6), Jetty(4), Netty(3), BouncyCastle(3),
# Jackson(3), and "five with 2 CVEs each"
# That's: 3 + 5 = 8 + 2 more with larger counts = 10 total

# Full breakdown with threshold >=2
FRAMEWORK_MAP_FULL = [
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
    ("mysql",           "MySQL"),
    ("postgresql",      "PostgreSQL"),
    ("log4j",           "Log4j"),
    ("logback",         "Logback"),
]

SPRING_GROUP = {"Spring Security", "Spring Boot", "Spring"}

def extract_framework_full(pkg):
    pkg_lower = str(pkg).lower()
    for key, name in FRAMEWORK_MAP_FULL:
        if key in pkg_lower:
            return name
    return pkg  # Return actual package name for "Other"

df["fw_full"] = df["package"].apply(extract_framework_full)
df["fw_grouped"] = df["fw_full"].apply(
    lambda f: "Spring" if f in SPRING_GROUP else f
)

fw_stats = df.groupby("fw_grouped").agg(
    count=("score", "count"),
    success=("score", lambda x: (x >= 0.7).sum())
).assign(rate=lambda d: d["success"] / d["count"] * 100)

print("\nAll frameworks with >=2 CVEs and 100% success:")
fw_100 = fw_stats[(fw_stats["rate"] == 100.0) & (fw_stats["count"] >= 2)]
print(fw_100.sort_values("count", ascending=False).to_string())
print(f"\nCount: {len(fw_100)}")

print("\nFrameworks with exactly 2 CVEs and 100% success:")
fw_2_100 = fw_stats[(fw_stats["rate"] == 100.0) & (fw_stats["count"] == 2)]
print(fw_2_100.to_string())
print(f"\nCount: {len(fw_2_100)}")

# ── ISSUE 32/33: Vulnerability type counts ────────────────────────────────
print()
print("=" * 70)
print("ISSUE: Specific vuln type counts — paper says 10/10, 6/6, 4/4, 30 DoS")
print("Investigating what the paper's normalization scheme groups together")
print("=" * 70)

# The figure script maps vulnerability types — let's read it
if FIG_SCRIPT.exists():
    # Already read above
    pass

# Let's apply a normalization matching what appears in the paper's figures
def normalize_paper_style(vt):
    """Normalize to match the paper's ~17 category scheme."""
    vt_raw = str(vt).strip()
    vt_lower = vt_raw.lower()

    # DoS group (widest)
    dos_keywords = [
        "denial of service", "denial-of-service", "dos", "denial_of_service",
        "resource exhaust", "memory exhaust", "memory leak", "thread exhaust",
        "infinite loop", "cpu exhaust", "buffer",
        "http/2", "chunked response", "incomplete file", "connection leak",
        "spel expression dos", "expression length", "expression dos",
        "h2c upgrade", "hashdo", "header limit", "excessive headers",
        "formauth", "snidor", "fastthreadlocal",
    ]
    if any(k in vt_lower for k in dos_keywords):
        return "DoS"

    # Deserialization
    if "deserializ" in vt_lower or "deserialization" in vt_lower:
        return "Deserialization"

    # Race Condition
    if "race condition" in vt_lower or "toctou" in vt_lower or "time-of-check" in vt_lower:
        return "Race Condition"

    # Path Traversal
    if "path traversal" in vt_lower or "directory traversal" in vt_lower or "path equivalence" in vt_lower:
        return "Path Traversal"

    # HTTP Request Smuggling
    if "request smuggl" in vt_lower or "http smuggl" in vt_lower or "http request smuggling" in vt_lower:
        return "HTTP Smuggling"

    # SSRF
    if "ssrf" in vt_lower or "server-side request forgery" in vt_lower or "server side request" in vt_lower:
        return "SSRF"
    if "open redirect" in vt_lower and "ssrf" in vt_lower:
        return "SSRF"

    # RCE
    if "remote code execution" in vt_lower or "rce" in vt_lower or "remote_code_execution" in vt_lower:
        return "RCE"

    # XXE
    if "xxe" in vt_lower or "xml external entity" in vt_lower or "xml_external_entity" in vt_lower:
        return "XXE"

    # SSL/TLS / Certificate
    if "ssl" in vt_lower or "tls" in vt_lower or "hostname" in vt_lower or "certificate" in vt_lower or "improper_certificate" in vt_lower:
        return "SSL/TLS Bypass"

    # XSS
    if "xss" in vt_lower or "cross-site scripting" in vt_lower or "cross_site_scripting" in vt_lower:
        return "XSS"

    # Auth Bypass / Security Bypass
    if "auth" in vt_lower and "bypass" in vt_lower:
        return "Auth Bypass"
    if "security constraint" in vt_lower or "access control" in vt_lower:
        return "Security Bypass"
    if "authorization bypass" in vt_lower or "locale-based" in vt_lower or "@authorizereturn" in vt_lower:
        return "Auth Bypass"
    if "authentication bypass" in vt_lower:
        return "Auth Bypass"

    # Header Injection / Response Splitting
    if "header inject" in vt_lower or "response splitting" in vt_lower or "crlf" in vt_lower or "http_response_splitting" in vt_lower:
        return "Header Injection"

    # Information Disclosure
    if "information disclosure" in vt_lower or "info disclos" in vt_lower or "information_disclosure" in vt_lower:
        return "Info Disclosure"

    # EL Injection
    if "expression language" in vt_lower or "el injection" in vt_lower:
        return "EL Injection"

    # Cryptographic
    if "cryptograph" in vt_lower or "cipher" in vt_lower or "aes" in vt_lower or "side-channel" in vt_lower or "timing" in vt_lower or "marvin" in vt_lower or "null iv" in vt_lower:
        return "Cryptographic Flaw"

    # XML Injection
    if "xml inject" in vt_lower:
        return "XML Injection"

    # SQL Injection
    if "sql inject" in vt_lower:
        return "SQL Injection"

    # Open Redirect (standalone)
    if "open redirect" in vt_lower:
        return "Open Redirect / SSRF"

    # ClassLoader
    if "classloader" in vt_lower or "class loader" in vt_lower or "property traversal" in vt_lower:
        return "ClassLoader Manipulation"

    # Misc
    if "privilege escalat" in vt_lower:
        return "Privilege Escalation"
    if "csrf" in vt_lower:
        return "CSRF"
    if "reflected file download" in vt_lower or "rfd" in vt_lower:
        return "RFD"

    return vt_raw

df["vuln_type_paper2"] = df["vulnerability_type"].str.strip().apply(normalize_paper_style)
vt2 = df.groupby("vuln_type_paper2").agg(
    count=("score", "count"),
    success=("score", lambda x: (x >= 0.7).sum())
).assign(rate=lambda d: d["success"] / d["count"] * 100).sort_values("count", ascending=False)
print("\nNormalized vulnerability types (paper-style):")
print(vt2.to_string())
print(f"\nUnique categories: {len(vt2)}")

print("\nTypes with 100% success:")
print(vt2[vt2["rate"] == 100.0].to_string())
print(f"Count: {(vt2['rate'] == 100.0).sum()}")

# Show specific claimed types
print("\n--- Deserialization group ---")
deser_mask = df["vulnerability_type"].str.strip().str.lower().str.contains("deserializ", na=False)
print(df[deser_mask][["cve_id", "vulnerability_type", "score"]].to_string())
print(f"Total: {deser_mask.sum()}")

print("\n--- Race Condition group ---")
race_mask = df["vulnerability_type"].str.strip().str.lower().str.contains("race condition|toctou|time-of-check", na=False)
print(df[race_mask][["cve_id", "vulnerability_type", "score"]].to_string())
print(f"Total: {race_mask.sum()}")

print("\n--- Path Traversal group ---")
pt_mask = df["vulnerability_type"].str.strip().str.lower().str.contains("path traversal|path equivalence", na=False)
print(df[pt_mask][["cve_id", "vulnerability_type", "score"]].to_string())
print(f"Total: {pt_mask.sum()}")

print("\n--- DoS group ---")
dos_mask = df["vuln_type_paper2"] == "DoS"
print(df[dos_mask][["cve_id", "vulnerability_type", "score"]].sort_values("score").to_string())
print(f"Total DoS: {dos_mask.sum()}, Success: {(df[dos_mask]['score']>=0.7).sum()}")

print("\n--- SSRF group ---")
ssrf_mask = df["vulnerability_type"].str.strip().str.lower().str.contains("ssrf|server.side request|open redirect.*ssrf", na=False, regex=True)
print(df[ssrf_mask][["cve_id", "package", "vulnerability_type", "score", "vuln_func_verified"]].to_string())
print(f"Total SSRF: {ssrf_mask.sum()}, Success: {(df[ssrf_mask]['score']>=0.7).sum()}")

# ── BUILD SUCCESS — investigating claim 20 ────────────────────────────────
print()
print("=" * 70)
print("ISSUE: Build Success — paper says 88/90 (97.8%)")
print("No rows have score=0. How are the 2 build failures tracked?")
print("=" * 70)
print("\nvalidation_result unique values:")
print(df["validation_result"].value_counts().to_string())
print("\nRows where score is lowest (potential build failures):")
print(df.nsmallest(5, "score")[["cve_id", "package", "score", "validation_result", "notes"]].to_string())
print("\nAll score <= 0.5:")
low_score = df[df["score"] <= 0.5]
print(low_score[["cve_id", "package", "score", "validation_result", "notes"]].to_string())

# ── SPRING 15 vs 17 — investigate ────────────────────────────────────────
print()
print("=" * 70)
print("SPRING DETAIL: Paper claims 15, actual is 17. Extra 2 CVEs:")
print("=" * 70)
spring_all = df[df["package"].str.lower().str.contains("spring", na=False)]
print(spring_all[["cve_id", "package", "score", "vulnerability_type"]].sort_values("package").to_string())
print(f"\nTotal: {len(spring_all)}")
# If paper only counts non-security-boot spring, that's the "Spring Framework" subtotal
spring_core = df[df["package"].str.lower().str.contains("spring", na=False) &
                 ~df["package"].str.lower().str.contains("spring-security|spring.security|spring-boot|spring.boot", na=False)]
print(f"\nSpring Framework (excluding Spring Security & Spring Boot): {len(spring_core)}")
print(spring_core[["cve_id", "package"]].to_string())

spring_security = df[df["package"].str.lower().str.contains("spring-security|spring.security", na=False)]
print(f"\nSpring Security: {len(spring_security)}")
spring_boot = df[df["package"].str.lower().str.contains("spring-boot|spring.boot", na=False)]
print(f"\nSpring Boot: {len(spring_boot)}")

# The figure generation script maps all spring to single "Spring" category
# But paper table says "Spring Framework: 15" — so the paper groups them all as Spring
# and the actual count is 17, not 15

print()
print("=" * 70)
print("CONCLUSION: Spring count discrepancy")
print(f"Paper claims 15 but data has {len(spring_all)} Spring-related CVEs")
print(f"  Spring Framework (core): {len(spring_core)}")
print(f"  Spring Security: {len(spring_security)}")
print(f"  Spring Boot: {len(spring_boot)}")
print("Paper likely merged Spring Security and Spring Boot into 'Spring Framework'")
print(f"But even merged, total is 17, not 15.")
print()
spring_success = (spring_all["score"] >= 0.7).sum()
print(f"Spring success rate: {spring_success}/{len(spring_all)} = {spring_success/len(spring_all)*100:.1f}%")
print(f"Paper claims: 86.7% (which = 13/15)")
spring_13_15 = 13/15*100
print(f"13/15 = {spring_13_15:.1f}%")
spring_15_17 = 15/17*100
print(f"15/17 = {spring_15_17:.1f}%  ← actual")

# check score distributions for spring
print("\nSpring CVEs sorted by score:")
print(spring_all[["cve_id", "package", "score"]].sort_values("score").to_string())
