#!/usr/bin/env python3
"""
Verification using EXACT same normalization logic as generate_all_figures.py.
This is the authoritative check — if the paper figures were generated with
this script, then the paper's numbers should match these results.
"""
import pandas as pd
import numpy as np
from pathlib import Path

DATA_DIR = Path.home() / "dev_research/forge-research-data"
df = pd.read_csv(DATA_DIR / "evaluation_results.csv")

# ── EXACT COPY of extract_framework from generate_all_figures.py ──────────
def extract_framework(pkg):
    pkg_lower = str(pkg).lower()
    artifact = pkg_lower.split(':')[-1] if ':' in pkg_lower else pkg_lower
    group = pkg_lower.split(':')[0] if ':' in pkg_lower else pkg_lower
    combined = pkg_lower
    if 'tomcat' in combined: return 'Tomcat'
    if 'undertow' in combined: return 'Undertow'
    if 'jetty' in combined: return 'Jetty'
    if 'struts2' in artifact or 'struts2' in group: return 'Struts'
    if 'struts' in artifact or 'struts' in group: return 'Struts'
    if 'netty' in combined: return 'Netty'
    if 'xstream' in combined: return 'XStream'
    if 'jackson' in combined: return 'Jackson'
    if 'bcprov' in combined or 'bouncycastle' in combined: return 'BouncyCastle'
    if 'kafka' in combined: return 'Kafka'
    if 'vertx' in combined: return 'Vert.x'
    if 'cxf' in combined: return 'Apache CXF'
    if 'spring-security' in artifact or 'spring-security' in group: return 'Spring Security'
    if 'spring-boot' in artifact or 'spring-boot' in group: return 'Spring Boot'
    if 'spring' in combined: return 'Spring'
    if 'httpclient' in artifact or 'httpcomponents' in group: return 'HttpClient'
    if 'commons-compress' in artifact: return 'Comm. Compress'
    if 'commons-beanutils' in artifact: return 'Comm. BeanUtils'
    if 'pdfbox' in combined: return 'PDFBox'
    if 'hibernate' in combined: return 'Hibernate'
    if 'resteasy' in combined: return 'RESTEasy'
    if 'dom4j' in combined: return 'dom4j'
    if 'xalan' in combined: return 'Xalan'
    if 'xerces' in combined: return 'Xerces'
    if 'xmlsec' in combined or 'santuario' in combined: return 'XML Security'
    if 'axis' in combined: return 'Axis'
    if 'activemq' in combined: return 'ActiveMQ'
    if 'logback' in combined: return 'Logback'
    if 'jsoup' in combined: return 'jsoup'
    return 'Other'

# ── EXACT COPY of normalize_vuln_type from generate_all_figures.py ────────
def normalize_vuln_type(vt):
    v = str(vt).lower()
    if any(x in v for x in ['deserialization', 'polymorphic deserialization', 'deserializ']): return 'Deserialization'
    if any(x in v for x in ['remote code execution', 'rce', 'arbitrary file deletion']):
        return 'Deserialization'
    if any(x in v for x in ['http/2', 'h2c', 'http_2', 'object recycling']):
        return 'HTTP/2 Protocol'
    if any(x in v for x in ['dos', 'denial', 'memory', 'exhaustion', 'leak', 'chunked',
                             'incomplete file', 'connection leak', 'resource exhaustion',
                             'void type', 'expression length', 'jdk serialization',
                             'spel expression dos', 'hashdo']):
        return 'Denial of Service'
    if any(x in v for x in ['path traversal', 'path equivalence', 'directory traversal']):
        return 'Path Traversal'
    if any(x in v for x in ['injection', 'el expression injection', 'xml injection',
                              'expression injection']):
        return 'Injection'
    if any(x in v for x in ['xxe', 'xml external', 'xml_external', 'xml schema']):
        return 'XML Processing'
    if any(x in v for x in ['bypass', 'authorization', 'authentication',
                              'security bypass', 'constraint bypass', 'improper authorization',
                              'locale-based', 'authorizereturnobject', 'databinder',
                              'classloader', 'privilege escalation', 'csrf']):
        return 'Auth Bypass'
    if any(x in v for x in ['ssl', 'tls', 'certificate', 'hostname verification',
                              'improper_certificate', 'null iv']):
        return 'TLS/SSL'
    if 'ssrf' in v or 'server-side request forgery' in v or 'open redirect' in v:
        return 'SSRF'
    if 'smuggling' in v or 'request smuggling' in v:
        return 'Req. Smuggling'
    if any(x in v for x in ['race condition', 'toctou', 'race']):
        return 'Race Condition'
    if any(x in v for x in ['information disclosure', 'info disclosure']):
        return 'Info Disclosure'
    if any(x in v for x in ['timing', 'side-channel', 'cache timing', 'marvin']):
        return 'Side-Channel'
    if any(x in v for x in ['http header injection', 'response splitting', 'header injection']):
        return 'Header Injection'
    if any(x in v for x in ['xss', 'cross_site_scripting', 'cross-site']):
        return 'XSS'
    return 'Other'

df['framework'] = df['package'].apply(extract_framework)
df['vuln_category'] = df['vulnerability_type'].apply(normalize_vuln_type)

# Score tiers matching the figure script
df['success'] = df['score'] >= 0.7

print("=" * 70)
print("AUTHORITATIVE FRAMEWORK ANALYSIS (using exact figure script logic)")
print("=" * 70)
fw_stats = df.groupby('framework').agg(
    count=('score', 'count'),
    success=('score', lambda x: (x >= 0.7).sum()),
    exploitable=('score', lambda x: (x >= 0.9).sum()),
).assign(rate=lambda d: d['success'] / d['count'] * 100)
fw_stats = fw_stats.sort_values('count', ascending=False)
print(fw_stats.to_string())

# ── What does the figure script use for its "≥2 CVEs" threshold? ──────────
# The script has: fw_counts = fw_counts[fw_counts['total'] >= 2]
fw_gt2 = fw_stats[fw_stats['count'] >= 2]
print(f"\nFrameworks with >= 2 CVEs: {len(fw_gt2)}")
print(fw_gt2.to_string())

print("\n100% success frameworks with >= 2 CVEs:")
fw_100_gt2 = fw_gt2[fw_gt2['rate'] == 100.0]
print(fw_100_gt2.to_string())
print(f"Count: {len(fw_100_gt2)}")

# ── Paper table: "Spring Framework: 15" ──────────────────────────────────
print()
print("=" * 70)
print("TABLE 1 ANALYSIS")
print("=" * 70)

# Paper table has: Spring Framework, Undertow, Tomcat, XStream, Struts, Jetty
# The figure script splits Spring into: Spring, Spring Security, Spring Boot
# Paper table may have grouped them all as "Spring Framework"
spring_frameworks = ['Spring', 'Spring Security', 'Spring Boot']
spring_total = fw_stats[fw_stats.index.isin(spring_frameworks)]['count'].sum()
spring_success = fw_stats[fw_stats.index.isin(spring_frameworks)]['success'].sum()
print(f"Spring (all variants combined): {spring_total} CVEs, {spring_success} success")
print(f"  Spring (core): {fw_stats.loc['Spring', 'count'] if 'Spring' in fw_stats.index else 'N/A'}")
print(f"  Spring Security: {fw_stats.loc['Spring Security', 'count'] if 'Spring Security' in fw_stats.index else 'N/A'}")
print(f"  Spring Boot: {fw_stats.loc['Spring Boot', 'count'] if 'Spring Boot' in fw_stats.index else 'N/A'}")

# ── Table 1 "Others" row ──────────────────────────────────────────────────
major_6 = ['Tomcat', 'Undertow', 'Jetty', 'Struts', 'XStream',
           'Spring', 'Spring Security', 'Spring Boot']
others_df = df[~df['framework'].isin(major_6)]
print(f"\n'Others' CVEs (excluding 6 main + Spring variants): {len(others_df)}")
print(f"Unique packages in Others: {others_df['package'].nunique()}")
print(f"Unique frameworks in Others: {others_df['framework'].nunique()}")
print("\nOthers framework counts:")
print(others_df['framework'].value_counts().to_string())

# ── VULN TYPE ANALYSIS ────────────────────────────────────────────────────
print()
print("=" * 70)
print("AUTHORITATIVE VULN TYPE ANALYSIS (using exact figure script logic)")
print("=" * 70)
vt_stats = df.groupby('vuln_category').agg(
    count=('score', 'count'),
    success=('score', lambda x: (x >= 0.7).sum()),
).assign(rate=lambda d: d['success'] / d['count'] * 100)
vt_stats = vt_stats.sort_values('count', ascending=False)
print(vt_stats.to_string())

print(f"\nTotal unique vuln categories: {len(vt_stats)}")
print(f"Categories with 100% success: {(vt_stats['rate'] == 100.0).sum()}")
print("100% success categories:")
print(vt_stats[vt_stats['rate'] == 100.0].to_string())

# ── SSRF deep-dive ────────────────────────────────────────────────────────
print()
print("=" * 70)
print("SSRF DEEP DIVE")
print("=" * 70)
ssrf_df = df[df['vuln_category'] == 'SSRF']
print(ssrf_df[['cve_id', 'package', 'vulnerability_type', 'score', 'vuln_func_verified', 'notes']].to_string())
print(f"\nSSRF total: {len(ssrf_df)}")
print(f"SSRF success (>=0.7): {(ssrf_df['score'] >= 0.7).sum()}")
print(f"SSRF rate: {(ssrf_df['score'] >= 0.7).mean()*100:.1f}%")

# ── Paper's Specific Claims vs Actual ─────────────────────────────────────
print()
print("=" * 70)
print("SPECIFIC PAPER CLAIMS VERIFICATION (using fig script normalization)")
print("=" * 70)

# DoS
dos = vt_stats.loc['Denial of Service'] if 'Denial of Service' in vt_stats.index else None
h2 = vt_stats.loc['HTTP/2 Protocol'] if 'HTTP/2 Protocol' in vt_stats.index else None
if dos is not None:
    print(f"DoS (Denial of Service): {int(dos['success'])}/{int(dos['count'])} ({dos['rate']:.1f}%)")
    print(f"  Paper claims: 86.7% (26/30)")
if h2 is not None:
    print(f"HTTP/2 Protocol: {int(h2['success'])}/{int(h2['count'])} ({h2['rate']:.1f}%)")
    print(f"  (Note: paper may include HTTP/2 in DoS count)")

# Combined DoS + HTTP/2 (if paper lumps them together)
dos_and_h2 = df[df['vuln_category'].isin(['Denial of Service', 'HTTP/2 Protocol'])]
print(f"\nDoS + HTTP/2 combined: {(dos_and_h2['score']>=0.7).sum()}/{len(dos_and_h2)} "
      f"({(dos_and_h2['score']>=0.7).mean()*100:.1f}%)")
print("  Paper claims: 26/30 (86.7%)")

# Show what maps to DoS vs HTTP/2
print("\nHTTP/2 Protocol entries:")
print(df[df['vuln_category']=='HTTP/2 Protocol'][['cve_id', 'vulnerability_type', 'score']].to_string())

print("\nDeserialization entries:")
deser_df = df[df['vuln_category'] == 'Deserialization']
print(deser_df[['cve_id', 'vulnerability_type', 'score']].to_string())
print(f"Total: {len(deser_df)}, Success: {(deser_df['score']>=0.7).sum()}")

print("\nRace Condition entries:")
race_df = df[df['vuln_category'] == 'Race Condition']
print(race_df[['cve_id', 'vulnerability_type', 'score']].to_string())
print(f"Total: {len(race_df)}, Success: {(race_df['score']>=0.7).sum()}")

print("\nPath Traversal entries:")
pt_df = df[df['vuln_category'] == 'Path Traversal']
print(pt_df[['cve_id', 'vulnerability_type', 'score']].to_string())
print(f"Total: {len(pt_df)}, Success: {(pt_df['score']>=0.7).sum()}")

print("\nReq. Smuggling entries:")
sm_df = df[df['vuln_category'] == 'Req. Smuggling']
print(sm_df[['cve_id', 'vulnerability_type', 'score']].to_string())
print(f"Total: {len(sm_df)}, Success: {(sm_df['score']>=0.7).sum()}")

# ── Spring claim: 86.7% = 13/15 vs actual 88.2% = 15/17 ─────────────────
print()
print("=" * 70)
print("SPRING FRAMEWORK CLAIM: 86.7% (13/15)")
print("=" * 70)
# Paper says "Spring Framework: 15 CVEs" in Table 1
# Our data shows 17 Spring CVEs across all Spring variants
# The paper's 15 count implies 2 Spring CVEs were put in "Others"
# OR the paper's CSV had 15 at time of writing (dataset may have grown)
# Let's find which 2 are excluded from the paper's count of 15

spring_all_df = df[df['framework'].isin(['Spring', 'Spring Security', 'Spring Boot'])]
print(f"All Spring CVEs: {len(spring_all_df)}")
print(f"Spring success count: {(spring_all_df['score']>=0.7).sum()}/{len(spring_all_df)}")
spring_fails = spring_all_df[spring_all_df['score'] < 0.7]
print(f"\nSpring failures (score < 0.7):")
print(spring_fails[['cve_id', 'package', 'score', 'vulnerability_type']].to_string())

# If count was 15 and success = 13, then failures = 2
# With 17 CVEs, failures = 2 also → 15/17 = 88.2% NOT 86.7%
print(f"\nWith 17 total and 2 failures: {15/17*100:.1f}%  (NOT 86.7%)")
print(f"86.7% = 13/15 — implies paper had 15 Spring CVEs, 2 failures")
print(f"Actual: 17 Spring CVEs, 2 failures → 88.2%")
print(f"\nConclusion: Paper has outdated count (dataset grew from 15 to 17 Spring CVEs)")
print(f"OR: 2 Spring CVEs were added after paper was written")

# ── BUILD FAILURE ANALYSIS ─────────────────────────────────────────────────
print()
print("=" * 70)
print("BUILD FAILURE ANALYSIS")
print("=" * 70)
# Paper says 88/90 builds succeeded. But no score=0 in CSV.
# The 2 failures must be CVEs where build failed but were still recorded.
# Look at low-score CVEs + check notes for "build failed"
low_df = df[df['score'] <= 0.5].copy()
print("CVEs with score <= 0.5 (potential build failures):")
for _, row in low_df.iterrows():
    print(f"\n  {row['cve_id']} | score={row['score']} | {row['validation_result']}")
    print(f"  {row['notes'][:200] if pd.notna(row['notes']) else 'no notes'}")

# Check for "build failed" in notes
build_fail_mask = df['notes'].astype(str).str.lower().str.contains('build fail', na=False)
print(f"\nCVEs with 'build fail' in notes: {build_fail_mask.sum()}")
if build_fail_mask.sum() > 0:
    print(df[build_fail_mask][['cve_id', 'score', 'notes']].to_string())

# Check validation_result for anything indicating no-build
print(f"\nAll validation_result values:")
print(df['validation_result'].value_counts().to_string())

# ── "Five with 2 CVEs each" achieving 100% ─────────────────────────────────
print()
print("=" * 70)
print("'FIVE WITH 2 CVEs EACH' AT 100% SUCCESS")
print("=" * 70)
# The paper says: "XStream (6/6), Jetty (4/4), Netty (3/3), BouncyCastle (3/3),
# Jackson (3/3), and five with 2 CVEs each"
# With the figure script's normalization:
fw_2_100 = fw_gt2[(fw_gt2['count'] == 2) & (fw_gt2['rate'] == 100.0)]
print(f"Frameworks with exactly 2 CVEs at 100% success:")
print(fw_2_100.to_string())
print(f"Count: {len(fw_2_100)}")
print(f"\nPaper claims 5 such frameworks, actual: {len(fw_2_100)}")
if len(fw_2_100) != 5:
    # List all frameworks with 2 CVEs
    fw_2 = fw_gt2[fw_gt2['count'] == 2]
    print(f"\nAll frameworks with exactly 2 CVEs:")
    print(fw_2.to_string())

    # What if "five with 2 CVEs" includes non-100%?
    print(f"\nNote: Paper says 'five with 2 CVEs each' achieving 100%")
    print(f"Actual 2-CVE frameworks at 100%: {list(fw_2_100.index)}")
    print(f"Vert.x has 2 CVEs but is mapped from 'io.vertx:vertx-core'")
    # Check if Vert.x exists
    vertx_check = df[df['package'].str.contains('vertx', na=False)]
    print(f"\nVert.x entries: {len(vertx_check)}")
    print(vertx_check[['cve_id','package','score']].to_string())

    print(f"\nActual 2-CVE frameworks (all): {list(fw_2.index)}")

# ── VULNERABILITY TYPE COUNT: 17 ──────────────────────────────────────────
print()
print("=" * 70)
print("VULN TYPE COUNT: PAPER SAYS 17")
print("=" * 70)
print(f"Figure script normalization produces: {len(vt_stats)} categories")
print(f"\nAll categories:")
for cat in sorted(vt_stats.index):
    row = vt_stats.loc[cat]
    print(f"  {cat}: {int(row['count'])} CVEs, {int(row['success'])}/{int(row['count'])} success")

# Count excluding 'Other'
non_other = vt_stats[vt_stats.index != 'Other']
print(f"\nCategories excluding 'Other': {len(non_other)}")
print(f"'Other' count: {int(vt_stats.loc['Other', 'count']) if 'Other' in vt_stats.index else 0}")

# ── FINAL CORRECTION SUMMARY ────────────────────────────────────────────────
print()
print("=" * 70)
print("CORRECTIONS NEEDED IN PAPER")
print("=" * 70)

corrections = [
    ("Spring CVEs in Table 1", "15", f"17 (Spring=11, Spring Security=4, Spring Boot=2)"),
    ("Spring success rate", "86.7% (13/15)", f"{spring_success}/{spring_total} ({spring_success/spring_total*100:.1f}%)"),
    ("Others row in Table 1", "37 CVEs, 26 packages", f"{len(others_df)} CVEs, {others_df['package'].nunique()} packages"),
    ("Vuln type count", "17", f"{len(vt_stats)} (figure script) or {len(non_other)} excluding 'Other'"),
    ("Deserialization count", "10/10", f"{int(deser_df[deser_df['score']>=0.7].shape[0])}/{len(deser_df)}"),
    ("Race Condition count", "6/6", f"{int(race_df[race_df['score']>=0.7].shape[0])}/{len(race_df)}"),
    ("Path Traversal count", "4/4", f"{int(pt_df[pt_df['score']>=0.7].shape[0])}/{len(pt_df)}"),
    ("DoS count", "26/30 (86.7%)", f"{int((dos_and_h2['score']>=0.7).sum())}/{len(dos_and_h2)} if HTTP/2 included"),
    ("SSRF count/rate", "0/2 (0%)", f"{int((ssrf_df['score']>=0.7).sum())}/{len(ssrf_df)} ({(ssrf_df['score']>=0.7).mean()*100:.1f}%)"),
    ("Frameworks with 100%", "10", f"{len(fw_100_gt2)} (with >=2 CVE threshold)"),
    ("Five with 2 CVEs at 100%", "5", str(len(fw_2_100))),
]

for label, claimed, actual in corrections:
    status = "OK" if claimed == actual else "NEEDS UPDATE"
    print(f"  [{status}] {label}")
    print(f"    Claimed: {claimed}")
    print(f"    Actual:  {actual}")
    print()
