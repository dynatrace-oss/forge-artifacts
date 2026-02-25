# Forge Research Artifacts

| ⚠️ This product is not officially supported by Dynatrace. |
| --------------------------------------------------------- |

Evaluation artifacts from the [Forge](https://github.com/dynatrace-oss/forge) vulnerability research framework, as described in:

> **Forge: A Template-Driven Multi-Agent Framework for Automated Vulnerability Research**

**Security notice:** This repository intentionally contains vulnerable dependencies, exploit scripts, and container configurations. Dependabot alerts are expected. Do not deploy anything from this repository outside of an isolated test environment.

## Overview

This repository contains the complete experimental data and artifacts from Forge's evaluation across **90 real-world CVEs** targeting **32+ Java packages**. CVEs were selected based on public OSV entries with GitHub references, temporal diversity (54% from 2023--2025), vulnerability type diversity (15 categories), and severity mix:

| Severity | Count |
| -------- | ----- |
| CRITICAL | 11 |
| HIGH | 42 |
| MEDIUM | 36 |
| LOW | 1 |

For 61% of the dataset (55/90 CVEs), the specific vulnerable function was independently identified by analyzing GitHub fix commit diffs, providing function-level ground truth. The `vuln_func_verified` column in `evaluation_results.csv` indicates which CVEs have this verification.

## Evaluation Results

| Metric | Value |
| ------ | ----- |
| Total CVEs Tested | 90 |
| **Overall Success Rate** | **88.9% (80/90)** |
| Exploitable | 68 (75.6%) |
| Partially Exploitable | 12 (13.3%) |
| Not Exploitable | 10 (11.1%) |
| Average Cost per CVE | $0.22 |
| Average Time per CVE | 14.1 min |

### Outcome Categories

- **Exploitable**: Complete attack chain confirmed with high confidence (e.g., RCE, data exfiltration, memory exhaustion, authentication bypass).
- **Partially Exploitable**: Vulnerability triggered but full exploitation limited by environmental factors (e.g., OS permissions blocking path traversal). Both Exploitable and Partially Exploitable count as success, as both demonstrate vulnerable code requiring patches.
- **Not Exploitable**: Build failure, inconclusive results, or insufficient evidence of exploitation.

### Results by Framework

| Framework | CVEs | Successful | Rate |
| --------- | ---: | ---------: | ---: |
| Spring Framework (Web, Expression, WebMVC) | 11 | 11 | 100% |
| Spring Security | 4 | 2 | 50% |
| Spring Boot | 2 | 2 | 100% |
| Apache Tomcat | 11 | 9 | 82% |
| Undertow | 11 | 9 | 82% |
| Apache Struts | 6 | 5 | 83% |
| XStream | 6 | 6 | 100% |
| Eclipse Jetty | 4 | 4 | 100% |
| BouncyCastle | 3 | 3 | 100% |
| Jackson | 3 | 3 | 100% |
| Netty | 3 | 3 | 100% |
| Logback | 2 | 2 | 100% |
| Apache Kafka | 2 | 1 | 50% |
| Vert.x | 2 | 2 | 100% |
| Apache CXF | 2 | 1 | 50% |
| Xerces | 2 | 2 | 100% |
| Apache HttpClient | 2 | 2 | 100% |
| Others (11 packages, 1 CVE each) | 11 | 10 | 91% |

### By Vulnerability Type (15 categories)

| Category | Success | Rate |
| -------- | ------: | ---: |
| Deserialization | 9/9 | 100% |
| Denial of Service | 21/24 | 87.5% |
| Auth/Security Bypass | 14/16 | 87.5% |
| HTTP/2 Protocol | 5/7 | 71.4% |
| SSRF | 3/5 | 60% |
| Race Conditions | 4/4 | 100% |
| Path Traversal | 3/3 | 100% |
| Injection (EL/XML/SQL) | 3/3 | 100% |
| Request Smuggling | 3/3 | 100% |
| Header Injection | 2/2 | 100% |
| Side-Channel / Cryptographic | 2/2 | 100% |
| TLS/SSL Bypass | 2/2 | 100% |
| XML Processing | 2/2 | 100% |
| XSS | 1/1 | 100% |
| Other | 6/7 | 85.7% |

## Repository Structure

```sh
forge-artifacts/
├── evaluation_results.csv      # Primary results: scores, outcomes, and notes for all 90 CVEs
├── blueprints/                 # Vulnerability blueprints (JSON) - 92 files
│   └── *.json                  # CVE-specific vulnerability specifications
├── containers/                 # Container build artifacts - 94 directories
│   └── */                      # Per-CVE: Containerfile, pom.xml, Java source code
├── exploit_scripts/            # Generated exploit scripts - 99 files
│   └── *.py                    # Python exploitation scripts with multiple attack vectors
├── monitoring/                 # Execution monitoring data
│   ├── container_logs/         # Container build and runtime logs
│   ├── exploit_reports/        # Detailed exploitation output
│   ├── ioc_collection/         # Indicators of compromise
│   └── validation_results/     # LLM validation analysis (JSON)
├── error_patterns/             # Framework-specific error patterns and learnings
├── recovery_attempts/          # ReAct error recovery agent logs
├── github_context_cache/       # Cached GitHub commit/issue/PR data
├── maven_cache/                # Maven dependency resolution cache
├── poc_cache/                  # PoC generation cache
└── sandbox/                    # Temporary execution artifacts
```

## Data Formats

### Evaluation Results (`evaluation_results.csv`)

| Column | Description |
| ------ | ----------- |
| `test_id` | Sequential test identifier |
| `cve_id` / `ghsa_id` | Vulnerability identifiers (CVE and GitHub Security Advisory) |
| `package` / `version` | Affected Maven package and vulnerable version |
| `classification` | `APPLICATION_LEVEL`, `PROTOCOL_LEVEL`, or `FRAMEWORK_INTERNAL` |
| `vulnerability_type` | Vulnerability description |
| `cwe` | CWE identifier(s) |
| `blueprint_id` | UUID linking to the blueprint JSON file |
| `container_name` | Container directory name |
| `port` | Port mapping for the vulnerable application |
| `exploit_script` | Filename of the associated exploit script |
| `validation_result` | Outcome: `EXPLOITABLE`, `COMPLETED`, `SETUP_COMPLETED`, `PARTIALLY_VALIDATABLE` |
| `score` | Exploitation confidence score (0.0--1.0) |
| `test_duration_min` | Testing duration in minutes |
| `date_tested` | Timestamp |
| `notes` | Detailed exploitation observations |
| `vuln_func_verified` | `Yes` if the vulnerable function was independently verified via fix commit analysis |
| `cvss_score` / `severity` | NVD CVSS v3.1 score and severity rating |

### Blueprints (`blueprints/*.json`)

Each blueprint contains CVE/GHSA identifiers, affected package and version, vulnerability classification and type, exploitation requirements, generated vulnerable Java code, and test case specifications.

### Exploit Scripts (`exploit_scripts/*.py`)

Python scripts implementing HTTP-based exploitation flows, CVE-specific payload construction, response validation, and multiple attack vectors where applicable.

### Container Configurations (`containers/*/`)

Each directory contains a `pom.xml` (Maven dependencies with pinned vulnerable versions), `Containerfile` (build instructions), and `src/` (vulnerable Java application source code).

## Reproducing Results

### Prerequisites

- Python 3.12+
- [uv](https://docs.astral.sh/uv/) (Python package manager)
- Podman or Docker
- Java 8+ (some CVEs require Java 8 specifically)
- Maven 3.6+

### Setup

```bash
git clone https://github.com/dynatrace-oss/forge-artifacts.git
cd forge-artifacts
uv sync
```

### Running an Exploit

Each CVE has a container configuration and exploit script. Use `evaluation_results.csv` to find the mapping:

```bash
# 1. Find the container and port for a CVE
grep "CVE-2024-1459" evaluation_results.csv

# 2. Build the vulnerable container
cd containers/vulnapp-io-undertow-undertow-core-8d31a342/
podman build -t cve-2024-1459-vuln -f Containerfile .

# 3. Run the vulnerable application
podman run -p 8252:8080 cve-2024-1459-vuln

# 4. Execute the exploit (from another terminal)
uv run python exploit_scripts/CVE-2024-1459_exploit.py http://localhost:8252
```

## License

See [LICENSE](LICENSE).
