# Mantis — Benchmarks & Audit Results

This document records the real end-to-end validation runs executed with Mantis across both supported target classes (container/repository and web application) as well as the authorization gate enforcement check and automated unit/integration test suite.

---

## 1. Container & Repository Assessment (`samples/vuln-webapp`)

Mantis assessed the included deliberately-vulnerable Flask + Docker lab repository inside an isolated, disposable `mantis-toolkit-repo:latest` container.

- **Classification:** `container_repo` (detected stack: Flask, Python, Docker)
- **Authorization Gate:** `owned_repository` (local operator workspace path)
- **Ephemeral Container Lifecycle:** Built temporary image tarball for Dockle CIS inspection without mounting the host Docker socket, provisioned container `5b85abc24e8d`, executed all 6 scanners sequentially, and destroyed the container on completion (total wall time: **26.87s**).
- **Cross-Scanner Deduplication:** Across all 6 scanners, Mantis collected **76 raw findings** and deduplicated them into **48 unique findings**, reconciling **28 overlapping Python package CVEs** reported simultaneously by Trivy (`CVE-*`) and Grype (`GHSA-*` mapped via `relatedVulnerabilities`) into single findings with dual-scanner provenance badges.

| Scanner | Role | Raw Findings | Example Finding |
| :--- | :--- | :---: | :--- |
| **Trivy** | SCA + IaC Misconfiguration | 35 | `CVE-2020-14343` (PyYAML 5.3.1 — Critical) |
| **Grype** | Package SCA Cross-Check | 28 | `CVE-2020-14343` (merged with Trivy) |
| **Dockle** | Container CIS Benchmark | 6 | `DKL-DI-0005` (Clear apt-get caches — Critical) |
| **Semgrep** | Static Analysis (SAST) | 5 | Unsafe YAML loader & `subprocess(..., shell=True)` |
| **Gitleaks** | Secret Detection | 1 | `generic-api-key` in `app.py:14` (secret redacted in report) |
| **Hadolint** | Dockerfile Linting | 1 | `DL3013` / unpinned package install best practice |

**Deduplicated Severity Breakdown:** 2 Critical, 16 High, 23 Medium, 3 Low, 4 Info (**Risk Score: 100 / 100 — CRITICAL**).

<p align="center">
  <img src="assets/dashboard-repo-scan.png" alt="Mantis Container and Repository Assessment Dashboard" width="960" />
</p>

<p align="center">
  <em>Figure 1: Mantis live dashboard showing the container/repository assessment of samples/vuln-webapp with all 6 scanners, ephemeral container command output, severity/scanner charts, and multi-scanner deduplicated CVE badges.</em>
</p>

**What this result shows and means:** Running complementary scanners inside a throwaway container catches distinct risk classes—dependencies (Trivy/Grype), source anti-patterns (Semgrep), hardcoded credentials (Gitleaks), Dockerfile directives (Hadolint), and built-image CIS compliance (Dockle)—while cross-scanner CVE normalization prevents duplicate triage noise.

---

## 2. Web Application DAST Assessment (Local OWASP Juice Shop)

Mantis assessed a live local OWASP Juice Shop container (`bkimminich/juice-shop:latest` on `http://127.0.0.1:3009`) using passive HTTP/TLS reconnaissance followed by headless **OWASP ZAP 2.17.1** baseline scanning inside an ephemeral `mantis-toolkit-web:latest` container.

- **Classification:** `web_application` (detected stack: OWASP Juice Shop, Angular, Express/Node.js)
- **Authorization Gate:** `lab_practice_target` (loopback host running OWASP Juice Shop)
- **Ephemeral Container Lifecycle:** Provisioned container `87e142eb1c44`, ran `zap-baseline.py -t http://127.0.0.1:3009 -J zap-report.json -m 1 -I` (crawled 116 URLs in **45.03s**), extracted the structured JSON alert report, and destroyed the container.
- **Findings:** **10 unique findings** (7 OWASP ZAP alerts + 3 passive header/TLS observations): **0 Critical, 0 High, 4 Medium, 3 Low, 3 Info** (**Risk Score: 26 / 100 — MEDIUM**).

<p align="center">
  <img src="assets/dashboard-web-dast.png" alt="Mantis Web Application DAST Dashboard on OWASP Juice Shop" width="960" />
</p>

<p align="center">
  <em>Figure 2: Mantis live dashboard showing the OWASP Juice Shop web DAST assessment with lab_practice_target authorization, headless OWASP ZAP execution logs, and prioritized findings.</em>
</p>

**What this result shows and means:** Mantis automatically recognized the local OWASP Juice Shop stack, authorized CI-safe ZAP baseline scanning, and surfaced real missing security headers, disclosure issues, and transport risks while leaving zero scanner runtime artifacts on the host.

---

## 3. Authorization Gate Verification (`https://example.com`)

To verify that Mantis refuses active scanning against unconfirmed public targets, Mantis was invoked against `https://example.com` without `--authorized`.

- **Classification:** `web_application`
- **Authorization Gate:** `passive_recon_only`
- **Container Provisioning:** **Skipped** — no OWASP ZAP container was started.
- **Findings:** **6 passive HTTP/TLS observations** (3 Medium, 3 Low) gathered strictly from a single standard HTTP response, with the PDF report and dashboard clearly stating that active scanning was gated off.

<p align="center">
  <img src="assets/dashboard-auth-gate.png" alt="Mantis Authorization Gate Passive-Recon-Only View" width="960" />
</p>

<p align="center">
  <em>Figure 3: Mantis dashboard confirming passive_recon_only enforcement on an unconfirmed public URL, with no ephemeral active-scanner container provisioned.</em>
</p>

**What this result shows and means:** The authorization gate acts as a hard guardrail in the pipeline, ensuring Mantis defaults to safe, non-intrusive inspection unless the target is a local lab environment, an owned repository, or explicitly confirmed by the operator.

---

## 4. Automated Test Suite Summary

All unit and API integration tests pass in an isolated Python virtual environment:

```text
$ pytest -v
24 passed in 1.56s
```

Test coverage includes target classification, authorization gate rules, JSON parsing for all 7 scanners (including Gitleaks secret redaction and Trivy/Grype CVE deduplication), SQLite history CRUD and PDF artifact deletion, offline agent fallback reasoning, CLI commands, and FastAPI REST/PDF endpoints.
