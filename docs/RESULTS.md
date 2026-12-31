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
  <em>Figure 1: Mantis dashboard for a saved repository assessment of samples/vuln-webapp, showing the structured Gemini executive summary, risk charts, and 48 findings.</em>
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
  <em>Figure 2: Mantis dashboard for a saved OWASP Juice Shop assessment, showing the structured Gemini executive summary and 10 findings.</em>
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
  <em>Figure 3: Mantis dashboard for a saved unconfirmed public URL limited to passive reconnaissance, showing six passive findings and the recommended fixes.</em>
</p>

**What this result shows and means:** The authorization gate acts as a hard guardrail in the pipeline, ensuring Mantis defaults to safe, non-intrusive inspection unless the target is a local lab environment, an owned repository, or explicitly confirmed by the operator.

---

## 4. Live Dashboard Results & Chart Tooltips

A browser recorded the dashboard during a real repository assessment and a real OWASP Juice Shop assessment on December 31, 2026. Times below are in America/Indianapolis (EST). Each scanner result was published over Server-Sent Events as soon as that scanner's output had been normalized and deduplicated.

| Scanner completed | Result published | Cumulative unique findings |
| :--- | :--- | :---: |
| Trivy — 00:08:08.052 | 00:08:08.059 | 35 |
| Grype — 00:08:19.749 | 00:08:19.752 | 35 |
| Gitleaks — 00:08:20.322 | 00:08:20.324 | 36 |
| Semgrep — 00:08:23.157 | 00:08:23.159 | 41 |
| Hadolint — 00:08:23.298 | 00:08:23.300 | 42 |
| Dockle — 00:08:23.603 | 00:08:23.605 | 48 |

The browser displayed the first risk and severity counts at **00:08:08.341** and all 35 Trivy findings at **00:08:08.599**, while Grype was still running. At **00:08:20.902**, after Gitleaks finished, the table showed 36 findings. The scan completed its final summary at **00:08:25.419** with **48 findings** and a risk score of **100**, matching the final dashboard.

<p align="center">
  <img src="assets/dashboard-live-midscan.png" alt="Mantis dashboard displaying Trivy findings while Grype is running" width="960" />
</p>

<p align="center">
  <em>Figure 4: A repeated live repository assessment after 1 of 6 scanners completed, showing the executive summary skeleton and initial charts while Grype runs.</em>
</p>

In the web assessment, three passive reconnaissance findings appeared at **00:08:31**, with a risk score that settled at **12**. OWASP ZAP completed at **00:09:16.731**, and its normalized results were published at **00:09:16.733**, before its container was removed. The final dashboard matched the saved scan: **10 findings** and a risk score of **26**. ZAP writes its report after completing its crawl, so those findings arrive when that scanner finishes rather than during the crawl itself.

<p align="center">
  <img src="assets/dashboard-chart-tooltip.png" alt="Mantis Findings by Scanner tooltip showing Trivy counts and severity breakdown" width="960" />
</p>

<p align="center">
  <em>Figure 5: Findings by Scanner tooltip showing Trivy's 35 findings, 72.9% of the 48 unique findings, and its severity breakdown.</em>
</p>

**What this result shows and means:** Users can begin reviewing normalized, severity-sorted findings before the remaining scanners finish. Grype did not increase the unique count because its findings overlapped with earlier results. Scanner percentages are measured against all unique findings and can add up to more than 100% because a merged finding can be attributed to multiple scanners. Both final scans displayed the same totals as their saved records, and reopening the saved scans rendered those totals immediately without animation.

---

## 5. Structured Executive Summary

A real repository assessment of samples/vuln-webapp used **Gemini (gemini-3.5-flash-lite)** to generate the final executive summary. The response passed validation and was saved with the scan. It contained a one-sentence verdict, three key points, three prioritized fixes, and a full narrative.

<p align="center">
  <img src="assets/dashboard-executive-summary.png" alt="Mantis structured executive summary generated by Gemini" width="960" />
</p>

<p align="center">
  <em>Figure 6: Gemini executive summary for the repository assessment, showing the critical-risk verdict, three key points, three recommended fixes, and detected stack.</em>
</p>

**What this result shows and means:** The main risks and recommended actions are visible without reading a long paragraph. **Read full summary** opens the complete narrative in a side panel, and the PDF report presents the same verdict, key points, fixes, and details in that order. If Gemini is unavailable or returns invalid output, Mantis generates the same structure with deterministic rules. Older saved scans retain their original narrative as the full details.

---

## 6. Automated Test Suite Summary

All unit and API integration tests pass in an isolated Python virtual environment:

```text
$ pytest -v
81 passed in 2.86s
```

Test coverage includes target classification, authorization gate rules, JSON parsing for all 7 scanners (including Gitleaks secret redaction and Trivy/Grype CVE deduplication), SQLite history CRUD and PDF artifact deletion, offline agent fallback reasoning, CLI commands, and FastAPI REST/PDF endpoints, and progressive SSE delivery of deduplicated results after each scanner, and structured executive summaries with validation and legacy support.


---

## 7. Container Image Scan (`nginx:1.19`)

Mantis classified the public image `nginx:1.19` as a container image and recorded authorization mode `public_registry_image`. The image was already present locally, so no pull step ran. Mantis saved it with `docker save` and mounted the archive read-only at `/image-input` inside the disposable toolkit container. The host Docker socket was not mounted.

- **Scan ID:** `scan-977ff1b671`
- **Classification:** `container_image`
- **Authorization Gate:** `public_registry_image`
- **Duration:** **43.5s** (Trivy 25.41s, Grype 13.3s, Dockle 0.26s)
- **Scanners:** Trivy image scan (vulnerabilities, secrets, and misconfiguration), Grype cross-check, Dockle CIS benchmark
- **Deduplicated findings:** **565** — 43 Critical, 160 High, 195 Medium, 36 Low, 131 Info
- **Risk:** CRITICAL, 100/100
- **Provenance:** 414 findings reported by both Trivy and Grype, 137 by Grype only, 9 by Trivy only, and 5 by Dockle
- **Container posture:** Dockerfile not checked; Image at risk with 565 findings; Runtime not checked

<p align="center">
  <img src="assets/dashboard-image-scan.png" alt="Mantis dashboard for the nginx:1.19 container image scan" width="960" />
</p>

<p align="center">
  <em>Figure 7: Saved container image scan of nginx:1.19, showing the Container Image badge, public registry image authorization, image save lifecycle steps, and the Container Security layers.</em>
</p>

**What this result shows and means:** An older published image can be assessed without treating it as a live service. The lifecycle view shows the image inspection and the archive export before the scanners run. Overlapping Trivy and Grype CVEs are merged, so the dashboard count is unique findings rather than the sum of both scanners.

A locally built image, `mantis-vuln-webapp:latest`, was classified as `container_image` with authorization mode `local_container`. It finished in **26.7s** with **341** unique findings: 2 Critical, 76 High, 153 Medium, 73 Low, and 37 Info.

## 8. Running Container Runtime Check (`container:mantis-lab-risky`)

The lab container was created with `scripts/lab-risky-container.sh up`. It runs Alpine 3.20 as root, adds `SYS_ADMIN` and `NET_ADMIN`, has no memory, CPU, or PIDs limits, keeps a writable root filesystem, publishes port 8088 on `127.0.0.1` only, and bind-mounts a temporary directory read-only. It is not privileged and does not mount the Docker socket.

Mantis read `docker inspect` only. It did not execute commands inside the container or change it. Runtime findings were published before the image scan of `alpine:3.20`.

- **Scan ID:** `scan-464e86dfaa`
- **Classification:** `container_runtime`
- **Authorization Gate:** `local_container`
- **Duration:** **23.9s** (Trivy 8.21s, Grype 12.29s, Dockle 0.08s)
- **Findings:** **13** — 0 Critical, 4 High, 5 Medium, 2 Low, 2 Info
- **Risk:** CRITICAL, 77/100
- **Runtime layer:** 5 findings, status at risk
  - HIGH, CIS 4.1: container runs as root
  - HIGH, CIS 5.3: additional capabilities `NET_ADMIN` and `SYS_ADMIN`
  - MEDIUM, CIS 5.10 / 5.11 / 5.28: no memory, CPU, or PIDs limits
  - LOW, CIS 5.12: root filesystem is writable
  - LOW, CIS 5.25: no-new-privileges is not set
- **Image layer:** 8 findings, status at risk
- **Dockerfile layer:** not checked
- Port `127.0.0.1:8088` was not flagged, because it is not bound to all interfaces. The inspect output records environment variable names only (`PATH`).

<p align="center">
  <img src="assets/dashboard-runtime-check.png" alt="Mantis dashboard for the runtime check of mantis-lab-risky" width="960" />
</p>

<p align="center">
  <em>Figure 8: Runtime check of container:mantis-lab-risky, showing the read-only docker inspect step, local container authorization, and container posture.</em>
</p>

<p align="center">
  <img src="assets/dashboard-container-section.png" alt="Mantis Container Security layers for the lab runtime check" width="960" />
</p>

<p align="center">
  <em>Figure 9: Container Security layers for the lab runtime check. Dockerfile was not checked, Image is at risk with 8 findings, and Runtime is at risk with 5 findings.</em>
</p>

**What this result shows and means:** The runtime layer separates host configuration problems from vulnerabilities inside the image. Selecting a layer filters the findings list to that layer.

The same runtime check on `container:mantis-juice-shop` finished in **34.1s** with **226** findings: 17 Critical, 79 High, 96 Medium, 31 Low, and 3 Info. Its runtime layer needs review with 3 findings: no resource limits, a writable root filesystem, and no-new-privileges not set. The container runs as user 65532, and its port is bound to `127.0.0.1:3009`.

## 9. Regression Checks

The existing repository and web scans still complete after the container modes were added.

| Target | Classification | Auth Gate Mode | Findings | Risk | Duration |
| :--- | :--- | :--- | :---: | :--- | :---: |
| `./samples/vuln-webapp` | `container_repo` | `owned_repository` | 48 | CRITICAL 100/100 | 33.6s |
| `http://127.0.0.1:3009` | `web_application` | `lab_practice_target` | 10 | MEDIUM 26/100 | 52.3s |

The repository scan also shows the Container Security section: Dockerfile has 3 findings and Image has 6. Runtime is not checked for a repository.

## 10. Automated Test Suite After Container Modes

```text
$ pytest -q
81 passed in 2.86s
```

The new tests cover image and runtime target classification, host-and-port inputs that must stay web targets, runtime rules against inspect JSON fixtures (including privileged mode and a Docker socket mount, which are not used on the lab container), secret environment variable names without values, Trivy and Grype deduplication for image archive locations, layer and posture summaries, authorization modes, and the API accepting both new target forms.
