<p align="center">
  <img src="docs/assets/logo.png" alt="Mantis logo" width="110" />
</p>

<h1 align="center">Mantis</h1>

<p align="center">
  <strong>Autonomous DevSecOps security-assessment orchestrator: fingerprint web apps and repositories, enforce authorization gating, run mainstream scanners inside ephemeral Docker containers, and stream live agent findings to a dashboard and PDF report</strong>
</p>

<p align="center">
  <a href="#overview">Overview</a> &bull;
  <a href="#key-features">Key Features</a> &bull;
  <a href="#system-architecture">System Architecture</a> &bull;
  <a href="#tech-stack">Tech Stack</a> &bull;
  <a href="#setup-instructions">Setup Instructions</a> &bull;
  <a href="#usage-guide">Usage Guide</a> &bull;
  <a href="#benchmarks--audit-results">Benchmarks &amp; Audit Results</a> &bull;
  <a href="#known-limits">Known Limits</a> &bull;
  <a href="docs/RESULTS.md">Full Results</a> &bull;
  <a href="docs/Mantis_Technical_Documentation.pdf">Technical Documentation (PDF)</a>
</p>

---

> **Authorized Use Only:** Mantis is a defensive DevSecOps assessment platform built for continuous security testing of repositories and web applications you own or have explicit written authorization to assess, as well as local deliberately-vulnerable practice labs (such as OWASP Juice Shop and DVWA). Unconfirmed public URLs and third-party repositories are automatically restricted by the authorization gate to non-intrusive passive reconnaissance only. For public domains, Mantis supports real ownership checks via DNS TXT (`_mantis-verify.<host>`) or `/.well-known/mantis-verify.txt` plus an optional allowlist; `--authorized` is explicitly treated as a self-attested fail-safe unless strict verification (`--require-verification` / `MANTIS_REQUIRE_VERIFICATION=1`) is enabled.

## Overview

Application security teams run separate static, dependency, secret, container, and dynamic web scanners across CI/CD pipelines, often stitching outputs together manually and maintaining heavy scanner dependencies on developer machines or build hosts.

**Mantis** unifies that DevSecOps workflow into a single autonomous assessment platform. Given a GitHub repository, local project directory, container image reference, running container, or authorized web application URL, Mantis performs non-intrusive reconnaissance to fingerprint the tech stack, verifies target ownership through a built-in authorization gate, and provisions an isolated, disposable Docker container preloaded with the right industry-standard scanner suite. For repositories and containers, Mantis orchestrates **Trivy**, **Grype**, **Gitleaks**, **Semgrep**, **Hadolint**, and **Dockle**. For web applications, Mantis orchestrates **OWASP ZAP** in headless CI baseline mode alongside security-header and TLS checks. A built-in AI agent (powered by Google Gemini with a deterministic offline fallback) plans the scan sequence, interprets tool output, deduplicates overlapping CVEs across scanners, streams its reasoning and container commands live to a web dashboard, and generates a formatted PDF assessment report.

## Key Features

- **Automated Reconnaissance & Target Classification:** Fingerprints web applications (HTTP headers, framework signatures, security-header posture, TLS configuration, and `robots.txt`) and source repositories (languages, frameworks, package manifests, and Dockerfiles) to route each target to the appropriate DevSecOps toolkit.
- **Container Image Scanning:** Accepts a registry or local image reference such as `nginx:1.19`, pulls it only when it is missing, saves it with `docker save`, and scans the archive from a read-only mount with Trivy, Grype, and Dockle. The Docker socket is never mounted into the scanner container. Public registry images are recorded as `public_registry_image`; locally built images are recorded as `local_container`.
- **Running Container Runtime Checks:** Accepts `container:<name or id>` and reads `docker inspect` without executing inside or changing the target. Risky runtime settings are mapped to CIS Docker Benchmark controls, including root, added capabilities, privileged mode, socket and sensitive mounts, host namespaces, missing resource limits, a writable root filesystem, and secret-like environment variable names. The container's image is then scanned with the image workflow.
- **Container Security Layer View:** Groups container findings into Dockerfile, Image, and Runtime layers, each with a severity breakdown and status. Selecting a layer filters the findings, and the executive summary and PDF include the same container posture.
- **Built-In Authorization Gate & Domain Verification:** Enforces target checks before any active scanner runs—allowing full scanning for local lab targets, operator-owned repositories, allowlisted targets (`MANTIS_ALLOWLIST` / `~/.mantis/allowlist.txt`), and public domains verified via DNS TXT (`_mantis-verify.<host>`) or `/.well-known/mantis-verify.txt`. Unconfirmed public targets stay in passive reconnaissance mode, and `--authorized` is explicitly recorded as `self_attested` (rejected when `--require-verification` or `MANTIS_REQUIRE_VERIFICATION=1` is set).
- **Ephemeral Docker Scanner Isolation:** Provisions a fresh throwaway container per assessment, mounts repositories read-only, runs the selected scanner suite inside the container without requiring scanners installed on the host, and destroys the container immediately after completion.
- **Full DevSecOps Scanner Orchestration:** Runs OWASP ZAP headless baseline DAST for web applications and Trivy, Grype, Gitleaks, Semgrep, Hadolint, and Dockle (CIS container benchmark) for repositories and Dockerfiles.
- **Cross-Scanner Deduplication & Prioritization:** Normalizes heterogeneous scanner JSON outputs into a single schema, reconciles overlapping vulnerability advisories across scanners (such as Trivy CVE IDs and Grype GHSA advisories) with multi-scanner provenance, and prioritizes findings by severity.
- **Progressive Live Results & Interactive Charts:** Updates risk scores, severity and scanner charts, scan progress, and severity-sorted findings as soon as each scanner finishes and its results are normalized and deduplicated. Chart tooltips show exact counts, percentages, and each scanner's severity breakdown.
- **Live Agent Reasoning & Execution Telemetry:** Streams agent planning decisions, authorization outcomes, container lifecycle events, and live scanner command execution over Server-Sent Events (SSE) with full SQLite scan history and deletion.
- **Concise Executive Summary:** Produces a structured verdict, key findings, and prioritized fixes with Gemini or deterministic fallback, while keeping the full narrative available in the dashboard and PDF report.
- **Executive PDF Reporting:** Generates downloadable PDF reports containing risk scores, severity and scanner charts, stack fingerprints, deduplicated findings with actionable remediation guidance, and a container execution audit trail.

## System Architecture

<p align="center">
  <img src="docs/assets/architecture.png" alt="Mantis System Architecture" width="960" />
</p>

<p align="center">
  <em>Figure 1: Mantis end-to-end architecture showing target reconnaissance, authorization gating, Gemini agent planning, ephemeral Docker scanner isolation, live SSE streaming, and PDF reporting.</em>
</p>

1. **Target Ingestion:** The operator submits a web application URL, GitHub repository URL, local repository path, container image reference, or `container:<name or id>` via the CLI or web dashboard.
2. **Authorization Gate:** Mantis evaluates whether the target is a local lab practice app, an operator-owned repository, an allowlisted target, a domain verified via DNS TXT or `/.well-known/mantis-verify.txt`, a self-attested URL (`--authorized`, rejected in strict mode), a published registry image, or a local image or running container; unconfirmed public URLs are restricted to passive reconnaissance only.
3. **Reconnaissance & Classification:** The orchestration engine fingerprints the target stack (frameworks, HTTP headers, manifests, Dockerfiles) and publishes structured lifecycle events over SSE.
4. **Agent Planning & Correlation:** The Gemini agent loop (with deterministic offline fallback) selects the ordered scanner sequence, interprets tool output, merges overlapping CVEs across scanners, and writes the executive summary.
5. **Run Scanners:** The container provisioner spawns an isolated disposable runner (`mantis-toolkit-web` for OWASP ZAP or `mantis-toolkit-repo` for Trivy, Grype, Gitleaks, Semgrep, Hadolint, and Dockle), executes each scanner, and destroys the container upon completion.
6. **Persistence:** Normalized findings, event streams, and scan metadata are stored in SQLite with full history listing and deletion.
7. **Operator Delivery:** Results stream in real time to the React dashboard and export as a chart-backed PDF report.

## Tech Stack

- **Orchestrator & API:** Python 3.11+, FastAPI, Uvicorn, Pydantic, Click, HTTPX, Server-Sent Events (SSE)
- **AI Agent Engine:** Google Gemini (`gemini-3.5-flash-lite` via `GEMINI_API_KEY`) with deterministic offline fallback
- **Ephemeral Scanner Toolkits:** Docker, OWASP ZAP 2.17, Trivy 0.77, Grype 0.86, Gitleaks 8.22, Semgrep 1.102, Hadolint 2.12, Dockle 0.4.15
- **Dashboard & Persistence:** React, TypeScript, Tailwind CSS, Recharts, Lucide Icons, SQLite
- **Reporting & Testing:** ReportLab, Matplotlib, Pytest

## Setup Instructions

### Prerequisites

- Python 3.11+
- Docker Engine running locally
- Node.js 20+ (only needed if rebuilding the frontend bundle)
- Optional: `GEMINI_API_KEY` environment variable for Gemini-backed agent reasoning (Mantis automatically falls back to deterministic offline reasoning when unset)

### Install Mantis

```bash
git clone https://github.com/ritvikindupuri/Mantis.git
cd Mantis

python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

### Pre-Build Ephemeral Scanner Images

```bash
mantis build-images
```

This builds both disposable runner images locally:
- `mantis-toolkit-repo:latest` (Trivy, Grype, Gitleaks, Semgrep, Hadolint, Dockle)
- `mantis-toolkit-web:latest` (OWASP ZAP headless baseline runner)

## Usage Guide

### Launch the Live Dashboard

```bash
mantis serve --host 127.0.0.1 --port 8765
```

Open `http://127.0.0.1:8765` in your browser to launch scans, follow container creation, each scanner's reasoning, command, and output, and container removal in Live Commands, reopen past scans from Scan history, delete scans, inspect individual findings, and download PDF reports.

### Run Assessments from the CLI

```bash
# Assess a local repository or container project
mantis scan ./samples/vuln-webapp

# Scan a public container image (pulled only if it is not already local)
mantis scan nginx:1.19

# Scan a locally built image
mantis scan mantis-vuln-webapp:latest

# Check a running container and scan its image
./scripts/lab-risky-container.sh up
mantis scan container:mantis-lab-risky
mantis scan container:mantis-juice-shop

# Assess a local OWASP Juice Shop lab container
docker run -d --name juice-shop -p 127.0.0.1:3009:3000 bkimminich/juice-shop:latest
mantis scan http://127.0.0.1:3009

# Generate DNS TXT / /.well-known/mantis-verify.txt instructions for a public domain
mantis verify https://staging.your-domain.example
mantis verify https://staging.your-domain.example --check

# Scan a public web app only if domain verification or allowlist passes (rejects --authorized alone)
mantis scan https://staging.your-domain.example --require-verification

# Or use self-attested confirmation (recorded with self_attested=true; fail-safe, not ownership proof)
mantis scan https://staging.your-domain.example --authorized

# Unconfirmed public URL (automatically restricted to passive recon only)
mantis scan https://example.com

# Manage scan history and export PDF reports
mantis history
mantis report <scan-id> -o assessment.pdf
mantis delete <scan-id>
```

### Authorization Gate & Domain Verification

Mantis defaults unconfirmed public URLs and third-party GitHub repos to **passive reconnaissance only** (no OWASP ZAP active scan, no repo clone). Active scanning is unlocked by:

1. **Local / lab hosts & local paths** — loopback, RFC1918 private IPs, `.local`/`.internal`/`.lab`, `juice-shop`, `dvwa`, local repo directories, and local Docker images/containers.
2. **Operator-owned GitHub repos** — matched via `--owner-github`, `MANTIS_OWNER_GITHUB`, or `gh api user`.
3. **Optional target allowlist** — comma-separated `MANTIS_ALLOWLIST` env var and/or `~/.mantis/allowlist.txt` (or `MANTIS_ALLOWLIST_FILE`). Supports exact hosts (`staging.example.com`), subdomain wildcards (`*.example.com`), and GitHub entries (`github:org` or `github:org/repo`).
4. **Domain ownership verification** — run `mantis verify https://your-domain.example` to get a `mantis-verify=<token>` value derived from `~/.mantis/verify_secret` (or override via `MANTIS_VERIFY_TOKEN` / `--verify-token`). Publish it as either:
   - a DNS TXT record at `_mantis-verify.<host>` (or apex `<host>`), checked via `dnspython` if installed or DNS-over-HTTPS (`cloudflare-dns.com` / `dns.google`), **or**
   - `https://<host>/.well-known/mantis-verify.txt` (redirects are not followed).
5. **Self-attested fallback (`--authorized` / UI checkbox)** — records `explicit_owner_confirmation` with `self_attested=true`. Because a local operator controls the CLI, this is a fail-safe against accidental active scans rather than cryptographic proof. Pass `--require-verification` or set `MANTIS_REQUIRE_VERIFICATION=1` to reject `--authorized` alone in CI or shared runs.

## Benchmarks & Audit Results

Mantis was validated end to end against three real targets: a local intentionally-vulnerable Flask/Docker repository, a live local OWASP Juice Shop container, and an unconfirmed public URL to verify authorization gating.

| Target | Classification | Auth Gate Mode | Scanners Executed | Raw Findings | Deduplicated Findings | Risk Score |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: |
| `samples/vuln-webapp` | Container & Repo | `owned_repository` | Trivy, Grype, Gitleaks, Semgrep, Hadolint, Dockle | 76 | **48** (28 CVEs merged) | 100 / 100 (CRITICAL) |
| OWASP Juice Shop (`127.0.0.1:3009`) | Web Application | `lab_practice_target` | OWASP ZAP, Passive Recon | 11 | **10** (7 ZAP + 3 Header) | 26 / 100 (MEDIUM) |
| `https://example.com` (no flag) | Web Application | `passive_recon_only` | Passive Recon only (ZAP skipped) | 6 | **6** | 21 / 100 (MEDIUM) |

Automated test suite: **81 / 81 pytest tests passing**. See [Full Results (docs/RESULTS.md)](docs/RESULTS.md) for detailed scanner breakdowns, deduplication analysis, and dashboard screenshots. The **[Technical Documentation PDF](docs/Mantis_Technical_Documentation.pdf)** covers the architecture, authorization gate, scanner orchestration, deduplication, dashboard and reports.

## Known Limits

- **Single-Operator Authorization Boundary:** Domain verification (`DNS TXT` / `/.well-known/mantis-verify.txt`) and `--require-verification` enforce real ownership checks for public domains, and the allowlist gates CI/team runs, but a single-user local operator who controls the source code can always modify local checks. Multi-tenant server-side RBAC, org-managed allowlists, and audit logs are out of scope for v1.
- **Supported Target Types:** Mantis supports **web applications**, **container/source repositories**, **container images**, and **running containers** on the local Docker host. Cloud account posture (AWS/GCP/Azure) and network-layer scanning are planned for v2 and are not implemented in v1.
- **OWASP ZAP Baseline Scope:** Web DAST uses OWASP ZAP CI-safe baseline/automation mode (spidering + passive checks + safe non-destructive checks) rather than authenticated multi-step fuzzing or destructive exploitation.
- **Host Docker Daemon Requirement:** Ephemeral runner containers require a reachable Docker daemon (`DOCKER_HOST` or `/var/run/docker.sock`).
- **Offline Fallback Reasoning:** When `GEMINI_API_KEY` is not set, Mantis uses deterministic rule-based summaries and planning explanations instead of LLM-generated prose.
