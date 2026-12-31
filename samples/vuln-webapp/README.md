# Vulnerable WebApp Lab Fixture

This directory is an **intentionally vulnerable** sample repository used to validate Mantis's container and repository DevSecOps scanner pipeline (Trivy, Grype, Gitleaks, Semgrep, Hadolint, and Dockle).

- Contains outdated Python packages with known CVEs for SCA verification.
- Contains insecure Python patterns for SAST verification.
- Contains a synthetic, non-functional dummy API key string for secret-scanner verification.
- Contains an unhardened `Dockerfile` for Hadolint, Trivy misconfig, and Dockle CIS checks.

**Do not deploy this application.**
