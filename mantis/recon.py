"""Reconnaissance and target classification engine (non-intrusive)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlparse

import httpx

from mantis.models import Finding, ReconProfile, Severity, TargetType
from mantis.targets import classify_container_target

REQUIRED_SECURITY_HEADERS: dict[str, tuple[Severity, str, str]] = {
    "content-security-policy": (
        Severity.MEDIUM,
        "Missing Content-Security-Policy (CSP) Header",
        "Define a strict Content-Security-Policy header restricting script-src and default-src to trusted origins.",
    ),
    "strict-transport-security": (
        Severity.MEDIUM,
        "Missing Strict-Transport-Security (HSTS) Header",
        "Enable HSTS with max-age>=31536000 and includeSubDomains over HTTPS.",
    ),
    "x-content-type-options": (
        Severity.LOW,
        "Missing X-Content-Type-Options Header",
        "Set 'X-Content-Type-Options: nosniff' to prevent MIME-sniffing attacks.",
    ),
    "x-frame-options": (
        Severity.MEDIUM,
        "Missing X-Frame-Options Header",
        "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' (and CSP frame-ancestors) to prevent clickjacking.",
    ),
    "referrer-policy": (
        Severity.LOW,
        "Missing Referrer-Policy Header",
        "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'.",
    ),
    "permissions-policy": (
        Severity.LOW,
        "Missing Permissions-Policy Header",
        "Restrict browser features (camera, microphone, geolocation) via Permissions-Policy.",
    ),
}

MANIFEST_LANGUAGE_MAP: dict[str, str] = {
    "package.json": "JavaScript/TypeScript",
    "package-lock.json": "JavaScript/TypeScript",
    "yarn.lock": "JavaScript/TypeScript",
    "requirements.txt": "Python",
    "pyproject.toml": "Python",
    "Pipfile": "Python",
    "poetry.lock": "Python",
    "go.mod": "Go",
    "Cargo.toml": "Rust",
    "pom.xml": "Java",
    "build.gradle": "Java",
    "Gemfile": "Ruby",
    "composer.json": "PHP",
}


def classify_target(target: str) -> TargetType:
    """Classify a submitted target as a container/repository or web application."""
    t = target.strip()
    container_type = classify_container_target(t)
    if container_type is not None:
        return container_type
    if Path(t).exists():
        return TargetType.CONTAINER_REPO
    if t.startswith("git@") or t.endswith(".git"):
        return TargetType.CONTAINER_REPO
    parsed = urlparse(t if "://" in t else f"http://{t}")
    host = (parsed.hostname or "").lower()
    if host in {"github.com", "gitlab.com", "bitbucket.org"}:
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            return TargetType.CONTAINER_REPO
    return TargetType.WEB_APPLICATION


def clone_repo_if_remote(target: str) -> tuple[Path, Path | None]:
    """Return (repo_path, temp_dir_to_cleanup). Clones remote Git URLs shallowly."""
    local = Path(target.strip())
    if local.exists():
        return local.resolve(), None
    tmp = Path(tempfile.mkdtemp(prefix="mantis-repo-"))
    dest = tmp / "repo"
    subprocess.run(
        ["git", "clone", "--depth", "1", target.strip(), str(dest)],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=90,
    )
    return dest, tmp


def run_repo_recon(repo_path: Path, original_target: str) -> ReconProfile:
    """Inspect a local repository directory for languages, frameworks, Dockerfiles, and manifests."""
    languages: set[str] = set()
    frameworks: set[str] = set()
    manifests: list[str] = []
    dockerfiles: list[str] = []
    has_compose = False
    notes: list[str] = []

    skip_dirs = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
    ext_lang = {
        ".py": "Python",
        ".js": "JavaScript",
        ".ts": "TypeScript",
        ".tsx": "TypeScript",
        ".go": "Go",
        ".rs": "Rust",
        ".java": "Java",
        ".rb": "Ruby",
        ".php": "PHP",
        ".sh": "Shell",
        ".tf": "Terraform",
        ".yaml": "YAML/K8s",
        ".yml": "YAML/K8s",
    }

    file_count = 0
    for root, dirs, files in os.walk(repo_path):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in files:
            file_count += 1
            fpath = Path(root) / fname
            rel = str(fpath.relative_to(repo_path))
            lower = fname.lower()

            if lower == "dockerfile" or lower.startswith("dockerfile.") or lower.endswith(".dockerfile"):
                dockerfiles.append(rel)
            if "docker-compose" in lower or lower in {"compose.yml", "compose.yaml"}:
                has_compose = True
            if fname in MANIFEST_LANGUAGE_MAP:
                manifests.append(rel)
                languages.add(MANIFEST_LANGUAGE_MAP[fname])

            ext = fpath.suffix.lower()
            if ext in ext_lang:
                languages.add(ext_lang[ext])

            # Lightweight framework hints
            if fname == "package.json":
                try:
                    txt = fpath.read_text(errors="ignore").lower()
                    for fw, label in [("express", "Express"), ("react", "React"), ("next", "Next.js"), ("vue", "Vue"), ("angular", "Angular")]:
                        if f'"{fw}"' in txt:
                            frameworks.add(label)
                except OSError:
                    pass
            elif fname == "requirements.txt":
                try:
                    txt = fpath.read_text(errors="ignore").lower()
                    for fw, label in [("flask", "Flask"), ("django", "Django"), ("fastapi", "FastAPI"), ("sqlalchemy", "SQLAlchemy")]:
                        if fw in txt:
                            frameworks.add(label)
                except OSError:
                    pass

    stack = sorted(languages | frameworks)
    if dockerfiles:
        stack.append("Docker")
    if has_compose:
        stack.append("Docker Compose")

    notes.append(f"Indexed {file_count} files across repository.")
    if dockerfiles:
        notes.append(f"Detected {len(dockerfiles)} Dockerfile(s): {', '.join(dockerfiles[:5])}")

    return ReconProfile(
        target=original_target,
        target_type=TargetType.CONTAINER_REPO,
        detected_stack=stack,
        languages=sorted(languages),
        frameworks=sorted(frameworks),
        manifests=sorted(manifests),
        has_dockerfile=bool(dockerfiles),
        dockerfile_paths=sorted(dockerfiles),
        has_compose=has_compose,
        has_git=(repo_path / ".git").exists(),
        notes=notes,
    )


def run_web_recon(target: str) -> tuple[ReconProfile, list[Finding]]:
    """Run non-intrusive passive HTTP recon: headers, framework fingerprint, robots.txt, TLS check."""
    url = target.strip()
    if "://" not in url:
        url = f"http://{url}"
    parsed = urlparse(url)
    tls_enabled = parsed.scheme.lower() == "https"

    detected_stack: list[str] = []
    frameworks: list[str] = []
    notes: list[str] = []
    sec_headers: dict[str, str | None] = {}
    missing_headers: list[str] = []
    passive_findings: list[Finding] = []
    http_status: int | None = None
    server_header: str | None = None
    robots_present = False
    practice_sig: str | None = None

    with httpx.Client(follow_redirects=True, timeout=15.0, verify=False) as client:
        resp = client.get(url)
        http_status = resp.status_code
        headers_lower = {k.lower(): v for k, v in resp.headers.items()}
        body_lower = resp.text[:40000].lower()

        server_header = headers_lower.get("server")
        if server_header:
            detected_stack.append(f"Server: {server_header}")
        powered_by = headers_lower.get("x-powered-by")
        if powered_by:
            detected_stack.append(f"X-Powered-By: {powered_by}")
            passive_findings.append(
                Finding(
                    id="passive-x-powered-by",
                    scanner="passive-recon",
                    scanners=["passive-recon"],
                    rule_id="MANTIS-HDR-XPOWEREDBY",
                    title=f"Technology Disclosure via X-Powered-By ({powered_by})",
                    severity=Severity.LOW,
                    category="Information Disclosure",
                    description=f"The server advertises its backend technology stack via 'X-Powered-By: {powered_by}'.",
                    location=url,
                    cve_or_cwe="CWE-200",
                    remediation="Disable or strip the X-Powered-By response header (e.g., app.disable('x-powered-by') in Express).",
                    evidence=f"X-Powered-By: {powered_by}",
                )
            )

        # Framework & practice-app fingerprinting
        if "owasp juice shop" in body_lower or "juice-shop" in body_lower:
            practice_sig = "OWASP Juice Shop"
            frameworks.extend(["Angular", "Express/Node.js"])
            detected_stack.append("OWASP Juice Shop")
        elif "damn vulnerable web application" in body_lower or "dvwa" in body_lower:
            practice_sig = "DVWA"
            frameworks.append("PHP")
            detected_stack.append("DVWA")
        if "ng-version" in body_lower or "app-root" in body_lower:
            if "Angular" not in frameworks:
                frameworks.append("Angular")
        if "__next_data__" in body_lower or "/_next/" in body_lower:
            frameworks.append("Next.js")
        if "react" in body_lower and "root" in body_lower and "React" not in frameworks:
            frameworks.append("React")
        if "express" in (powered_by or "").lower() and "Express/Node.js" not in frameworks:
            frameworks.append("Express/Node.js")

        # Security header checks
        for hdr, (sev, title, remediation) in REQUIRED_SECURITY_HEADERS.items():
            val = headers_lower.get(hdr)
            sec_headers[hdr] = val
            if val is None:
                if hdr == "strict-transport-security" and not tls_enabled:
                    missing_headers.append(hdr)
                    notes.append("Target served over plain HTTP (no TLS); HSTS not applicable until HTTPS is enabled.")
                    continue
                missing_headers.append(hdr)
                passive_findings.append(
                    Finding(
                        id=f"passive-missing-{hdr}",
                        scanner="passive-recon",
                        scanners=["passive-recon"],
                        rule_id=f"MANTIS-HDR-{hdr.upper().replace('-', '_')}",
                        title=title,
                        severity=sev,
                        category="Security Misconfiguration",
                        description=f"HTTP response from {url} is missing the '{hdr}' security header.",
                        location=url,
                        cve_or_cwe="CWE-693",
                        remediation=remediation,
                        evidence=f"HTTP {http_status} response lacked '{hdr}' header.",
                    )
                )

        if not tls_enabled:
            passive_findings.append(
                Finding(
                    id="passive-no-tls",
                    scanner="passive-recon",
                    scanners=["passive-recon"],
                    rule_id="MANTIS-TLS-HTTP-ONLY",
                    title="Application Served Over Unencrypted HTTP",
                    severity=Severity.MEDIUM,
                    category="Transport Security",
                    description=f"Target {url} is accessible over plaintext HTTP without TLS encryption.",
                    location=url,
                    cve_or_cwe="CWE-319",
                    remediation="Terminate TLS 1.2+ at the reverse proxy or ingress and redirect all HTTP traffic to HTTPS.",
                    evidence=f"Scheme: {parsed.scheme}",
                )
            )

        # Check robots.txt
        try:
            rb = client.get(f"{parsed.scheme}://{parsed.netloc}/robots.txt", timeout=5.0)
            if rb.status_code == 200 and len(rb.text.strip()) > 0:
                robots_present = True
                disallowed = re.findall(r"(?i)^disallow:\s*(.+)$", rb.text, re.M)
                notes.append(f"robots.txt found ({len(disallowed)} Disallow entries).")
        except Exception:
            pass

    for fw in frameworks:
        if fw not in detected_stack:
            detected_stack.append(fw)

    profile = ReconProfile(
        target=url,
        target_type=TargetType.WEB_APPLICATION,
        detected_stack=detected_stack or ["HTTP Web Application"],
        frameworks=frameworks,
        http_status=http_status,
        server_header=server_header,
        security_headers=sec_headers,
        missing_security_headers=missing_headers,
        robots_txt_present=robots_present,
        tls_enabled=tls_enabled,
        practice_app_signature=practice_sig,
        notes=notes,
    )
    return profile, passive_findings
