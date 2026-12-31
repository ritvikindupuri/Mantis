"""Parsers for OWASP ZAP, Trivy, Grype, Gitleaks, Semgrep, Hadolint, and Dockle JSON outputs."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from mantis.models import Finding, SEVERITY_ORDER, Severity


def _make_id(scanner: str, rule_id: str, location: str, title: str) -> str:
    raw = f"{scanner}|{rule_id}|{location}|{title}".encode()
    return f"{scanner}-{hashlib.sha1(raw).hexdigest()[:10]}"


def _norm_severity(val: str | int | None) -> Severity:
    if val is None:
        return Severity.INFO
    s = str(val).strip().upper()
    if s in {"CRITICAL", "FATAL"}:
        return Severity.CRITICAL
    if s in {"HIGH", "ERROR", "3"}:
        return Severity.HIGH
    if s in {"MEDIUM", "MODERATE", "WARN", "WARNING", "2"}:
        return Severity.MEDIUM
    if s in {"LOW", "1", "STYLE"}:
        return Severity.LOW
    return Severity.INFO


def _extract_json(raw: str) -> Any:
    """Parse JSON safely even if a scanner prints banner lines before/after the JSON payload."""
    text = raw.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    for open_ch, close_ch in [("{", "}"), ("[", "]")]:
        start = text.find(open_ch)
        end = text.rfind(close_ch)
        if start != -1 and end > start:
            try:
                return json.loads(text[start : end + 1])
            except json.JSONDecodeError:
                continue
    return None


def parse_zap_json(raw: str, target_url: str) -> list[Finding]:
    """Parse OWASP ZAP baseline/automation JSON report."""
    data = _extract_json(raw)
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    for site in data.get("site", []) or []:
        site_name = site.get("@name") or target_url
        for alert in site.get("alerts", []) or []:
            riskcode = str(alert.get("riskcode", "0"))
            sev = _norm_severity(riskcode)
            rule_id = f"ZAP-{alert.get('pluginid', 'UNKNOWN')}"
            title = alert.get("name") or alert.get("alert") or "OWASP ZAP Alert"
            cwe = alert.get("cweid")
            cwe_str = f"CWE-{cwe}" if cwe and str(cwe) not in {"-1", "0"} else None
            instances = alert.get("instances") or []
            loc = instances[0].get("uri", site_name) if instances else site_name
            desc = re.sub(r"<[^>]+>", "", str(alert.get("desc", ""))).strip()
            sol = re.sub(r"<[^>]+>", "", str(alert.get("solution", ""))).strip()
            ev = ""
            if instances:
                ev = f"{instances[0].get('method', 'GET')} {loc} ({len(instances)} instance(s))"
            findings.append(
                Finding(
                    id=_make_id("owasp-zap", rule_id, loc, title),
                    scanner="owasp-zap",
                    scanners=["owasp-zap"],
                    rule_id=rule_id,
                    title=title,
                    severity=sev,
                    category="Web DAST",
                    description=desc[:600],
                    location=loc,
                    cve_or_cwe=cwe_str,
                    remediation=sol[:500],
                    evidence=ev[:300],
                )
            )
    return findings


def parse_trivy_json(raw: str) -> list[Finding]:
    """Parse Trivy fs/config JSON output (vulnerabilities, misconfigurations, secrets)."""
    data = _extract_json(raw)
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    for res in data.get("Results", []) or []:
        target = res.get("Target", "repository")
        for vuln in res.get("Vulnerabilities", []) or []:
            cve = vuln.get("VulnerabilityID", "TRIVY-VULN")
            pkg = vuln.get("PkgName", "package")
            installed = vuln.get("InstalledVersion", "")
            fixed = vuln.get("FixedVersion", "")
            title = vuln.get("Title") or f"{cve} in {pkg} ({installed})"
            remediation = (
                f"Upgrade {pkg} from {installed} to {fixed}."
                if fixed
                else f"Review advisory for {cve} in {pkg} and apply upstream patch or mitigation."
            )
            findings.append(
                Finding(
                    id=_make_id("trivy", cve, f"{target}:{pkg}", title),
                    scanner="trivy",
                    scanners=["trivy"],
                    rule_id=cve,
                    title=title[:180],
                    severity=_norm_severity(vuln.get("Severity")),
                    category="Dependency Vulnerability (SCA)",
                    description=(vuln.get("Description") or title)[:600],
                    location=f"{target} ({pkg}@{installed})",
                    cve_or_cwe=cve,
                    remediation=remediation,
                    evidence=f"Package: {pkg} {installed} -> Fixed: {fixed or 'unpatched'}",
                )
            )
        for sec in res.get("Secrets", []) or []:
            sid = sec.get("RuleID") or "TRIVY-SECRET"
            start = sec.get("StartLine")
            loc = f"{target}:{start}" if start else target
            title = sec.get("Title") or sid
            findings.append(
                Finding(
                    id=_make_id("trivy", sid, loc, title),
                    scanner="trivy",
                    scanners=["trivy"],
                    rule_id=sid,
                    title=f"Secret in image: {title}"[:180],
                    severity=_norm_severity(sec.get("Severity")),
                    category="Secret Exposure",
                    description="Trivy detected a credential or secret embedded in the image layer. The secret value is not recorded.",
                    location=loc,
                    cve_or_cwe="CWE-798",
                    remediation="Remove the secret from the image, rebuild it, and rotate the exposed credential.",
                    evidence=f"Rule: {sid} | Category: {sec.get('Category', 'secret')} | Value redacted",
                )
            )
        for mis in res.get("Misconfigurations", []) or []:
            mid = mis.get("ID") or mis.get("AVDID") or "TRIVY-MISCONFIG"
            title = mis.get("Title") or mid
            findings.append(
                Finding(
                    id=_make_id("trivy", mid, target, title),
                    scanner="trivy",
                    scanners=["trivy"],
                    rule_id=mid,
                    title=title[:180],
                    severity=_norm_severity(mis.get("Severity")),
                    category="IaC / Container Misconfiguration",
                    description=(mis.get("Description") or mis.get("Message") or title)[:600],
                    location=target,
                    cve_or_cwe=mid,
                    remediation=(mis.get("Resolution") or "")[:500],
                    evidence=(mis.get("Message") or "")[:300],
                )
            )
    return findings


def parse_grype_json(raw: str) -> list[Finding]:
    """Parse Anchore Grype JSON output."""
    data = _extract_json(raw)
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    for match in data.get("matches", []) or []:
        vuln = match.get("vulnerability", {}) or {}
        art = match.get("artifact", {}) or {}
        cve = vuln.get("id", "GRYPE-VULN")
        if not str(cve).upper().startswith("CVE-"):
            for rel in match.get("relatedVulnerabilities", []) or []:
                rid = str(rel.get("id", ""))
                if rid.upper().startswith("CVE-"):
                    cve = rid
                    break
        pkg = art.get("name", "package")
        ver = art.get("version", "")
        fix_versions = (vuln.get("fix", {}) or {}).get("versions") or []
        fixed = ", ".join(fix_versions[:3])
        locs = art.get("locations") or []
        loc_path = locs[0].get("path", "repository") if locs else "repository"
        title = f"{cve} in {pkg} ({ver})"
        remediation = (
            f"Upgrade {pkg} to {fixed}."
            if fixed
            else f"Pin or replace {pkg} ({ver}) to remediate {cve}."
        )
        findings.append(
            Finding(
                id=_make_id("grype", cve, f"{loc_path}:{pkg}", title),
                scanner="grype",
                scanners=["grype"],
                rule_id=cve,
                title=title[:180],
                severity=_norm_severity(vuln.get("severity")),
                category="Dependency Vulnerability (SCA)",
                description=(vuln.get("description") or title)[:600],
                location=f"{loc_path} ({pkg}@{ver})",
                cve_or_cwe=cve,
                remediation=remediation,
                evidence=f"Package: {pkg} {ver} ({art.get('type', 'pkg')})",
            )
        )
    return findings


def parse_gitleaks_json(raw: str) -> list[Finding]:
    """Parse Gitleaks JSON report."""
    data = _extract_json(raw)
    if not isinstance(data, list):
        return []
    findings: list[Finding] = []
    for item in data:
        rule_id = item.get("RuleID", "GITLEAKS-SECRET")
        fpath = item.get("File", "repository")
        line = item.get("StartLine", 1)
        desc = item.get("Description", "Hardcoded secret detected")
        # Redact secret value in evidence so reports never leak raw credentials
        secret_preview = str(item.get("Secret", ""))
        redacted = f"{secret_preview[:4]}...***" if len(secret_preview) > 6 else "***"
        findings.append(
            Finding(
                id=_make_id("gitleaks", rule_id, f"{fpath}:{line}", desc),
                scanner="gitleaks",
                scanners=["gitleaks"],
                rule_id=rule_id,
                title=f"Hardcoded Secret Detected: {desc}",
                severity=Severity.HIGH,
                category="Secret Exposure",
                description=f"Gitleaks rule '{rule_id}' matched a potential credential in {fpath} at line {line}.",
                location=f"{fpath}:{line}",
                cve_or_cwe="CWE-798",
                remediation="Revoke and rotate the credential immediately, move secrets to a secret manager or environment variables, and scrub git history.",
                evidence=f"Rule: {rule_id} | Redacted match: {redacted}",
            )
        )
    return findings


def parse_semgrep_json(raw: str) -> list[Finding]:
    """Parse Semgrep JSON output."""
    data = _extract_json(raw)
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    for res in data.get("results", []) or []:
        check_id = res.get("check_id", "SEMGREP-RULE")
        extra = res.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        path = res.get("path", "repository")
        line = (res.get("start", {}) or {}).get("line", 1)
        msg = extra.get("message", check_id)
        sev = _norm_severity(extra.get("severity"))
        if sev == Severity.HIGH and str(meta.get("impact", "")).upper() == "HIGH":
            sev = Severity.HIGH
        cwe = meta.get("cwe")
        cwe_str = cwe[0] if isinstance(cwe, list) and cwe else (str(cwe) if cwe else None)
        short_rule = check_id.split(".")[-1].replace("-", " ").replace("_", " ").title()
        findings.append(
            Finding(
                id=_make_id("semgrep", check_id, f"{path}:{line}", short_rule),
                scanner="semgrep",
                scanners=["semgrep"],
                rule_id=check_id,
                title=f"SAST: {short_rule}",
                severity=sev,
                category="Static Application Security (SAST)",
                description=msg[:600],
                location=f"{path}:{line}",
                cve_or_cwe=cwe_str,
                remediation="Refactor the flagged code pattern using parameterized APIs, safe defaults, or input validation per rule guidance.",
                evidence=f"Rule: {check_id} at {path}:{line}",
            )
        )
    return findings


def parse_hadolint_json(raw: str, dockerfile_rel: str = "Dockerfile") -> list[Finding]:
    """Parse Hadolint JSON output."""
    data = _extract_json(raw)
    if not isinstance(data, list):
        return []
    findings: list[Finding] = []
    for item in data:
        code = item.get("code", "DL0000")
        line = item.get("line", 1)
        msg = item.get("message", "Dockerfile best-practice violation")
        level = item.get("level", "warning")
        sev = Severity.HIGH if level == "error" else (Severity.MEDIUM if level == "warning" else Severity.LOW)
        findings.append(
            Finding(
                id=_make_id("hadolint", code, f"{dockerfile_rel}:{line}", msg),
                scanner="hadolint",
                scanners=["hadolint"],
                rule_id=code,
                title=f"Dockerfile {code}: {msg[:110]}",
                severity=sev,
                category="Container Hardening",
                description=msg[:600],
                location=f"{dockerfile_rel}:{line}",
                cve_or_cwe=code,
                remediation=f"Update {dockerfile_rel} line {line} to comply with Hadolint rule {code}.",
                evidence=f"Line {line} ({level}): {msg[:200]}",
            )
        )
    return findings


def parse_dockle_json(raw: str) -> list[Finding]:
    """Parse Dockle CIS container benchmark JSON output."""
    data = _extract_json(raw)
    if not isinstance(data, dict):
        return []
    findings: list[Finding] = []
    for detail in data.get("details", []) or []:
        code = detail.get("code", "CIS-DI")
        title = detail.get("title", code)
        level = detail.get("level", "INFO")
        if str(level).upper() in {"PASS", "SKIP", "IGNORE"}:
            continue
        alerts = detail.get("alerts") or []
        sev = _norm_severity(level)
        findings.append(
            Finding(
                id=_make_id("dockle", code, "container-image", title),
                scanner="dockle",
                scanners=["dockle"],
                rule_id=code,
                title=f"CIS Benchmark {code}: {title}",
                severity=sev,
                category="Container Image CIS Benchmark",
                description="; ".join(str(a) for a in alerts[:4])[:600] or title,
                location="Container Image",
                cve_or_cwe=code,
                remediation=f"Harden the container image to satisfy Dockle/CIS check {code} ({title}).",
                evidence="; ".join(str(a) for a in alerts[:2])[:300],
            )
        )
    return findings


def deduplicate_and_prioritize(findings: list[Finding]) -> list[Finding]:
    """Merge duplicate findings across scanners (e.g., Trivy + Grype same CVE/package) and sort by severity."""
    merged: dict[str, Finding] = {}
    for f in findings:
        # Build canonical dedup key: for CVEs, key on CVE + package token; otherwise rule_id + location
        if f.cve_or_cwe and f.cve_or_cwe.upper().startswith(("CVE-", "GHSA-")):
            # Image scans add a "(debian 10.9)" suffix before the package, so use the last "(package@version)" group.
            pkg_matches = re.findall(r"\(([^@()]+)@[^()]*\)", f.location)
            if pkg_matches:
                pkg = pkg_matches[-1].strip().lower()
            else:
                pkg_match = re.search(r"\(([^@)]+)", f.location)
                pkg = pkg_match.group(1).lower() if pkg_match else f.location.lower()
            key = f"cve:{f.cve_or_cwe.upper()}:{pkg}"
        else:
            key = f"rule:{f.rule_id.upper()}:{f.location.lower()}"

        if key in merged:
            existing = merged[key]
            for sc in f.scanners or [f.scanner]:
                if sc not in existing.scanners:
                    existing.scanners.append(sc)
            # Keep higher severity if scanners disagree
            if SEVERITY_ORDER[f.severity] < SEVERITY_ORDER[existing.severity]:
                existing.severity = f.severity
            if len(f.remediation) > len(existing.remediation):
                existing.remediation = f.remediation
        else:
            copy = f.model_copy(deep=True)
            if not copy.scanners:
                copy.scanners = [copy.scanner]
            merged[key] = copy

    result = list(merged.values())
    result.sort(key=lambda x: (SEVERITY_ORDER[x.severity], x.scanner, x.rule_id, x.location))
    return result
