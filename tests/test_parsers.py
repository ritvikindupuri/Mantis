"""Unit tests for all 7 Mantis scanner JSON parsers and cross-scanner deduplication."""

import json

from mantis.models import Severity
from mantis.parsers import (
    deduplicate_and_prioritize,
    parse_dockle_json,
    parse_gitleaks_json,
    parse_grype_json,
    parse_hadolint_json,
    parse_semgrep_json,
    parse_trivy_json,
    parse_zap_json,
)


def test_parse_zap_json():
    payload = json.dumps({
        "site": [{
            "@name": "http://127.0.0.1:3009",
            "alerts": [{
                "pluginid": "10038",
                "name": "Content Security Policy (CSP) Header Not Set",
                "riskcode": "2",
                "cweid": "693",
                "desc": "<p>CSP is not configured.</p>",
                "solution": "<p>Add CSP header.</p>",
                "instances": [{"uri": "http://127.0.0.1:3009/", "method": "GET"}],
            }],
        }]
    })
    findings = parse_zap_json(payload, "http://127.0.0.1:3009")
    assert len(findings) == 1
    assert findings[0].scanner == "owasp-zap"
    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].cve_or_cwe == "CWE-693"
    assert "<p>" not in findings[0].description


def test_parse_trivy_and_grype_deduplication():
    trivy_raw = json.dumps({
        "Results": [{
            "Target": "requirements.txt",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2020-14343",
                "PkgName": "PyYAML",
                "InstalledVersion": "5.3.1",
                "FixedVersion": "5.4",
                "Severity": "CRITICAL",
                "Title": "PyYAML arbitrary code execution",
            }],
            "Misconfigurations": [{
                "ID": "DS002",
                "Title": "Image user should not be root",
                "Severity": "HIGH",
                "Resolution": "Add USER nonroot",
            }],
        }]
    })
    grype_raw = json.dumps({
        "matches": [{
            "vulnerability": {"id": "GHSA-8q59-q68h-6hv4", "severity": "High", "fix": {"versions": ["5.4"]}},
            "relatedVulnerabilities": [{"id": "CVE-2020-14343"}],
            "artifact": {"name": "pyyaml", "version": "5.3.1", "locations": [{"path": "/requirements.txt"}]},
        }]
    })
    trivy_f = parse_trivy_json(trivy_raw)
    grype_f = parse_grype_json(grype_raw)
    assert len(trivy_f) == 2
    assert len(grype_f) == 1
    assert grype_f[0].cve_or_cwe == "CVE-2020-14343"

    deduped = deduplicate_and_prioritize(trivy_f + grype_f)
    assert len(deduped) == 2
    cve_finding = [f for f in deduped if f.cve_or_cwe == "CVE-2020-14343"][0]
    assert set(cve_finding.scanners) == {"trivy", "grype"}
    assert cve_finding.severity == Severity.CRITICAL


def test_parse_gitleaks_redacts_secret():
    raw = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Detected a Generic API Key",
        "File": "app.py",
        "StartLine": 14,
        "Secret": "supersecretvalue1234567890",
    }])
    findings = parse_gitleaks_json(raw)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert "supersecretvalue1234567890" not in findings[0].evidence
    assert "***" in findings[0].evidence


def test_parse_semgrep_json():
    raw = json.dumps({
        "results": [{
            "check_id": "python.lang.security.audit.subprocess-shell-true",
            "path": "app.py",
            "start": {"line": 44},
            "extra": {
                "severity": "ERROR",
                "message": "Avoid shell=True in subprocess calls.",
                "metadata": {"cwe": ["CWE-78"]},
            },
        }]
    })
    findings = parse_semgrep_json(raw)
    assert len(findings) == 1
    assert findings[0].severity == Severity.HIGH
    assert findings[0].cve_or_cwe == "CWE-78"


def test_parse_hadolint_and_dockle_json():
    hl_raw = json.dumps([{"code": "DL3013", "line": 5, "level": "warning", "message": "Pin versions in pip."}])
    hl = parse_hadolint_json(hl_raw, "Dockerfile")
    assert len(hl) == 1
    assert hl[0].severity == Severity.MEDIUM
    assert hl[0].rule_id == "DL3013"

    dk_raw = json.dumps({
        "details": [
            {"code": "CIS-DI-0001", "title": "Create a user for the container", "level": "WARN", "alerts": ["Last user should not be root"]},
            {"code": "CIS-DI-0008", "title": "Confirm safety of setuid/setgid files", "level": "PASS", "alerts": []},
        ]
    })
    dk = parse_dockle_json(dk_raw)
    assert len(dk) == 1
    assert dk[0].rule_id == "CIS-DI-0001"


def test_parse_invalid_or_empty_outputs_safely():
    assert parse_zap_json("", "http://localhost") == []
    assert parse_trivy_json("not json") == []
    assert parse_grype_json("{}") == []
    assert parse_gitleaks_json("[]") == []
    assert parse_semgrep_json("") == []
    assert parse_hadolint_json("") == []
    assert parse_dockle_json("") == []
