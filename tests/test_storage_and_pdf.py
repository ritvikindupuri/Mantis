"""Tests for SQLite ScanStore, offline agent fallback, risk scoring, and PDF generation."""

from pathlib import Path

from mantis.agent import GeminiReasoner, compute_risk_score
from mantis.models import (
    AuthorizationDecision,
    AuthorizationMode,
    EventType,
    Finding,
    ReconProfile,
    ScanEvent,
    ScanRecord,
    ScanStatus,
    ScanSummary,
    Severity,
    TargetType,
)
from mantis.pdf_report import generate_pdf_report
from mantis.recon import run_repo_recon
from mantis.storage import ScanStore


def _sample_record() -> ScanRecord:
    findings = [
        Finding(
            id="f1",
            scanner="trivy",
            scanners=["trivy", "grype"],
            rule_id="CVE-2020-14343",
            title="PyYAML arbitrary code execution",
            severity=Severity.CRITICAL,
            category="Dependency Vulnerability (SCA)",
            description="Unsafe YAML loader vulnerability.",
            location="requirements.txt (PyYAML@5.3.1)",
            cve_or_cwe="CVE-2020-14343",
            remediation="Upgrade PyYAML to 5.4+.",
        ),
        Finding(
            id="f2",
            scanner="hadolint",
            scanners=["hadolint"],
            rule_id="DL3013",
            title="Pin pip versions",
            severity=Severity.MEDIUM,
            category="Container Hardening",
            description="Unpinned pip package installation.",
            location="Dockerfile:5",
            remediation="Pin explicit versions.",
        ),
    ]
    return ScanRecord(
        id="scan-test001",
        target="/tmp/demo-repo",
        target_type=TargetType.CONTAINER_REPO,
        status=ScanStatus.COMPLETED,
        duration_seconds=12.4,
        authorization=AuthorizationDecision(
            allowed_active=True,
            mode=AuthorizationMode.OWNED_REPOSITORY,
            reason="Local repo path authorized.",
            target_normalized="/tmp/demo-repo",
        ),
        recon=ReconProfile(
            target="/tmp/demo-repo",
            target_type=TargetType.CONTAINER_REPO,
            detected_stack=["Python", "Flask", "Docker"],
            languages=["Python"],
            frameworks=["Flask"],
            has_dockerfile=True,
            dockerfile_paths=["Dockerfile"],
        ),
        summary=ScanSummary(
            risk_rating="CRITICAL",
            risk_score=30,
            total_findings=2,
            severity_counts={"CRITICAL": 1, "HIGH": 0, "MEDIUM": 1, "LOW": 0, "INFO": 0},
            scanners_executed=["trivy", "grype", "hadolint"],
            executive_summary="Sample assessment summary.",
            top_priorities=["[CRITICAL] PyYAML arbitrary code execution — Upgrade PyYAML to 5.4+."],
        ),
        findings=findings,
    )


def test_store_crud_and_delete_removes_pdf(tmp_path: Path):
    store = ScanStore(db_path=tmp_path / "test.db")
    rec = _sample_record()
    pdf_file = store.reports_dir / "test.pdf"
    generate_pdf_report(rec, [], pdf_file)
    assert pdf_file.exists()
    assert pdf_file.read_bytes().startswith(b"%PDF-")

    rec.pdf_path = str(pdf_file)
    store.save_scan(rec)
    store.append_event(ScanEvent(scan_id=rec.id, event_type=EventType.AGENT_THOUGHT, title="Planned scan", detail="Running Trivy"))

    loaded = store.get_scan(rec.id)
    assert loaded is not None
    assert loaded.summary.total_findings == 2
    assert len(store.list_scans()) == 1
    assert len(store.get_events(rec.id)) == 1

    assert store.delete_scan(rec.id) is True
    assert store.get_scan(rec.id) is None
    assert not pdf_file.exists()
    assert store.delete_scan("nonexistent") is False


def test_risk_score_and_offline_reasoner(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    rec = _sample_record()
    score, rating = compute_risk_score(rec.findings)
    assert score == 30
    assert rating == "CRITICAL"

    reasoner = GeminiReasoner()
    assert reasoner.provider == "deterministic-fallback"
    thought = reasoner.plan_thought(rec.recon, rec.authorization, ["trivy", "grype"])
    assert "trivy" in thought.lower()
    summary, priorities = reasoner.summarize(rec.recon, rec.authorization, rec.findings, ["trivy", "grype"])
    assert "2 unique finding" in summary
    assert len(priorities) == 2


def test_repo_recon_detects_stack(tmp_path: Path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.11-slim\n")
    (tmp_path / "requirements.txt").write_text("flask==2.0.1\n")
    (tmp_path / "app.py").write_text("print('hi')\n")
    profile = run_repo_recon(tmp_path, str(tmp_path))
    assert profile.has_dockerfile is True
    assert "Python" in profile.languages
    assert "Flask" in profile.frameworks
    assert "Docker" in profile.detected_stack
