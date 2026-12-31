"""Additional tests for CLI commands, container helpers, and risk scoring edge cases."""

from pathlib import Path
from click.testing import CliRunner

from mantis.agent import compute_risk_score
from mantis.cli import main
from mantis.containers import rewrite_target_for_container
from mantis.models import Finding, ScanRecord, ScanStatus, Severity
from mantis.storage import ScanStore


def test_rewrite_target_for_container():
    url, net = rewrite_target_for_container("http://127.0.0.1:3009")
    assert url == "http://127.0.0.1:3009"
    assert net == "host"

    url2, net2 = rewrite_target_for_container("http://localhost:8080")
    assert net2 == "host"

    url3, net3 = rewrite_target_for_container("https://staging.example.org")
    assert net3 == "bridge"


def test_risk_score_caps_at_100():
    many_criticals = [
        Finding(
            id=f"c-{i}",
            scanner="trivy",
            scanners=["trivy"],
            rule_id=f"CVE-2026-000{i}",
            title="Critical issue",
            severity=Severity.CRITICAL,
            category="SCA",
            description="desc",
            location="req.txt",
        )
        for i in range(10)
    ]
    score, rating = compute_risk_score(many_criticals)
    assert score == 100
    assert rating == "CRITICAL"


def test_risk_score_empty_is_low():
    score, rating = compute_risk_score([])
    assert score == 0
    assert rating == "LOW"


def test_risk_score_high_and_medium_thresholds():
    high_f = [
        Finding(
            id="h1",
            scanner="gitleaks",
            scanners=["gitleaks"],
            rule_id="generic-api-key",
            title="Secret",
            severity=Severity.HIGH,
            category="Secrets",
            description="d",
            location="app.py:1",
        )
    ]
    score, rating = compute_risk_score(high_f)
    assert score == 12
    assert rating == "HIGH"

    med_f = [
        Finding(
            id="m1",
            scanner="owasp-zap",
            scanners=["owasp-zap"],
            rule_id="ZAP-10038",
            title="Missing CSP",
            severity=Severity.MEDIUM,
            category="DAST",
            description="d",
            location="http://127.0.0.1:3009",
        )
    ]
    score2, rating2 = compute_risk_score(med_f)
    assert score2 == 5
    assert rating2 == "MEDIUM"


def test_cli_history_report_and_delete(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MANTIS_DATA_DIR", str(tmp_path))
    store = ScanStore()
    store.save_scan(ScanRecord(id="scan-cli999", target="https://example.com", status=ScanStatus.COMPLETED))

    runner = CliRunner()
    res_hist = runner.invoke(main, ["history"])
    assert res_hist.exit_code == 0
    assert "scan-cli999" in res_hist.output

    out_pdf = tmp_path / "out.pdf"
    res_rep = runner.invoke(main, ["report", "scan-cli999", "-o", str(out_pdf)])
    assert res_rep.exit_code == 0
    assert out_pdf.exists()
    assert out_pdf.read_bytes().startswith(b"%PDF-")

    res_del = runner.invoke(main, ["delete", "scan-cli999"])
    assert res_del.exit_code == 0
    assert "Deleted scan-cli999" in res_del.output


def test_cli_delete_missing_returns_nonzero(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("MANTIS_DATA_DIR", str(tmp_path))
    runner = CliRunner()
    res = runner.invoke(main, ["delete", "scan-does-not-exist"])
    assert res.exit_code != 0
