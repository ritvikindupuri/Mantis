import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mantis import agent
from mantis.models import EventType, Finding, ReconProfile, ScanRecord, ScanStatus, Severity, TargetType
from mantis.server import create_app
from mantis.storage import ScanStore


def finding(scanner, rule, severity=Severity.HIGH, cve=None, location="requirements.txt (flask@1.0)"):
    return Finding(
        id=f"{scanner}-{rule}", scanner=scanner, scanners=[scanner], rule_id=rule,
        title=rule, severity=severity, category="test", description="test",
        location=location, cve_or_cwe=cve, remediation="fix", evidence="",
    )


class FakeSession:
    def __init__(self, on_exec, **kwargs):
        self.on_exec = on_exec

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def exec_command(self, scanner, cmd, timeout=240):
        self.on_exec(scanner)
        return 0, scanner


def setup_repo(monkeypatch, tmp_path, events, fail_on=None):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    recon = ReconProfile(
        target=str(tmp_path), target_type=TargetType.CONTAINER_REPO,
        has_dockerfile=True, dockerfile_paths=["Dockerfile"],
    )
    monkeypatch.setattr(agent, "run_repo_recon", lambda *a: recon)

    archive_dir = tmp_path / "archive"
    archive_dir.mkdir()
    archive = archive_dir / "image.tar"
    archive.write_bytes(b"x")
    monkeypatch.setattr(agent, "build_target_image_tar", lambda *a: archive)

    order = ["trivy", "grype", "gitleaks", "semgrep", "hadolint", "dockle"]

    def on_exec(scanner):
        # The previous scanner's normalized snapshot must already have been emitted.
        updates = [e for e in events if e.event_type == EventType.RESULTS_UPDATE]
        assert [e.metadata["scanner"] for e in updates] == order[:order.index(scanner)]
        if scanner == fail_on:
            raise RuntimeError("scanner interrupted")

    monkeypatch.setattr(agent, "EphemeralContainerSession", lambda **kw: FakeSession(on_exec, **kw))
    data = {
        "trivy": [
            finding("trivy", "CVE-2026-0001", Severity.CRITICAL, "CVE-2026-0001"),
            finding("trivy", "TRIVY-LOW", Severity.LOW, location="a"),
        ],
        "grype": [
            finding("grype", "CVE-2026-0001", Severity.CRITICAL, "CVE-2026-0001"),
            finding("grype", "GRYPE-MED", Severity.MEDIUM, location="b"),
        ],
        "gitleaks": [],
        "semgrep": [finding("semgrep", "SEM-1", Severity.HIGH, location="c")],
        "hadolint": [finding("hadolint", "DL1", Severity.INFO, location="d")],
        "dockle": [finding("dockle", "DK1", Severity.LOW, location="e")],
    }
    for scanner, findings in data.items():
        monkeypatch.setattr(agent, f"parse_{scanner}_json", lambda *a, findings=findings: list(findings))
    return order


def test_repo_streams_deduplicated_results_after_each_scanner(monkeypatch, tmp_path):
    events = []
    order = setup_repo(monkeypatch, tmp_path, events)
    record = agent.run_assessment("scan-live", str(tmp_path), True, on_event=events.append)
    assert record.status == ScanStatus.COMPLETED

    updates = [e for e in events if e.event_type == EventType.RESULTS_UPDATE]
    assert [e.metadata["scanner"] for e in updates] == order
    assert [e.metadata["completed_scanners"] for e in updates] == [1, 2, 3, 4, 5, 6]
    assert all(len(e.metadata["planned_scanners"]) == 6 for e in updates)
    assert [e.metadata["summary"]["total_findings"] for e in updates] == [2, 3, 3, 4, 5, 6]

    merged = next(f for f in updates[1].metadata["findings"] if f["cve_or_cwe"] == "CVE-2026-0001")
    assert merged["scanners"] == ["trivy", "grype"]

    last = updates[-1].metadata
    assert last["findings"] == [f.model_dump(mode="json") for f in record.findings]
    assert last["summary"]["severity_counts"] == record.summary.severity_counts
    assert last["summary"]["risk_score"] == record.summary.risk_score
    assert last["summary"]["total_findings"] == record.summary.total_findings
    assert last["summary"]["scanners_executed"] == record.summary.scanners_executed
    assert events.index(updates[-1]) < next(i for i, e in enumerate(events) if e.event_type == EventType.SCAN_SUMMARY)


def test_failed_scan_keeps_previously_streamed_results(monkeypatch, tmp_path):
    events = []
    setup_repo(monkeypatch, tmp_path, events, fail_on="semgrep")
    record = agent.run_assessment("scan-failed", str(tmp_path), True, on_event=events.append)
    assert record.status == ScanStatus.FAILED
    updates = [e for e in events if e.event_type == EventType.RESULTS_UPDATE]
    assert [e.metadata["scanner"] for e in updates] == ["trivy", "grype", "gitleaks"]


@pytest.mark.parametrize("authorized", [True, False])
def test_web_streams_passive_and_zap_results(monkeypatch, authorized):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    target = "http://127.0.0.1:3009" if authorized else "https://example.com"
    passive = finding("passive-recon", "HDR", Severity.MEDIUM, location="headers")
    zap = finding("owasp-zap", "ZAP-1", Severity.HIGH, location="/")
    monkeypatch.setattr(agent, "run_web_recon", lambda t: (
        ReconProfile(target=t, target_type=TargetType.WEB_APPLICATION), [passive]
    ))
    events = []
    captured = {}

    class WebSession(FakeSession):
        def __init__(self, **kwargs):
            captured["work"] = Path(next(iter(kwargs["volumes"])))

            def write_report(scanner):
                (captured["work"] / "zap-report.json").write_text("{}", encoding="utf-8")

            super().__init__(write_report, **kwargs)

        def __exit__(self, *args):
            updates = [e for e in events if e.event_type == EventType.RESULTS_UPDATE]
            assert updates[-1].metadata["scanner"] == "owasp-zap"
            assert {f["rule_id"] for f in updates[-1].metadata["findings"]} == {"HDR", "ZAP-1"}
            return None

    monkeypatch.setattr(agent, "EphemeralContainerSession", lambda **kw: WebSession(**kw))
    monkeypatch.setattr(agent, "parse_zap_json", lambda *a: [zap])

    record = agent.run_assessment("scan-web", target, authorized, on_event=events.append)
    assert record.status == ScanStatus.COMPLETED
    updates = [e for e in events if e.event_type == EventType.RESULTS_UPDATE]
    expected = ["passive-recon", "owasp-zap"] if authorized else ["passive-recon"]
    assert [e.metadata["scanner"] for e in updates] == expected
    assert updates[-1].metadata["findings"] == [f.model_dump(mode="json") for f in record.findings]
    assert updates[-1].metadata["summary"]["risk_score"] == record.summary.risk_score
    if authorized:
        assert updates[-1].metadata["completed_scanners"] == 1
        assert updates[-1].metadata["planned_scanners"] == ["owasp-zap"]


def test_sse_delivers_results_update(monkeypatch, tmp_path):
    events = []
    setup_repo(monkeypatch, tmp_path, events)
    record = agent.run_assessment("scan-sse", str(tmp_path), True, on_event=events.append)
    store = ScanStore(db_path=tmp_path / "stream.db")
    store.save_scan(ScanRecord(id=record.id, target=record.target, status=ScanStatus.COMPLETED))
    for event in events:
        store.append_event(event)

    client = TestClient(create_app(store=store))
    response = client.get(f"/api/scans/{record.id}/stream")
    assert response.status_code == 200
    received = []
    for block in response.text.replace("\r\n", "\n").split("\n\n"):
        lines = block.splitlines()
        if any(line == "event: results_update" for line in lines):
            payload = next(line[len("data:"):].strip() for line in lines if line.startswith("data:"))
            received.append(json.loads(payload))
    assert len(received) == 6
    assert received[-1]["metadata"]["summary"]["total_findings"] == len(record.findings)
