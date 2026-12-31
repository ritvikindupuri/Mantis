import json
import shutil
import subprocess

import httpx
import pytest
from fastapi.testclient import TestClient

from mantis import agent
from mantis.agent import GeminiReasoner
from mantis.executive_summary import parse_structured_summary
from mantis.models import AuthorizationMode, ScanStatus
from mantis.pdf_report import generate_pdf_report
from mantis.server import create_app
from mantis.storage import ScanStore
from tests.test_live_results import setup_repo
from tests.test_storage_and_pdf import _sample_record

VALID = {
    "verdict": "Critical issues need your immediate attention.",
    "key_points": [
        "1 critical PyYAML vulnerability needs an upgrade.",
        "1 medium-severity container issue affects Docker.",
        "2 unique findings were reported overall.",
    ],
    "top_fixes": ["Upgrade PyYAML", "Pin package installation versions"],
    "details": "The assessment identified two issues. Upgrade PyYAML first, then pin the container package versions.",
}


def run_summary(rec, reasoner=None):
    reasoner = reasoner or GeminiReasoner()
    return reasoner.summarize_structured(rec.recon, rec.authorization, rec.findings, ["trivy"])[0]


def mock_gemini(monkeypatch, responses, requests=None):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")
    remaining = iter(responses)

    def post(self, url, json=None, **kwargs):
        if requests is not None:
            requests.append(json)
        response = next(remaining)
        parts = response if isinstance(response, list) else [{"text": response}]
        return httpx.Response(200, json={"candidates": [{"content": {"parts": parts}}]})

    monkeypatch.setattr(httpx.Client, "post", post)


def test_gemini_returns_validated_structured_summary(monkeypatch):
    requests = []
    data = dict(VALID)
    data["details"] = "The assessment of " + chr(96) + "/tmp/demo-repo" + chr(96) + " found two issues."
    serialized = json.dumps(data)
    mock_gemini(monkeypatch, [[{"thought": True, "text": "internal"}, {"text": serialized[:20]}, {"text": serialized[20:]}]], requests)
    result = run_summary(_sample_record())
    assert result.verdict == VALID["verdict"]
    assert result.key_points == VALID["key_points"]
    assert result.top_fixes == VALID["top_fixes"]
    assert result.details == "The assessment of demo-repo found two issues."
    assert result.engine.startswith("gemini:")
    assert [s.value for s in result.key_point_severities] == ["CRITICAL", "MEDIUM", "CRITICAL"]
    assert requests[0]["generationConfig"]["responseMimeType"] == "application/json"


@pytest.mark.parametrize("change", [
    {"verdict": "one two three four five six seven eight nine ten eleven twelve thirteen"},
    {"verdict": "Fix these issues. Then scan again."},
    {"key_points": ["Only one point"]},
    {"key_points": ["a", "b", "one two three four five six seven eight nine ten eleven twelve thirteen"]},
    {"key_points": ["a", 2, "b"]},
    {"top_fixes": ["a", "b", "c", "d"]},
    {"details": ""},
    {"details": ["not text"]},
])
def test_invalid_gemini_fields_fall_back(monkeypatch, change):
    invalid = json.dumps({**VALID, **change})
    mock_gemini(monkeypatch, [invalid, invalid])
    result = run_summary(_sample_record())
    assert result.engine == "deterministic-fallback"
    assert result.verdict == "Critical security issues need your immediate attention."
    assert len(result.key_points) == 3


@pytest.mark.parametrize("raw", ["not json", "[]", "{}", None])
def test_non_structured_response_is_rejected(raw):
    assert parse_structured_summary(raw) is None


def test_invalid_response_can_retry_and_fenced_json_is_supported(monkeypatch):
    fence = chr(96) * 3
    mock_gemini(monkeypatch, ["truncated", fence + "json\n" + json.dumps(VALID) + "\n" + fence])
    assert run_summary(_sample_record()).engine.startswith("gemini:")


def test_network_failure_uses_fallback(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")

    def fail(*args, **kwargs):
        raise httpx.ConnectError("offline")

    monkeypatch.setattr(httpx.Client, "post", fail)
    assert run_summary(_sample_record()).engine == "deterministic-fallback"


@pytest.mark.parametrize("mode", ["issues", "clean", "passive"])
def test_deterministic_structured_summary(monkeypatch, mode):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    rec = _sample_record()
    if mode == "clean":
        rec.findings = []
    if mode == "passive":
        rec.authorization.allowed_active = False
        rec.authorization.mode = AuthorizationMode.PASSIVE_RECON_ONLY
    result = run_summary(rec)
    assert result.engine == "deterministic-fallback"
    assert len(result.verdict.split()) <= 12
    assert len(result.key_points) == 3
    assert all(len(p.split()) <= 12 for p in result.key_points)
    assert len(result.key_point_severities) == 3
    assert len(result.top_fixes) <= 3
    assert "/tmp/demo-repo" not in result.details
    assert chr(96) not in result.details
    if mode == "clean":
        assert result.top_fixes == []
        assert "No security issues" in result.verdict
    if mode == "passive":
        assert "passive" in result.details.lower()


def test_assessment_persists_structured_summary(monkeypatch, tmp_path):
    events = []
    setup_repo(monkeypatch, tmp_path, events)
    record = agent.run_assessment("scan-summary", str(tmp_path), True, on_event=events.append)
    assert record.status == ScanStatus.COMPLETED
    structured = record.summary.structured_summary
    assert structured is not None
    assert record.summary.executive_summary == structured.details
    store = ScanStore(db_path=tmp_path / "scans.db")
    store.save_scan(record)
    assert store.get_scan(record.id).summary.structured_summary == structured


def pdf_text(path):
    if not shutil.which("pdftotext"):
        pytest.skip("pdftotext is not installed")
    return " ".join(subprocess.check_output(["pdftotext", str(path), "-"], text=True).split())


@pytest.mark.parametrize("legacy", [False, True])
def test_saved_and_legacy_summaries_in_api_and_pdf(tmp_path, legacy):
    rec = _sample_record()
    if legacy:
        rec.summary.executive_summary = "Original summary for " + chr(96) + "/tmp/demo-repo" + chr(96) + " remains available."
    else:
        rec.summary.structured_summary = parse_structured_summary(json.dumps(VALID))
        rec.summary.executive_summary = VALID["details"]

    store = ScanStore(db_path=tmp_path / "saved.db")
    store.save_scan(rec)
    client = TestClient(create_app(store=store))
    response = client.get(f"/api/scans/{rec.id}")
    assert response.status_code == 200
    summary = response.json()["summary"]
    structured = summary["structured_summary"]
    assert structured["verdict"]
    assert len(structured["key_points"]) == 3

    path = tmp_path / "report.pdf"
    generate_pdf_report(rec, [], path)
    text = pdf_text(path)
    positions = [
        text.index(structured["verdict"]),
        text.index(structured["key_points"][0]),
        text.index("Top Fixes"),
        text.index(structured["top_fixes"][0]),
        text.index("Full Details"),
        text.index(structured["details"]),
    ]
    assert positions == sorted(positions)
    if legacy:
        assert summary["executive_summary"] == rec.summary.executive_summary
        assert structured["details"] == "Original summary for demo-repo remains available."


def test_negated_severity_is_not_colored_as_critical():
    from mantis.executive_summary import assign_severities

    summary = parse_structured_summary(json.dumps({
        **VALID,
        "key_points": [
            "No critical or high severity issues were found.",
            "One medium-severity container issue was found.",
            "Two unique findings were reported overall.",
        ],
    }))
    result = assign_severities(summary, [])
    assert result.key_point_severities[0].value == "INFO"
    assert result.key_point_severities[1].value == "MEDIUM"
