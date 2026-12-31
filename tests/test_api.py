"""Integration tests for Mantis FastAPI REST & PDF endpoints."""

from pathlib import Path
from fastapi.testclient import TestClient

from mantis.models import (
    EventType,
    ScanEvent,
    ScanRecord,
    ScanStatus,
    ScanSummary,
    TargetType,
)
from mantis.server import create_app
from mantis.storage import ScanStore


def test_api_health_and_scan_lifecycle(tmp_path: Path):
    store = ScanStore(db_path=tmp_path / "api.db")
    rec = ScanRecord(
        id="scan-api123",
        target="http://127.0.0.1:3009",
        target_type=TargetType.WEB_APPLICATION,
        status=ScanStatus.COMPLETED,
        summary=ScanSummary(
            risk_rating="LOW",
            risk_score=4,
            total_findings=0,
            scanners_executed=["passive-recon"],
            executive_summary="Clean scan.",
        ),
    )
    store.save_scan(rec)
    store.append_event(ScanEvent(scan_id=rec.id, event_type=EventType.PHASE_CHANGE, title="Done", detail="Completed"))

    app = create_app(store=store)
    client = TestClient(app)

    assert client.get("/api/health").json()["status"] == "ok"

    scans = client.get("/api/scans").json()
    assert len(scans) == 1
    assert scans[0]["id"] == "scan-api123"

    detail = client.get("/api/scans/scan-api123")
    assert detail.status_code == 200
    assert detail.json()["target"] == "http://127.0.0.1:3009"

    events = client.get("/api/scans/scan-api123/events")
    assert events.status_code == 200
    assert len(events.json()) == 1

    pdf_resp = client.get("/api/scans/scan-api123/report.pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.headers["content-type"] == "application/pdf"
    assert pdf_resp.content.startswith(b"%PDF-")

    del_resp = client.delete("/api/scans/scan-api123")
    assert del_resp.status_code == 200
    assert client.get("/api/scans/scan-api123").status_code == 404
    assert client.delete("/api/scans/scan-api123").status_code == 404
