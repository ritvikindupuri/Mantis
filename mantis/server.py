"""FastAPI backend for Mantis: REST API, SSE live event streaming, PDF downloads, and React UI."""

from __future__ import annotations

import asyncio
import json
import threading
import uuid
from pathlib import Path
from typing import AsyncIterator

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from sse_starlette.sse import EventSourceResponse

from mantis.agent import GeminiReasoner, run_assessment
from mantis.models import ScanEvent, ScanRecord, ScanRequest, ScanStatus
from mantis.pdf_report import generate_pdf_report
from mantis.storage import ScanStore

STATIC_DIR = Path(__file__).resolve().parent / "static"


def create_app(store: ScanStore | None = None) -> FastAPI:
    app = FastAPI(
        title="Mantis DevSecOps Assessment Platform",
        version="0.1.0",
        description="Autonomous DevSecOps security-assessment orchestrator with ephemeral Docker scanner toolkits.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )
    scan_store = store or ScanStore()
    app.state.store = scan_store

    def _run_in_background(scan_id: str, req: ScanRequest) -> None:
        def on_event(ev: ScanEvent) -> None:
            scan_store.append_event(ev)

        rec = run_assessment(
            scan_id=scan_id,
            target=req.target,
            authorized=req.authorized,
            owner_github=req.owner_github,
            require_verification=req.require_verification,
            verify_token=req.verify_token,
            on_event=on_event,
        )
        # Generate PDF report upon completion
        if rec.status == ScanStatus.COMPLETED:
            try:
                events = scan_store.get_events(scan_id)
                pdf_file = scan_store.reports_dir / f"mantis-report-{scan_id}.pdf"
                generate_pdf_report(rec, events, pdf_file)
                rec.pdf_path = str(pdf_file)
            except Exception as exc:
                rec.error_message = f"PDF generation warning: {exc}"
        scan_store.save_scan(rec)

    @app.get("/api/health")
    def health() -> dict:
        return {"status": "ok", "service": "mantis", "version": "0.1.0"}

    @app.get("/api/scans")
    def list_scans() -> list[dict]:
        scans = scan_store.list_scans(limit=100)
        return [s.model_dump() for s in scans]

    @app.post("/api/scans", status_code=202)
    def start_scan(req: ScanRequest) -> dict:
        scan_id = f"scan-{uuid.uuid4().hex[:10]}"
        initial = ScanRecord(id=scan_id, target=req.target.strip(), status=ScanStatus.RUNNING)
        initial.summary.ai_provider = GeminiReasoner().provider
        scan_store.save_scan(initial)
        t = threading.Thread(target=_run_in_background, args=(scan_id, req), daemon=True)
        t.start()
        return initial.model_dump()

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str) -> dict:
        rec = scan_store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Scan not found")
        return rec.model_dump()

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str) -> dict:
        current = scan_store.get_scan(scan_id)
        if current and current.status in {ScanStatus.QUEUED, ScanStatus.RUNNING}:
            raise HTTPException(status_code=409, detail="This scan is still running. Delete it after it finishes.")
        deleted = scan_store.delete_scan(scan_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Scan not found")
        return {"deleted": True, "scan_id": scan_id}

    @app.get("/api/scans/{scan_id}/events")
    def get_scan_events(scan_id: str, after_id: int = 0) -> list[dict]:
        rec = scan_store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Scan not found")
        return [e.model_dump() for e in scan_store.get_events(scan_id, after_id=after_id)]

    @app.get("/api/scans/{scan_id}/stream")
    async def stream_scan_events(scan_id: str) -> EventSourceResponse:
        rec = scan_store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Scan not found")

        async def event_generator() -> AsyncIterator[dict]:
            last_id = 0
            while True:
                events = scan_store.get_events(scan_id, after_id=last_id)
                for ev in events:
                    last_id = ev.id or last_id
                    yield {"event": ev.event_type.value, "data": ev.model_dump_json()}
                current = scan_store.get_scan(scan_id)
                if not current or current.status in {ScanStatus.COMPLETED, ScanStatus.FAILED}:
                    # Flush any final events
                    tail = scan_store.get_events(scan_id, after_id=last_id)
                    for ev in tail:
                        last_id = ev.id or last_id
                        yield {"event": ev.event_type.value, "data": ev.model_dump_json()}
                    yield {"event": "done", "data": json.dumps({"status": current.status.value if current else "deleted"})}
                    break
                await asyncio.sleep(0.15)

        return EventSourceResponse(event_generator())

    @app.get("/api/scans/{scan_id}/report.pdf")
    def download_pdf(scan_id: str):
        rec = scan_store.get_scan(scan_id)
        if not rec:
            raise HTTPException(status_code=404, detail="Scan not found")
        pdf_path = Path(rec.pdf_path) if rec.pdf_path else (scan_store.reports_dir / f"mantis-report-{scan_id}.pdf")
        legacy_pdf = bool(
            rec.summary.structured_summary
            and rec.summary.structured_summary.engine == "legacy"
        )
        if not pdf_path.exists() or legacy_pdf:
            events = scan_store.get_events(scan_id)
            generate_pdf_report(rec, events, pdf_path)
            rec.pdf_path = str(pdf_path)
            if legacy_pdf:
                rec.summary.structured_summary.engine = "deterministic-fallback"
            scan_store.save_scan(rec)
        return FileResponse(
            path=str(pdf_path),
            media_type="application/pdf",
            filename=f"mantis-report-{scan_id}.pdf",
        )

    # Serve compiled React frontend static assets
    if (STATIC_DIR / "assets").exists():
        app.mount("/assets", StaticFiles(directory=str(STATIC_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    def spa_fallback(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="Not found")
        index = STATIC_DIR / "index.html"
        if index.exists():
            return FileResponse(str(index))
        return HTMLResponse("<h1>Mantis API running</h1><p>Frontend bundle not built yet.</p>")

    return app


app = create_app()
