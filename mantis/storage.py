"""SQLite persistence for Mantis scan history, events, findings, and PDF artifacts."""

from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path

from mantis.executive_summary import structured_for_record
from mantis.models import (
    AuthorizationDecision,
    EventType,
    Finding,
    ReconProfile,
    ScanEvent,
    ScanRecord,
    ScanStatus,
    ScanSummary,
    TargetType,
)


def default_data_dir() -> Path:
    custom = os.environ.get("MANTIS_DATA_DIR")
    if custom:
        p = Path(custom)
    else:
        p = Path.cwd() / ".mantis"
    p.mkdir(parents=True, exist_ok=True)
    return p


class ScanStore:
    def __init__(self, db_path: Path | None = None) -> None:
        base = default_data_dir()
        self.db_path = db_path or (base / "mantis.db")
        self.reports_dir = self.db_path.parent / "reports"
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    target_type TEXT,
                    status TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    duration_seconds REAL,
                    authorization_json TEXT,
                    recon_json TEXT,
                    summary_json TEXT,
                    findings_json TEXT,
                    pdf_path TEXT,
                    error_message TEXT
                );
                CREATE TABLE IF NOT EXISTS scan_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    metadata_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_scan_id ON scan_events(scan_id, id);
                """
            )

    def save_scan(self, record: ScanRecord) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO scans (
                    id, target, target_type, status, created_at, started_at, completed_at,
                    duration_seconds, authorization_json, recon_json, summary_json,
                    findings_json, pdf_path, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    target_type=excluded.target_type,
                    status=excluded.status,
                    started_at=excluded.started_at,
                    completed_at=excluded.completed_at,
                    duration_seconds=excluded.duration_seconds,
                    authorization_json=excluded.authorization_json,
                    recon_json=excluded.recon_json,
                    summary_json=excluded.summary_json,
                    findings_json=excluded.findings_json,
                    pdf_path=excluded.pdf_path,
                    error_message=excluded.error_message
                """,
                (
                    record.id,
                    record.target,
                    record.target_type.value if record.target_type else None,
                    record.status.value,
                    record.created_at,
                    record.started_at,
                    record.completed_at,
                    record.duration_seconds,
                    record.authorization.model_dump_json() if record.authorization else None,
                    record.recon.model_dump_json() if record.recon else None,
                    record.summary.model_dump_json(),
                    json.dumps([f.model_dump() for f in record.findings]),
                    record.pdf_path,
                    record.error_message,
                ),
            )

    def append_event(self, event: ScanEvent) -> ScanEvent:
        with self._conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_events (scan_id, timestamp, event_type, title, detail, metadata_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event.scan_id,
                    event.timestamp,
                    event.event_type.value,
                    event.title,
                    event.detail,
                    json.dumps(event.metadata),
                ),
            )
            event.id = int(cur.lastrowid)
        return event

    def _row_to_record(self, row: sqlite3.Row) -> ScanRecord:
        record = ScanRecord(
            id=row["id"],
            target=row["target"],
            target_type=TargetType(row["target_type"]) if row["target_type"] else None,
            status=ScanStatus(row["status"]),
            created_at=row["created_at"],
            started_at=row["started_at"],
            completed_at=row["completed_at"],
            duration_seconds=row["duration_seconds"],
            authorization=AuthorizationDecision.model_validate_json(row["authorization_json"])
            if row["authorization_json"]
            else None,
            recon=ReconProfile.model_validate_json(row["recon_json"]) if row["recon_json"] else None,
            summary=ScanSummary.model_validate_json(row["summary_json"]) if row["summary_json"] else ScanSummary(),
            findings=[Finding.model_validate(x) for x in json.loads(row["findings_json"] or "[]")],
            pdf_path=row["pdf_path"],
            error_message=row["error_message"],
        )
        record.summary.structured_summary = structured_for_record(record)
        return record

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        with self._conn() as conn:
            row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            return self._row_to_record(row) if row else None

    def list_scans(self, limit: int = 50) -> list[ScanRecord]:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM scans ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
            return [self._row_to_record(r) for r in rows]

    def get_events(self, scan_id: str, after_id: int = 0) -> list[ScanEvent]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM scan_events WHERE scan_id = ? AND id > ? ORDER BY id ASC",
                (scan_id, after_id),
            ).fetchall()
            return [
                ScanEvent(
                    id=r["id"],
                    scan_id=r["scan_id"],
                    timestamp=r["timestamp"],
                    event_type=EventType(r["event_type"]),
                    title=r["title"],
                    detail=r["detail"],
                    metadata=json.loads(r["metadata_json"] or "{}"),
                )
                for r in rows
            ]

    def delete_scan(self, scan_id: str) -> bool:
        rec = self.get_scan(scan_id)
        if not rec:
            return False
        if rec.pdf_path:
            pdf = Path(rec.pdf_path)
            if pdf.exists():
                pdf.unlink(missing_ok=True)
        with self._conn() as conn:
            conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return True
