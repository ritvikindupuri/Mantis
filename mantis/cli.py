"""Mantis CLI — launch scans, manage scan history, generate PDF reports, and start the dashboard."""

from __future__ import annotations

import json
import uuid
from pathlib import Path

import click
import uvicorn

from mantis.agent import run_assessment
from mantis.containers import REPO_SCANNER_IMAGE, WEB_SCANNER_IMAGE, ensure_toolkit_image, get_docker_client
from mantis.models import EventType, ScanEvent, ScanRecord, ScanStatus
from mantis.pdf_report import generate_pdf_report
from mantis.server import create_app
from mantis.storage import ScanStore
from mantis.verification import (
    expected_token_for_host,
    normalize_host,
    verification_instructions,
    verify_domain_ownership,
)


@click.group()
def main() -> None:
    """Mantis — Autonomous DevSecOps Security-Assessment Orchestrator."""


@main.command()
@click.argument("target")
@click.option("--authorized", is_flag=True, help="Self-attested confirmation that you own or are authorized to assess this target.")
@click.option("--owner-github", default=None, help="GitHub username treated as operator-owned.")
@click.option("--require-verification", is_flag=True, help="Require DNS TXT, /.well-known/mantis-verify.txt, or allowlist verification (rejects --authorized alone).")
@click.option("--verify-token", default=None, help="Expected domain verification token (overrides derived token / MANTIS_VERIFY_TOKEN).")
@click.option("--pdf", "pdf_out", type=click.Path(), default=None, help="Optional output path for the PDF report.")
@click.option("--json-out", is_flag=True, help="Print full scan record as JSON.")
def scan(
    target: str,
    authorized: bool,
    owner_github: str | None,
    require_verification: bool,
    verify_token: str | None,
    pdf_out: str | None,
    json_out: bool,
) -> None:
    """Run an end-to-end Mantis DevSecOps assessment against a repo or web application."""
    store = ScanStore()
    scan_id = f"scan-{uuid.uuid4().hex[:10]}"
    initial = ScanRecord(id=scan_id, target=target.strip(), status=ScanStatus.RUNNING)
    store.save_scan(initial)

    def on_event(ev: ScanEvent) -> None:
        store.append_event(ev)
        if not json_out and ev.event_type in {
            EventType.PHASE_CHANGE,
            EventType.AUTH_DECISION,
            EventType.AGENT_THOUGHT,
            EventType.CONTAINER_LIFECYCLE,
            EventType.COMMAND_START,
            EventType.COMMAND_COMPLETE,
            EventType.SCAN_SUMMARY,
            EventType.ERROR,
        }:
            click.echo(f"[{ev.event_type.value}] {ev.title}")

    rec = run_assessment(
        scan_id=scan_id,
        target=target,
        authorized=authorized,
        owner_github=owner_github,
        require_verification=require_verification,
        verify_token=verify_token,
        on_event=on_event,
    )

    events = store.get_events(scan_id)
    pdf_path = Path(pdf_out) if pdf_out else (store.reports_dir / f"mantis-report-{scan_id}.pdf")
    if rec.status == ScanStatus.COMPLETED:
        generate_pdf_report(rec, events, pdf_path)
        rec.pdf_path = str(pdf_path)
    store.save_scan(rec)

    if json_out:
        click.echo(rec.model_dump_json(indent=2))
    else:
        click.echo("")
        click.echo(f"Scan ID:    {rec.id}")
        click.echo(f"Status:     {rec.status.value}")
        click.echo(f"Risk:       {rec.summary.risk_rating} ({rec.summary.risk_score}/100)")
        click.echo(f"Findings:   {rec.summary.total_findings} {rec.summary.severity_counts}")
        if rec.pdf_path:
            click.echo(f"PDF Report: {rec.pdf_path}")


@main.command()
@click.argument("target")
@click.option("--check", is_flag=True, help="Verify DNS TXT or /.well-known/mantis-verify.txt now instead of only printing instructions.")
@click.option("--method", type=click.Choice(["auto", "dns", "http"]), default="auto", show_default=True, help="Verification method to check.")
@click.option("--token", default=None, help="Optional explicit verification token.")
def verify(target: str, check: bool, method: str, token: str | None) -> None:
    """Print domain ownership verification instructions or verify a public domain."""
    host = normalize_host(target)
    if not host:
        raise click.ClickException(f"Could not extract a hostname from '{target}'.")
    resolved_token = expected_token_for_host(host, explicit_token=token)
    if not check:
        click.echo(verification_instructions(target, resolved_token))
        return
    result = verify_domain_ownership(target, expected_token=resolved_token, method=method)
    if result.verified:
        click.echo(f"VERIFIED ({result.method}): {result.detail}")
        return
    raise click.ClickException(f"NOT VERIFIED: {result.detail}")


@main.command()
def history() -> None:
    """List past Mantis scans stored locally."""
    store = ScanStore()
    scans = store.list_scans(limit=50)
    if not scans:
        click.echo("No scans recorded yet.")
        return
    for s in scans:
        click.echo(f"{s.id}  {s.status.value:<10}  {s.summary.risk_rating:<8}  findings={s.summary.total_findings:<4}  {s.target}")


@main.command()
@click.argument("scan_id")
def delete(scan_id: str) -> None:
    """Delete a scan and its PDF artifact from local history."""
    store = ScanStore()
    if store.delete_scan(scan_id):
        click.echo(f"Deleted {scan_id}")
    else:
        raise click.ClickException(f"Scan '{scan_id}' not found.")


@main.command()
@click.argument("scan_id")
@click.option("-o", "--output", required=True, type=click.Path(), help="Destination PDF file path.")
def report(scan_id: str, output: str) -> None:
    """Generate or export the PDF report for a completed scan."""
    store = ScanStore()
    rec = store.get_scan(scan_id)
    if not rec:
        raise click.ClickException(f"Scan '{scan_id}' not found.")
    events = store.get_events(scan_id)
    out = generate_pdf_report(rec, events, Path(output))
    click.echo(f"Wrote PDF report to {out}")


@main.command("build-images")
def build_images() -> None:
    """Pre-build both ephemeral Mantis Docker scanner images."""
    emit = lambda et, t, d, m: click.echo(f"[{et.value}] {t}")
    client = get_docker_client(autostart=True, emit=emit)
    for img in [REPO_SCANNER_IMAGE, WEB_SCANNER_IMAGE]:
        ensure_toolkit_image(client, img, emit)


@main.command()
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=8765, show_default=True, type=int)
def serve(host: str, port: int) -> None:
    """Launch the Mantis live web dashboard and REST/SSE API."""
    click.echo(f"Starting Mantis dashboard at http://{host}:{port}")
    uvicorn.run(create_app(), host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
