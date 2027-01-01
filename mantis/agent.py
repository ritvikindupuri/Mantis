"""Autonomous DevSecOps Agent Loop (Gemini API with deterministic offline fallback)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable

import httpx
import logging

log = logging.getLogger("mantis.gemini")

from mantis.auth_gate import evaluate_authorization
from mantis.container_flow import (
    image_recon,
    inspect_runtime_container,
    run_image_scanners,
    runtime_recon,
)
from mantis.image_scan import assign_layers, container_posture, prepare_image_archive
from mantis.runtime_checks import evaluate_runtime
from mantis.containers import (
    EphemeralContainerSession,
    REPO_SCANNER_IMAGE,
    WEB_SCANNER_IMAGE,
    build_target_image_tar,
    cleanup_temp_directory,
    LifecycleStep,
    rewrite_target_for_container,
)
from mantis.models import (
    AuthorizationDecision,
    EventType,
    Finding,
    ReconProfile,
    ScanEvent,
    ScanRecord,
    ScanStatus,
    ScanSummary,
    Severity,
    StructuredSummary,
    TargetType,
    utc_now_iso,
)
from mantis.executive_summary import (
    assign_severities,
    build_prompt,
    fallback_summary,
    parse_structured_summary,
)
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
from mantis.recon import classify_target, clone_repo_if_remote, run_repo_recon, run_web_recon


class GeminiReasoner:
    """Calls Google Gemini when GEMINI_API_KEY is configured, else uses deterministic security reasoning."""

    def __init__(self) -> None:
        self.api_key = os.environ.get("GEMINI_API_KEY", "").strip()
        self.model = os.environ.get("MANTIS_GEMINI_MODEL", "gemini-3.5-flash-lite")
        self.provider = f"gemini:{self.model}" if self.api_key else "deterministic-fallback"

    def _call_gemini(self, prompt: str, json_output: bool = False) -> str | None:
        if not self.api_key:
            return None
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"
        config: dict = {"temperature": 0.2, "maxOutputTokens": 1200 if json_output else 450}
        if json_output:
            config = {
                "temperature": 0.2,
                "maxOutputTokens": 2048,
                "responseMimeType": "application/json",
                "responseSchema": {
                    "type": "OBJECT",
                    "properties": {
                        "verdict": {"type": "STRING"},
                        "key_points": {"type": "ARRAY", "items": {"type": "STRING"}},
                        "top_fixes": {"type": "ARRAY", "items": {"type": "STRING"}},
                        "details": {"type": "STRING"},
                    },
                    "required": ["verdict", "key_points", "top_fixes", "details"],
                },
            }
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": config,
        }
        for attempt in range(3):
            try:
                with httpx.Client(timeout=45.0) as client:
                    r = client.post(url, json=payload)
                if r.status_code == 200:
                    data = r.json()
                    cands = data.get("candidates") or []
                    if cands:
                        parts = (cands[0].get("content") or {}).get("parts") or []
                        text = "".join(
                            str(part.get("text", ""))
                            for part in parts
                            if not part.get("thought")
                        ).strip()
                        if text:
                            return text
                    log.warning("Gemini returned no text (attempt %d)", attempt + 1)
                elif r.status_code in (429, 500, 502, 503, 504):
                    log.warning("Gemini HTTP %d (attempt %d), retrying", r.status_code, attempt + 1)
                else:
                    log.warning("Gemini HTTP %d, not retrying", r.status_code)
                    return None
            except Exception as exc:  # network error or timeout
                log.warning("Gemini request failed (attempt %d): %s", attempt + 1, type(exc).__name__)
            time.sleep(1.5 * (attempt + 1))
        return None

    def plan_thought(self, recon: ReconProfile, auth: AuthorizationDecision, planned_tools: list[str]) -> str:
        prompt = (
            "You are Mantis, a concise defensive DevSecOps security-assessment agent. "
            f"Target type: {recon.target_type.value}. Detected stack: {', '.join(recon.detected_stack)}. "
            f"Authorization mode: {auth.mode.value} (active_allowed={auth.allowed_active}). "
            f"Planned scanner sequence: {', '.join(planned_tools) or 'passive-recon-only'}. "
            "In 2 crisp sentences, explain why this scanner sequence matches the detected stack and authorization scope."
        )
        ai = self._call_gemini(prompt)
        if ai:
            return ai
        if not auth.allowed_active:
            return (
                f"Target classified as {recon.target_type.value} ({', '.join(recon.detected_stack)}). "
                f"Because authorization mode is {auth.mode.value}, active scanners are gated off and assessment is limited to non-intrusive passive reconnaissance."
            )
        return (
            f"Target classified as {recon.target_type.value} with stack [{', '.join(recon.detected_stack)}]. "
            f"Provisioning an isolated disposable container to execute {', '.join(planned_tools)} in sequence and correlate findings by severity."
        )

    def summarize_structured(
        self,
        recon: ReconProfile,
        auth: AuthorizationDecision,
        findings: list[Finding],
        scanners_executed: list[str],
    ) -> tuple[StructuredSummary, list[str]]:
        priorities: list[str] = []
        seen_cat: set[str] = set()
        for f in findings:
            if f.severity in {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM} and f.title not in seen_cat:
                seen_cat.add(f.title)
                rem = f.remediation.split(".")[0] if f.remediation else f"Remediate {f.rule_id}"
                priorities.append(f"[{f.severity.value}] {f.title} — {rem}.")
            if len(priorities) >= 5:
                break

        if self.api_key:
            prompt = build_prompt(recon, auth, findings, scanners_executed)
            for attempt in range(3):
                ai = self._call_gemini(prompt, json_output=True)
                structured = parse_structured_summary(ai, recon.target)
                if structured is not None:
                    structured.engine = self.provider
                    return assign_severities(structured, findings), priorities
                if ai is None:
                    break
                log.warning("Gemini summary failed validation (attempt %d)", attempt + 1)
                prompt += (
                    "\nThe previous response did not satisfy the required JSON format or word limits. "
                    "Return a shorter, valid JSON object and follow every rule exactly."
                )

        fallback = fallback_summary(
            recon.target,
            recon.target_type,
            not auth.allowed_active,
            findings,
            scanners_executed,
        )
        return fallback, priorities

    def summarize(
        self,
        recon: ReconProfile,
        auth: AuthorizationDecision,
        findings: list[Finding],
        scanners_executed: list[str],
    ) -> tuple[str, list[str]]:
        structured, priorities = self.summarize_structured(recon, auth, findings, scanners_executed)
        return structured.details, priorities


def compute_risk_score(findings: list[Finding]) -> tuple[int, str]:
    weights = {
        Severity.CRITICAL: 25,
        Severity.HIGH: 12,
        Severity.MEDIUM: 5,
        Severity.LOW: 2,
        Severity.INFO: 0,
    }
    raw = sum(weights[f.severity] for f in findings)
    score = min(100, raw)
    if any(f.severity == Severity.CRITICAL for f in findings) or score >= 75:
        rating = "CRITICAL"
    elif any(f.severity == Severity.HIGH for f in findings) or score >= 45:
        rating = "HIGH"
    elif any(f.severity == Severity.MEDIUM for f in findings) or score >= 20:
        rating = "MEDIUM"
    else:
        rating = "LOW"
    return score, rating


def run_assessment(
    scan_id: str,
    target: str,
    authorized: bool = False,
    owner_github: str | None = None,
    require_verification: bool = False,
    verify_token: str | None = None,
    on_event: Callable[[ScanEvent], None] | None = None,
) -> ScanRecord:
    """Run the full Mantis assessment lifecycle: recon -> classify -> auth gate -> ephemeral container -> report."""
    t_start = time.monotonic()
    record = ScanRecord(
        id=scan_id,
        target=target.strip(),
        status=ScanStatus.RUNNING,
        started_at=utc_now_iso(),
    )
    reasoner = GeminiReasoner()
    record.summary.ai_provider = reasoner.provider

    def emit(ev_type: EventType, title: str, detail: str = "", metadata: dict | None = None) -> None:
        ev = ScanEvent(
            scan_id=scan_id,
            event_type=ev_type,
            title=title,
            detail=detail,
            metadata=metadata or {},
        )
        if on_event:
            on_event(ev)

    temp_dirs: list[Path] = []
    all_findings: list[Finding] = []
    scanners_executed: list[str] = []
    planned: list[str] = []

    def publish_findings(scanner: str, added: list[Finding]) -> None:
        """Publish the cumulative normalized results as soon as one scanner finishes."""
        deduped = deduplicate_and_prioritize(all_findings)
        assign_layers(deduped, record.target_type)
        counts = {s.value: 0 for s in Severity}
        for finding in deduped:
            counts[finding.severity.value] += 1
        score, rating = compute_risk_score(deduped)
        completed = [s for s in scanners_executed if s in planned]
        emit(
            EventType.RESULTS_UPDATE,
            f"{scanner} results available ({len(deduped)} unique findings)",
            "",
            {
                "scanner": scanner,
                "new_raw_findings": len(added),
                "findings": [f.model_dump(mode="json") for f in deduped],
                "summary": {
                    "risk_score": score,
                    "risk_rating": rating,
                    "total_findings": len(deduped),
                    "severity_counts": counts,
                    "scanners_executed": list(scanners_executed),
                },
                "completed_scanners": len(completed),
                "planned_scanners": list(planned),
                "container_posture": container_posture(deduped, record.target_type, scanners_executed),
            },
        )


    try:
        # Phase 1: Target Classification & Recon
        emit(EventType.PHASE_CHANGE, "Phase 1: Reconnaissance & Classification", f"Analyzing target {target}", {"phase": "recon"})
        target_type = classify_target(target)
        record.target_type = target_type

        repo_path: Path | None = None
        runtime_attrs: dict | None = None
        runtime_name = ""
        if target_type == TargetType.CONTAINER_IMAGE:
            recon = image_recon(target)
        elif target_type == TargetType.CONTAINER_RUNTIME:
            runtime_attrs, runtime_name = inspect_runtime_container(target, emit)
            recon = runtime_recon(target, runtime_attrs, runtime_name)
        elif target_type == TargetType.CONTAINER_REPO:
            # Check authorization BEFORE cloning external repos if possible
            prelim_recon = ReconProfile(target=target, target_type=target_type, detected_stack=["Git Repository"])
            prelim_auth = evaluate_authorization(
                target,
                target_type,
                prelim_recon,
                authorized,
                owner_github,
                require_verification=require_verification,
                verify_token=verify_token,
            )
            if prelim_auth.allowed_active:
                repo_path, tmp_clone = clone_repo_if_remote(target)
                if tmp_clone:
                    temp_dirs.append(tmp_clone)
                recon = run_repo_recon(repo_path, target)
            else:
                recon = prelim_recon
                recon.notes.append("Skipped repository clone because target failed repository ownership gate.")
        else:
            recon, passive_findings = run_web_recon(target)
            all_findings.extend(passive_findings)
            scanners_executed.append("passive-recon")
            publish_findings("passive-recon", passive_findings)

        record.recon = recon
        emit(
            EventType.RECON_RESULT,
            f"Classified as {target_type.value.replace('_', ' ')}",
            f"Detected stack: {', '.join(recon.detected_stack)}",
            recon.model_dump(),
        )

        # Phase 2: Authorization Gate
        emit(EventType.PHASE_CHANGE, "Phase 2: Authorization Gate", "Evaluating target ownership and lab eligibility", {"phase": "auth_gate"})
        auth = evaluate_authorization(
            target,
            target_type,
            recon,
            authorized,
            owner_github,
            require_verification=require_verification,
            verify_token=verify_token,
        )
        record.authorization = auth
        emit(
            EventType.AUTH_DECISION,
            f"Authorization: {auth.mode.value}",
            auth.reason,
            auth.model_dump(),
        )

        # Phase 3: Agent Planning & Ephemeral Container Execution
        if not auth.allowed_active:
            thought = reasoner.plan_thought(recon, auth, [])
            emit(EventType.AGENT_THOUGHT, "Agent reasoning (passive-only mode)", thought, {"provider": reasoner.provider})
            skipped = LifecycleStep(
                emit, "container_skipped", "No container created",
                auth.reason,
            )
            skipped.finish(
                "Containers created: 0\nScanner commands executed: 0\nAssessment limited to passive HTTP/TLS reconnaissance.",
                status="skipped", containers_created=0,
            )

        elif target_type == TargetType.WEB_APPLICATION:
            planned = ["owasp-zap"]
            thought = reasoner.plan_thought(recon, auth, planned)
            emit(EventType.AGENT_THOUGHT, "Agent planning web DAST toolkit", thought, {"provider": reasoner.provider, "planned": planned})
            emit(EventType.AGENT_PLAN, "Selected toolkit: mantis-toolkit-web (OWASP ZAP)", "Will execute OWASP ZAP headless baseline DAST inside an isolated disposable container.", {"scanners": planned, "image": WEB_SCANNER_IMAGE})

            emit(EventType.PHASE_CHANGE, "Phase 3: Preparing Scanners", "Provisioning disposable OWASP ZAP container", {"phase": "container_scan"})
            zap_target, net_mode = rewrite_target_for_container(auth.target_normalized)
            zap_work = Path(tempfile.mkdtemp(prefix="mantis-zap-"))
            temp_dirs.append(zap_work)
            work = LifecycleStep(
                emit, "temp_create", "Prepare web scanner workspace",
                "Create a temporary directory shared with the web-scanner container so Mantis can read the OWASP ZAP report.",
                None,
            )
            mode = 0o777
            os.chmod(zap_work, mode)
            work.finish(
                f"Created directory: {zap_work}" + chr(10) + f"Permissions: {oct(mode)[2:]}",
            )

            with EphemeralContainerSession(
                image=WEB_SCANNER_IMAGE,
                emit=emit,
                volumes={str(zap_work): {"bind": "/zap/wrk", "mode": "rw"}},
                network_mode=net_mode,
                command=["sleep", "infinity"],
            ) as sess:
                zap_cmd = f"zap-baseline.py -t '{zap_target}' -J zap-report.json -m 1 -I"
                sess.exec_command("owasp-zap", zap_cmd, timeout=240)
                scanners_executed.append("owasp-zap")

                # Publish ZAP's normalized results before tearing down its container.
                zap_report = zap_work / "zap-report.json"
                zap_findings = (
                    parse_zap_json(zap_report.read_text(errors="replace"), auth.target_normalized)
                    if zap_report.exists() else []
                )
                all_findings.extend(zap_findings)
                publish_findings("owasp-zap", zap_findings)

            report_file = zap_work / "zap-report.json"
            if report_file.exists():
                emit(
                    EventType.AGENT_THOUGHT,
                    f"Agent parsed OWASP ZAP output ({len(zap_findings)} alerts)",
                    f"Extracted {len(zap_findings)} structured web security alert(s) from ZAP baseline report and correlated with passive header checks.",
                    {"scanner": "owasp-zap", "count": len(zap_findings)},
                )
            else:
                emit(
                    EventType.ERROR,
                    "OWASP ZAP JSON report not generated",
                    "ZAP completed without writing /zap/wrk/zap-report.json; passive recon findings are preserved.",
                    {"scanner": "owasp-zap"},
                )

        elif target_type in (TargetType.CONTAINER_IMAGE, TargetType.CONTAINER_RUNTIME):
            image_ref = recon.image_reference or target
            if target_type == TargetType.CONTAINER_RUNTIME:
                planned = ["runtime-check", "trivy", "grype", "dockle"]
                assert runtime_attrs is not None
                runtime_findings = evaluate_runtime(runtime_attrs, runtime_name)
                all_findings.extend(runtime_findings)
                scanners_executed.append("runtime-check")
                publish_findings("runtime-check", runtime_findings)
                emit(
                    EventType.AGENT_THOUGHT,
                    f"Runtime check completed ({len(runtime_findings)} findings)",
                    f"Checked the container configuration against CIS Docker Benchmark runtime controls and flagged {len(runtime_findings)} risky setting(s). Next, scan the container's image.",
                    {"scanner": "runtime-check", "count": len(runtime_findings)},
                )
            else:
                planned = ["trivy", "grype", "dockle"]

            thought = reasoner.plan_thought(recon, auth, planned)
            emit(EventType.AGENT_THOUGHT, "Agent planning container security toolkit", thought, {"provider": reasoner.provider, "planned": planned})
            emit(
                EventType.AGENT_PLAN,
                "Selected toolkit: mantis-toolkit-repo (Trivy, Grype, Dockle)",
                "Execution order: trivy, grype, dockle on a read-only image archive",
                {"scanners": planned, "image": REPO_SCANNER_IMAGE},
            )
            emit(EventType.PHASE_CHANGE, "Phase 3: Preparing Scanners", "Preparing the image archive and disposable scanner container", {"phase": "container_scan"})

            pulled = {"pulled": False}
            image_tar, image_attrs = prepare_image_archive(image_ref, emit, pulled)
            if image_attrs is not None and recon.image_origin != ("registry" if image_attrs.get("RepoDigests") else "local"):
                recon.image_origin = "registry" if image_attrs.get("RepoDigests") else "local"
            if image_tar is None:
                emit(EventType.ERROR, "Image archive unavailable", f"Could not prepare an archive of {image_ref}; image scanners were skipped.", {"image": image_ref})
            else:
                temp_dirs.append(image_tar.parent)
                with EphemeralContainerSession(
                    image=REPO_SCANNER_IMAGE,
                    emit=emit,
                    volumes={str(image_tar.parent): {"bind": "/image-input", "mode": "ro"}},
                ) as sess:
                    run_image_scanners(sess, image_ref, all_findings, scanners_executed, publish_findings, emit)

        else:
            # CONTAINER_REPO path
            assert repo_path is not None
            planned = ["trivy", "grype", "gitleaks", "semgrep"]
            if recon.has_dockerfile:
                planned.extend(["hadolint", "dockle"])
            thought = reasoner.plan_thought(recon, auth, planned)
            emit(EventType.AGENT_THOUGHT, "Agent planning DevSecOps repo/container toolkit", thought, {"provider": reasoner.provider, "planned": planned})
            emit(
                EventType.AGENT_PLAN,
                f"Selected toolkit: mantis-toolkit-repo ({len(planned)} scanners)",
                f"Execution order: {', '.join(planned)}",
                {"scanners": planned, "image": REPO_SCANNER_IMAGE},
            )

            emit(EventType.PHASE_CHANGE, "Phase 3: Preparing Scanners", "Provisioning disposable DevSecOps scanner container", {"phase": "container_scan"})

            dockle_tar: Path | None = None
            volumes: dict[str, dict[str, str]] = {
                str(repo_path): {"bind": "/target", "mode": "ro"},
            }
            if recon.has_dockerfile and recon.dockerfile_paths:
                dockle_tar = build_target_image_tar(repo_path, recon.dockerfile_paths[0], emit)
                if dockle_tar:
                    temp_dirs.append(dockle_tar.parent)
                    volumes[str(dockle_tar.parent)] = {"bind": "/dockle-input", "mode": "ro"}

            with EphemeralContainerSession(
                image=REPO_SCANNER_IMAGE,
                emit=emit,
                volumes=volumes,
            ) as sess:
                # 1. Trivy (SCA + IaC misconfig)
                _, trivy_out = sess.exec_command(
                    "trivy",
                    "trivy fs --scanners vuln,misconfig --format json --quiet /target || true",
                )
                trivy_f = parse_trivy_json(trivy_out)
                all_findings.extend(trivy_f)
                scanners_executed.append("trivy")
                publish_findings("trivy", trivy_f)
                emit(EventType.AGENT_THOUGHT, f"Trivy completed ({len(trivy_f)} findings)", f"Trivy identified {len(trivy_f)} dependency/misconfiguration findings; cross-checking packages with Grype.", {"scanner": "trivy", "count": len(trivy_f)})

                # 2. Grype (SCA cross-verification)
                _, grype_out = sess.exec_command(
                    "grype",
                    "grype dir:/target -o json -q || true",
                )
                grype_f = parse_grype_json(grype_out)
                all_findings.extend(grype_f)
                scanners_executed.append("grype")
                publish_findings("grype", grype_f)
                emit(EventType.AGENT_THOUGHT, f"Grype completed ({len(grype_f)} findings)", f"Grype reported {len(grype_f)} package vulnerabilities; overlapping CVEs will be deduplicated.", {"scanner": "grype", "count": len(grype_f)})

                # 3. Gitleaks (Secrets)
                gitleaks_sub = "git" if recon.has_git else "dir"
                _, gl_out = sess.exec_command(
                    "gitleaks",
                    f"gitleaks {gitleaks_sub} /target --report-format json --report-path /tmp/gitleaks.json --exit-code 0 >/dev/null 2>&1; cat /tmp/gitleaks.json 2>/dev/null || echo '[]'",
                )
                gl_f = parse_gitleaks_json(gl_out)
                all_findings.extend(gl_f)
                scanners_executed.append("gitleaks")
                publish_findings("gitleaks", gl_f)
                emit(EventType.AGENT_THOUGHT, f"Gitleaks completed ({len(gl_f)} findings)", f"Secret scanner detected {len(gl_f)} potential hardcoded credential(s) (values redacted).", {"scanner": "gitleaks", "count": len(gl_f)})

                # 4. Semgrep (SAST)
                _, sg_out = sess.exec_command(
                    "semgrep",
                    "semgrep scan --config p/security-audit --config p/secrets --json --quiet --metrics=off /target 2>/dev/null || semgrep scan --config auto --json --quiet --metrics=off /target 2>/dev/null || echo '{}'",
                )
                sg_f = parse_semgrep_json(sg_out)
                all_findings.extend(sg_f)
                scanners_executed.append("semgrep")
                publish_findings("semgrep", sg_f)
                emit(EventType.AGENT_THOUGHT, f"Semgrep completed ({len(sg_f)} findings)", f"Static code analysis flagged {len(sg_f)} security anti-pattern(s).", {"scanner": "semgrep", "count": len(sg_f)})

                # 5. Hadolint (Dockerfile linting)
                if recon.has_dockerfile and recon.dockerfile_paths:
                    hadolint_findings: list[Finding] = []
                    for df_rel in recon.dockerfile_paths[:3]:
                        _, hl_out = sess.exec_command(
                            "hadolint",
                            f"hadolint -f json '/target/{df_rel}' || true",
                        )
                        hl_f = parse_hadolint_json(hl_out, df_rel)
                        all_findings.extend(hl_f)
                        hadolint_findings.extend(hl_f)
                    scanners_executed.append("hadolint")
                    publish_findings("hadolint", hadolint_findings)
                    emit(EventType.AGENT_THOUGHT, "Hadolint completed", "Audited Dockerfile best practices and container hardening directives.", {"scanner": "hadolint"})

                # 6. Dockle (CIS container image benchmark)
                if dockle_tar:
                    _, dk_out = sess.exec_command(
                        "dockle",
                        "dockle --input /dockle-input/target-image.tar -f json --exit-code 0 || true",
                    )
                    dk_f = parse_dockle_json(dk_out)
                    all_findings.extend(dk_f)
                    scanners_executed.append("dockle")
                    publish_findings("dockle", dk_f)
                    emit(EventType.AGENT_THOUGHT, f"Dockle completed ({len(dk_f)} findings)", f"CIS container image benchmark flagged {len(dk_f)} hardening check(s).", {"scanner": "dockle", "count": len(dk_f)})

        # Remove temporary scan files before publishing the final summary.
        while temp_dirs:
            cleanup_temp_directory(temp_dirs.pop(0), emit)

        # Phase 4: Correlation, Deduplication & Synthesis
        emit(EventType.PHASE_CHANGE, "Phase 4: Deduplication & Synthesis", "Correlating findings across scanners and generating executive summary", {"phase": "synthesis"})
        deduped = deduplicate_and_prioritize(all_findings)
        assign_layers(deduped, target_type, bool(recon and recon.has_dockerfile))
        record.findings = deduped

        counts = {s.value: 0 for s in Severity}
        for f in deduped:
            counts[f.severity.value] += 1

        score, rating = compute_risk_score(deduped)
        structured, priorities = reasoner.summarize_structured(recon, auth, deduped, scanners_executed)
        exec_summary = structured.details
        record.summary = ScanSummary(
            risk_rating=rating,
            risk_score=score,
            total_findings=len(deduped),
            severity_counts=counts,
            scanners_executed=scanners_executed,
            executive_summary=exec_summary,
            structured_summary=structured,
            container_posture=container_posture(deduped, target_type, scanners_executed),
            top_priorities=priorities,
            ai_provider=reasoner.provider,
        )
        record.status = ScanStatus.COMPLETED
        record.completed_at = utc_now_iso()
        record.duration_seconds = round(time.monotonic() - t_start, 2)

        emit(
            EventType.SCAN_SUMMARY,
            f"Assessment complete: {len(deduped)} findings (Risk: {rating} {score}/100)",
            exec_summary,
            record.summary.model_dump(),
        )
        return record

    except Exception as exc:
        record.status = ScanStatus.FAILED
        record.completed_at = utc_now_iso()
        record.duration_seconds = round(time.monotonic() - t_start, 2)
        record.error_message = str(exc)
        emit(EventType.ERROR, "Assessment failed", str(exc), {})
        return record
    finally:
        for td in temp_dirs:
            cleanup_temp_directory(td, emit)
