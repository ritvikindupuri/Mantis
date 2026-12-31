"""Container image preparation and layer tagging for image and runtime scans."""

from __future__ import annotations

import shlex
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable

from mantis.containers import LifecycleStep, _clip_process_output, cleanup_temp_directory, docker_env
from mantis.models import EventType, Finding, TargetType

Emit = Callable[[EventType, str, str, dict], None]

IMAGE_SCANNERS = ["trivy", "grype", "dockle"]


def _run(cmd: list[str], timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, env=docker_env(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=timeout)


def _failure_detail(exc: Exception) -> tuple[str, int | None]:
    if isinstance(exc, subprocess.CalledProcessError):
        captured = _clip_process_output(exc.stdout, exc.stderr)
        return (str(exc) + ("\n" + captured if captured else ""), exc.returncode)
    return str(exc), None


def inspect_local_image(ref: str, emit: Emit, reason: str) -> dict | None:
    cmd = ["docker", "image", "inspect", ref]
    step = LifecycleStep(emit, "image_inspect", f"Inspect image {ref}", reason, shlex.join(cmd), equivalent=True, image=ref)
    try:
        result = _run(cmd, timeout=60)
    except Exception as exc:
        step.finish(str(exc), status="failed")
        return None
    if result.returncode != 0:
        step.finish(
            f"Exit code: {result.returncode}\n{_clip_process_output(result.stdout, result.stderr)}\nImage is not present locally.",
            status="completed", exit_code=result.returncode, present=False,
        )
        return None
    import json
    try:
        attrs = json.loads(result.stdout)[0]
    except Exception:
        attrs = {}
    lines = [
        f"Image ID: {attrs.get('Id', '')}",
        f"RepoTags: {', '.join(attrs.get('RepoTags') or []) or '(none)'}",
        f"RepoDigests: {', '.join(attrs.get('RepoDigests') or []) or '(none, built locally)'}",
        f"Platform: {attrs.get('Os', '')}/{attrs.get('Architecture', '')}",
        f"Size: {int(attrs.get('Size') or 0):,} bytes",
        f"Exit code: {result.returncode}",
    ]
    step.finish("\n".join(lines), exit_code=0, present=True)
    return attrs


def pull_image(ref: str, emit: Emit) -> bool:
    cmd = ["docker", "pull", ref]
    step = LifecycleStep(
        emit, "image_pull", f"Pull image {ref}",
        "The image is not present on this Docker host, so pull it from its registry before scanning.",
        shlex.join(cmd), image=ref,
    )
    try:
        result = _run(cmd, timeout=900)
    except Exception as exc:
        detail, code = _failure_detail(exc)
        step.finish(detail, status="failed", exit_code=code)
        return False
    output = f"Exit code: {result.returncode}"
    captured = _clip_process_output(result.stdout, result.stderr, limit=8)
    if captured:
        output += "\n" + captured
    step.finish(output, status="completed" if result.returncode == 0 else "failed", exit_code=result.returncode)
    return result.returncode == 0


def save_image(ref: str, emit: Emit) -> Path | None:
    tmp_dir = Path(tempfile.mkdtemp(prefix="mantis-image-"))
    tar_path = tmp_dir / "image.tar"
    cmd = ["docker", "save", "-o", str(tar_path), ref]
    step = LifecycleStep(
        emit, "image_save", f"Save image {ref} as archive",
        "Export the image as a tar archive so the scanners can read it from a read-only mount, without mounting the host Docker socket.",
        shlex.join(cmd), image=ref,
    )
    try:
        result = _run(cmd, timeout=600)
        if result.returncode != 0:
            raise subprocess.CalledProcessError(result.returncode, cmd, result.stdout, result.stderr)
        tar_path.chmod(0o644)
        step.finish(
            f"Saved archive: {tar_path}\nSize: {tar_path.stat().st_size:,} bytes\nExit code: 0",
            exit_code=0,
        )
        return tar_path
    except Exception as exc:
        detail, code = _failure_detail(exc)
        step.finish(detail, status="failed", exit_code=code)
        cleanup_temp_directory(tmp_dir, emit)
        return None


def prepare_image_archive(ref: str, emit: Emit, pulled_flag: dict) -> tuple[Path | None, dict | None]:
    """Inspect, pull if missing, and save the image. Returns (tar path, image attrs)."""
    attrs = inspect_local_image(ref, emit, "Check whether the image is already available on this Docker host.")
    if attrs is None:
        if not pull_image(ref, emit):
            return None, None
        pulled_flag["pulled"] = True
        attrs = inspect_local_image(ref, emit, "Confirm the pulled image is available and record its digest.")
        if attrs is None:
            return None, None
    return save_image(ref, emit), attrs


def image_origin(ref: str, attrs: dict | None) -> str:
    """'local' for images built on this host, 'registry' for images pulled from a registry."""
    if attrs and attrs.get("RepoDigests"):
        return "registry"
    return "local"


DOCKERFILE_HINTS = ("dockerfile",)


def assign_layers(findings: list[Finding], target_type: TargetType | None, has_dockerfile: bool = False) -> None:
    """Tag container-related findings with the layer they belong to."""
    for f in findings:
        if f.layer:
            continue
        scanners = set(f.scanners or [f.scanner])
        if "runtime-check" in scanners:
            f.layer = "runtime"
            continue
        if "hadolint" in scanners:
            f.layer = "dockerfile"
            continue
        if target_type in (TargetType.CONTAINER_IMAGE, TargetType.CONTAINER_RUNTIME):
            f.layer = "image"
            continue
        if "dockle" in scanners:
            f.layer = "image"
            continue
        if "trivy" in scanners and f.category == "IaC / Container Misconfiguration":
            if any(h in f.location.lower() for h in DOCKERFILE_HINTS):
                f.layer = "dockerfile"
            continue


LAYER_ORDER = ["dockerfile", "image", "runtime"]
LAYER_LABELS = {"dockerfile": "Dockerfile", "image": "Image", "runtime": "Runtime"}


def container_posture(findings: list[Finding], target_type: TargetType | None, scanners_executed: list[str]) -> dict | None:
    relevant = target_type in (TargetType.CONTAINER_IMAGE, TargetType.CONTAINER_RUNTIME) or any(f.layer for f in findings)
    if not relevant:
        return None
    checked = {
        "dockerfile": "hadolint" in scanners_executed or target_type == TargetType.CONTAINER_REPO,
        "image": any(s in scanners_executed for s in ("dockle", "trivy", "grype")),
        "runtime": "runtime-check" in scanners_executed,
    }
    if target_type == TargetType.CONTAINER_REPO:
        checked["image"] = "dockle" in scanners_executed
    layers = []
    for layer in LAYER_ORDER:
        items = [f for f in findings if f.layer == layer]
        counts = {s: 0 for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")}
        for f in items:
            counts[f.severity.value] += 1
        if not checked[layer]:
            status = "not_checked"
        elif any(counts[s] for s in ("CRITICAL", "HIGH")):
            status = "at_risk"
        elif any(counts[s] for s in ("MEDIUM", "LOW")):
            status = "needs_review"
        elif items:
            status = "informational"
        else:
            status = "clean"
        layers.append({"layer": layer, "label": LAYER_LABELS[layer], "total": len(items), "severity_counts": counts, "status": status})
    applicable = [l for l in layers if l["status"] != "not_checked"]
    worst = "clean"
    if any(l["status"] == "at_risk" for l in applicable):
        worst = "at_risk"
    elif any(l["status"] == "needs_review" for l in applicable):
        worst = "needs_review"
    return {
        "layers": layers,
        "overall": worst,
        "total": sum(l["total"] for l in layers),
        "checked_layers": len(applicable),
    }


def posture_sentence(posture: dict | None) -> str:
    if not posture:
        return ""
    parts = []
    for l in posture["layers"]:
        if l["status"] == "not_checked":
            parts.append(f"{l['label']} not checked")
        else:
            c = l["severity_counts"]
            serious = c["CRITICAL"] + c["HIGH"]
            parts.append(f"{l['label']} {l['total']} finding{'s' if l['total'] != 1 else ''}" + (f" ({serious} critical or high)" if serious else ""))
    return "Container posture: " + "; ".join(parts) + "."
