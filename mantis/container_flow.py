"""Phase helpers for container image scans and running-container runtime checks."""

from __future__ import annotations

import shlex
from pathlib import Path
from typing import Callable

from mantis.containers import (
    REPO_SCANNER_IMAGE,
    EphemeralContainerSession,
    LifecycleStep,
    docker_env,
)
from mantis.image_scan import image_origin, prepare_image_archive
from mantis.models import EventType, Finding, ReconProfile, TargetType
from mantis.parsers import parse_dockle_json, parse_grype_json, parse_trivy_json
from mantis.runtime_checks import evaluate_runtime, summarize_inspect
from mantis.targets import image_reference, local_image_info, runtime_container_name

Emit = Callable[[EventType, str, str, dict], None]


def _stack_from_image(info: dict | None) -> list[str]:
    stack = ["Docker image"]
    if info:
        if info.get("os"):
            stack.append(str(info["os"]).capitalize())
        cfg = info.get("config") or {}
        base = [e.split("=", 1)[1] for e in cfg.get("Env") or [] if e.startswith(("PYTHON_VERSION=", "NODE_VERSION=", "NGINX_VERSION=", "JAVA_VERSION="))]
        for b in base:
            stack.append(b)
    return stack


def image_recon(target: str) -> ReconProfile:
    ref = image_reference(target) or target
    info = local_image_info(ref)
    origin = image_origin(ref, {"RepoDigests": info["repo_digests"]} if info else None) if info else "registry"
    notes = []
    if info:
        notes.append(f"Image is present locally ({info['size']:,} bytes).")
        if info.get("repo_digests"):
            notes.append("Registry digest: " + info["repo_digests"][0])
        else:
            notes.append("No registry digest; the image was built on this host.")
    else:
        notes.append("Image is not present locally and will be pulled from its registry.")
    return ReconProfile(
        target=target,
        target_type=TargetType.CONTAINER_IMAGE,
        detected_stack=_stack_from_image(info),
        image_reference=ref,
        image_origin=origin,
        image_id=(info or {}).get("id"),
        notes=notes,
    )


def inspect_runtime_container(target: str, emit: Emit) -> tuple[dict, str]:
    import docker

    name = runtime_container_name(target) or target
    cmd = ["docker", "container", "inspect", name]
    step = LifecycleStep(
        emit, "runtime_inspect", f"Inspect container {name}",
        "Read the running container's configuration with docker inspect. This is read-only: nothing is executed inside the container and nothing is changed.",
        shlex.join(cmd), equivalent=True, container_name=name,
    )
    client = None
    try:
        from mantis.containers import get_docker_client
        client = get_docker_client(autostart=True, emit=emit)
        container = client.containers.get(name)
        attrs = container.attrs or {}
        step.finish(summarize_inspect(attrs), exit_code=0, container_id=container.short_id)
        return attrs, name
    except docker.errors.NotFound:
        step.finish(f"No container named '{name}' exists on this Docker host.", status="failed", exit_code=1)
        raise RuntimeError(f"Container '{name}' was not found on this Docker host.")
    except Exception as exc:
        step.finish(str(exc), status="failed")
        raise
    finally:
        if client is not None:
            client.close()


def runtime_recon(target: str, attrs: dict, name: str) -> ReconProfile:
    config = attrs.get("Config") or {}
    image_ref = config.get("Image") or ""
    info = local_image_info(attrs.get("Image") or image_ref)
    origin = image_origin(image_ref, {"RepoDigests": info["repo_digests"]} if info else None) if info else "local"
    state = (attrs.get("State") or {}).get("Status", "unknown")
    return ReconProfile(
        target=target,
        target_type=TargetType.CONTAINER_RUNTIME,
        detected_stack=["Docker container", f"Image: {image_ref}"],
        image_reference=image_ref,
        image_origin=origin,
        image_id=attrs.get("Image"),
        container_name=name,
        notes=[f"Container status: {state}.", "Configuration read with docker inspect (read-only)."],
    )


def run_image_scanners(
    sess: EphemeralContainerSession,
    image_label: str,
    all_findings: list[Finding],
    scanners_executed: list[str],
    publish: Callable[[str, list[Finding]], None],
    emit: Emit,
) -> None:
    archive = "/image-input/image.tar"

    _, trivy_out = sess.exec_command(
        "trivy",
        f"trivy image --input {archive} --scanners vuln,secret,misconfig --format json --quiet || true",
        timeout=600,
    )
    trivy_f = parse_trivy_json(trivy_out)
    all_findings.extend(trivy_f)
    scanners_executed.append("trivy")
    publish("trivy", trivy_f)
    emit(EventType.AGENT_THOUGHT, f"Trivy completed ({len(trivy_f)} findings)",
         f"Trivy checked {image_label} for OS and library vulnerabilities, embedded secrets, and image misconfigurations; cross-checking packages with Grype.",
         {"scanner": "trivy", "count": len(trivy_f)})

    _, grype_out = sess.exec_command(
        "grype",
        f"grype docker-archive:{archive} -o json -q || true",
        timeout=600,
    )
    grype_f = parse_grype_json(grype_out)
    all_findings.extend(grype_f)
    scanners_executed.append("grype")
    publish("grype", grype_f)
    emit(EventType.AGENT_THOUGHT, f"Grype completed ({len(grype_f)} findings)",
         f"Grype reported {len(grype_f)} package vulnerabilities; overlapping CVEs will be deduplicated with Trivy.",
         {"scanner": "grype", "count": len(grype_f)})

    _, dk_out = sess.exec_command(
        "dockle",
        f"dockle --input {archive} -f json --exit-code 0 || true",
        timeout=300,
    )
    dk_f = parse_dockle_json(dk_out)
    all_findings.extend(dk_f)
    scanners_executed.append("dockle")
    publish("dockle", dk_f)
    emit(EventType.AGENT_THOUGHT, f"Dockle completed ({len(dk_f)} findings)",
         f"CIS container image benchmark flagged {len(dk_f)} hardening check(s).",
         {"scanner": "dockle", "count": len(dk_f)})
