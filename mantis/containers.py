"""Ephemeral Docker container orchestrator for Mantis scanner toolkits."""

from __future__ import annotations

import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

import docker
from docker.errors import DockerException, ImageNotFound

from mantis.models import EventType

REPO_SCANNER_IMAGE = "mantis-toolkit-repo:latest"
WEB_SCANNER_IMAGE = "mantis-toolkit-web:latest"


def resolve_docker_host() -> str | None:
    """Resolve a working Docker socket URL (standard DOCKER_HOST or local fallbacks)."""
    env_host = os.environ.get("MANTIS_DOCKER_HOST") or os.environ.get("DOCKER_HOST")
    if env_host:
        return env_host
    candidates = [
        "/var/run/docker.sock",
        "/run/docker.sock",
        "/run/claimbridge-docker.sock",
    ]
    for sock_path in candidates:
        p = Path(sock_path)
        if p.exists() and p.is_socket():
            return f"unix://{sock_path}"
    return None


def get_docker_client() -> docker.DockerClient:
    """Return a connected DockerClient using the resolved socket."""
    host = resolve_docker_host()
    if host:
        return docker.DockerClient(base_url=host, timeout=180)
    return docker.from_env(timeout=180)


def docker_env() -> dict[str, str]:
    env = dict(os.environ)
    host = resolve_docker_host()
    if host:
        env["DOCKER_HOST"] = host
    return env


def ensure_toolkit_image(client: docker.DockerClient, image_name: str, emit: Callable[[EventType, str, str, dict], None]) -> None:
    """Verify the ephemeral scanner image exists locally, building it from docker/ if missing."""
    try:
        client.images.get(image_name)
        emit(
            EventType.CONTAINER_LIFECYCLE,
            f"Toolkit image ready: {image_name}",
            f"Verified local scanner image {image_name}.",
            {"image": image_name, "action": "image_ready"},
        )
        return
    except ImageNotFound:
        pass

    repo_root = Path(__file__).resolve().parent.parent
    dockerfile = (
        repo_root / "docker" / "Dockerfile.web-scanner"
        if image_name == WEB_SCANNER_IMAGE
        else repo_root / "docker" / "Dockerfile.repo-scanner"
    )
    emit(
        EventType.CONTAINER_LIFECYCLE,
        f"Building toolkit image: {image_name}",
        f"Image not found locally; building from {dockerfile.name}.",
        {"image": image_name, "action": "image_build"},
    )
    client.images.build(path=str(dockerfile.parent), dockerfile=dockerfile.name, tag=image_name, rm=True)
    emit(
        EventType.CONTAINER_LIFECYCLE,
        f"Toolkit image built: {image_name}",
        f"Successfully built {image_name}.",
        {"image": image_name, "action": "image_built"},
    )


def build_target_image_tar(repo_path: Path, dockerfile_rel: str, emit: Callable[[EventType, str, str, dict], None]) -> Path | None:
    """Build a temporary image from the target repo's Dockerfile and export as tar for Dockle."""
    tag = f"mantis-target-tmp:{int(time.time())}"
    tmp_dir = Path(tempfile.mkdtemp(prefix="mantis-dockle-"))
    tar_path = tmp_dir / "target-image.tar"
    env = docker_env()
    try:
        emit(
            EventType.CONTAINER_LIFECYCLE,
            "Building target Dockerfile for CIS image audit",
            f"Building temporary image from {dockerfile_rel} so Dockle can inspect layers without mounting host Docker.",
            {"action": "target_image_build", "dockerfile": dockerfile_rel},
        )
        subprocess.run(
            ["docker", "build", "-t", tag, "-f", str(repo_path / dockerfile_rel), str(repo_path)],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=180,
        )
        subprocess.run(
            ["docker", "save", "-o", str(tar_path), tag],
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=120,
        )
        return tar_path
    except Exception as exc:
        emit(
            EventType.CONTAINER_LIFECYCLE,
            "Target image build skipped for Dockle",
            f"Could not build target Dockerfile ({exc}); Dockle will be skipped while static scanners continue.",
            {"action": "target_image_build_skipped"},
        )
        return None
    finally:
        subprocess.run(["docker", "rmi", "-f", tag], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


SCANNER_REASONS = {
    "trivy": "Check the repository's dependencies for known vulnerabilities and its configuration files for misconfigurations.",
    "grype": "Independently check the repository's packages for known vulnerabilities and compare the results with Trivy.",
    "gitleaks": "Check the repository for exposed credentials and other secrets.",
    "semgrep": "Analyze the source code for insecure coding patterns.",
    "hadolint": "Review the Dockerfile for insecure or nonstandard container build practices.",
    "dockle": "Audit the built container image against CIS container security benchmarks.",
    "owasp-zap": "The web application is authorized for scanning. Run an OWASP ZAP baseline scan to check for web security issues.",
}


class EphemeralContainerSession:
    """Context manager that spawns a throwaway scanner container, runs commands, and tears it down."""

    def __init__(
        self,
        image: str,
        emit: Callable[[EventType, str, str, dict], None],
        volumes: dict[str, dict[str, str]] | None = None,
        network_mode: str | None = None,
        extra_hosts: dict[str, str] | None = None,
        command: list[str] | str | None = None,
    ) -> None:
        self.image = image
        self.emit = emit
        self.volumes = volumes or {}
        self.network_mode = network_mode
        self.extra_hosts = extra_hosts or {}
        self.command = command
        self.client: docker.DockerClient | None = None
        self.container = None
        self.container_id_short = ""

    def __enter__(self) -> "EphemeralContainerSession":
        self.client = get_docker_client()
        ensure_toolkit_image(self.client, self.image, self.emit)
        run_kwargs: dict = {
            "image": self.image,
            "detach": True,
            "remove": False,
            "volumes": self.volumes,
            "labels": {"managed-by": "mantis", "ephemeral": "true"},
        }
        if self.command is not None:
            run_kwargs["command"] = self.command
        if self.network_mode:
            run_kwargs["network_mode"] = self.network_mode
        if self.extra_hosts and self.network_mode != "host":
            run_kwargs["extra_hosts"] = self.extra_hosts

        self.container = self.client.containers.run(**run_kwargs)
        self.container_id_short = self.container.short_id
        self.emit(
            EventType.CONTAINER_LIFECYCLE,
            f"Scanner container started ({self.container_id_short})",
            f"Provisioned isolated container from {self.image} (network={self.network_mode or 'bridge'}).",
            {"container_id": self.container_id_short, "image": self.image, "action": "start"},
        )
        return self

    def exec_command(self, scanner: str, cmd: str, timeout: int = 240) -> tuple[int, str]:
        """Execute a scanner command inside the ephemeral container and emit start/output/complete events."""
        assert self.container is not None
        reason = SCANNER_REASONS.get(scanner)
        if reason:
            self.emit(
                EventType.AGENT_THOUGHT,
                f"Preparing {scanner}",
                reason,
                {"scanner": scanner, "stage": "before_command", "source": "scan-plan"},
            )
        self.emit(
            EventType.COMMAND_START,
            f"Running {scanner}",
            cmd,
            {"scanner": scanner, "container_id": self.container_id_short, "command": cmd},
        )
        t0 = time.monotonic()
        exec_res = self.container.exec_run(
            ["/bin/sh", "-c", cmd],
            demux=False,
        )
        elapsed = round(time.monotonic() - t0, 2)
        output = (exec_res.output or b"").decode("utf-8", errors="replace")
        exit_code = int(exec_res.exit_code or 0)

        # Emit compact preview of stdout/stderr so live terminal feels responsive without flooding DB
        preview_lines = [ln for ln in output.splitlines() if ln.strip()][:14]
        preview = "\n".join(preview_lines)[:1500]
        if preview:
            self.emit(
                EventType.COMMAND_OUTPUT,
                f"{scanner} output",
                preview,
                {"scanner": scanner, "container_id": self.container_id_short, "lines": len(output.splitlines())},
            )

        self.emit(
            EventType.COMMAND_COMPLETE,
            f"{scanner} completed (exit {exit_code}, {elapsed}s)",
            f"Finished {scanner} in {elapsed}s inside container {self.container_id_short}.",
            {"scanner": scanner, "exit_code": exit_code, "duration_s": elapsed, "container_id": self.container_id_short},
        )
        return exit_code, output

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self.container is not None:
            try:
                self.container.remove(force=True)
                self.emit(
                    EventType.CONTAINER_LIFECYCLE,
                    f"Scanner container removed ({self.container_id_short})",
                    f"Removed disposable container {self.container_id_short} and released all runtime state.",
                    {"container_id": self.container_id_short, "image": self.image, "action": "destroy"},
                )
            except DockerException as exc:
                self.emit(
                    EventType.ERROR,
                    f"Container cleanup warning ({self.container_id_short})",
                    str(exc),
                    {"container_id": self.container_id_short},
                )
        if self.client is not None:
            self.client.close()


def rewrite_target_for_container(url: str) -> tuple[str, str]:
    """Choose container network mode so localhost targets on the host are reachable from ZAP container."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return url, "host"
    return url, "bridge"
