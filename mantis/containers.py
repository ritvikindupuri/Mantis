"""Ephemeral Docker container orchestrator for Mantis scanner toolkits."""

from __future__ import annotations

import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

import docker
import requests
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


def _autostart_enabled() -> bool:
    raw = os.environ.get("MANTIS_AUTOSTART_DOCKER", "1").strip().lower()
    return raw not in {"0", "false", "no", "off"}


def _autostart_timeout() -> float:
    raw = os.environ.get("MANTIS_DOCKER_START_TIMEOUT", "").strip()
    if raw:
        try:
            return max(5.0, float(raw))
        except ValueError:
            pass
    return 90.0


def _try_start_docker_daemon() -> str | None:
    """Attempt to launch Docker Desktop / daemon in the background. Returns description if launched."""
    if sys.platform == "win32":
        candidates = [
            shutil.which("Docker Desktop.exe"),
            r"C:\Program Files\Docker\Docker\Docker Desktop.exe",
            str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Docker" / "Docker" / "Docker Desktop.exe"),
        ]
        for exe in candidates:
            if exe and Path(exe).exists():
                flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
                subprocess.Popen(
                    [exe],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=flags,
                    close_fds=True,
                )
                return f"Launched {exe}"
        return None

    if sys.platform == "darwin":
        if Path("/Applications/Docker.app").exists() or shutil.which("open"):
            subprocess.Popen(
                ["open", "-g", "-a", "Docker"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return "Launched Docker Desktop (open -g -a Docker)"
        return None

    if shutil.which("systemctl"):
        cmds = [["systemctl", "start", "docker"]]
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            cmds.insert(0, ["systemctl", "--user", "start", "docker"])
        for cmd in cmds:
            try:
                res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
                if res.returncode == 0:
                    return f"Started daemon via {' '.join(cmd)}"
            except Exception:
                continue
    return None


def _connect_docker() -> docker.DockerClient:
    host = resolve_docker_host()
    if host:
        return docker.DockerClient(base_url=host, timeout=180)
    return docker.from_env(timeout=180)


def get_docker_client(
    autostart: bool = False,
    emit: Emit | None = None,
    timeout_s: float | None = None,
) -> docker.DockerClient:
    """Return a connected DockerClient, optionally auto-starting Docker if unreachable."""
    client: docker.DockerClient | None = None
    try:
        client = _connect_docker()
        client.ping()
        return client
    except Exception as first_exc:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass
        if not autostart or not _autostart_enabled():
            raise

        wait_s = _autostart_timeout() if timeout_s is None else timeout_s
        step = (
            LifecycleStep(
                emit,
                "docker_autostart",
                "Starting Docker engine",
                "Docker daemon is not running. Attempting to start it automatically and wait until ready.",
                equivalent=True,
            )
            if emit is not None
            else None
        )
        launched = _try_start_docker_daemon()
        if not launched:
            msg = f"Docker daemon is not running and could not be started automatically: {first_exc}"
            if step is not None:
                step.finish(msg, status="failed", exit_code=1)
            raise RuntimeError(msg) from first_exc

        deadline = time.monotonic() + wait_s
        last_exc: Exception = first_exc
        while time.monotonic() < deadline:
            time.sleep(2.0)
            candidate: docker.DockerClient | None = None
            try:
                candidate = _connect_docker()
                candidate.ping()
                if step is not None:
                    step.finish(f"{launched}\nDocker daemon is ready.", status="completed", exit_code=0)
                return candidate
            except Exception as exc:
                last_exc = exc
                if candidate is not None:
                    try:
                        candidate.close()
                    except Exception:
                        pass

        msg = f"{launched}, but Docker daemon did not become ready within {wait_s:.0f}s: {last_exc}"
        if step is not None:
            step.finish(msg, status="failed", exit_code=1)
        raise RuntimeError(msg) from last_exc


def docker_env() -> dict[str, str]:
    env = dict(os.environ)
    host = resolve_docker_host()
    if host:
        env["DOCKER_HOST"] = host
    return env


Emit = Callable[[EventType, str, str, dict], None]


class LifecycleStep:
    """Record an operation and its reasoning before it runs, then its actual result."""

    def __init__(self, emit: Emit, action: str, title: str, reason: str, command: str | None = None,
                 equivalent: bool = False, **extra):
        self.emit = emit
        self.title = title
        self.action = action
        self.t0 = time.monotonic()
        self.done = False
        self.commands = [command] if command else []
        self.meta = {"lifecycle_id": uuid.uuid4().hex, "lifecycle_title": title, **extra}
        emit(
            EventType.CONTAINER_LIFECYCLE, title, reason,
            {**self.meta, "action": action, "lifecycle_phase": "start",
             "commands": list(self.commands), "equivalent": equivalent},
        )

    def finish(self, output: str, status: str = "completed", exit_code: int | None = None,
               commands: list[str] | None = None, **extra) -> None:
        if self.done:
            return
        self.done = True
        self.emit(
            EventType.CONTAINER_LIFECYCLE,
            self.title,
            output,
            {**self.meta, **extra, "action": self.action, "lifecycle_phase": "end",
             "commands": self.commands if commands is None else commands,
             "status": status, "exit_code": exit_code,
             "duration_s": round(time.monotonic() - self.t0, 2)},
        )


def _image_details(image) -> str:
    attrs = getattr(image, "attrs", None) or {}
    lines = [f"Image ID: {image.id}"]
    digests = attrs.get("RepoDigests") or []
    for digest in digests:
        lines.append(f"Repo digest: {digest}")
    if not digests:
        lines.append("Repo digest: none recorded (local image)")
    return "\n".join(lines)


def _env_entries(environment) -> list[str]:
    if not environment:
        return []
    if isinstance(environment, dict):
        return [str(k) for k in environment]
    return [str(v).split("=", 1)[0] for v in environment]


def docker_run_command(kwargs: dict) -> str:
    """Reconstruct the CLI equivalent of the Docker SDK arguments, omitting environment values."""
    args = ["docker", "run"]

    def add(flag: str, value=None):
        args.append(flag)
        if value is not None:
            args.append(str(value))

    def many(flag: str, values):
        if isinstance(values, str):
            values = [values]
        for v in values or []:
            add(flag, v)

    simple = {
        "name": "--name",
        "network_mode": "--network",
        "network": "--network",
        "user": "--user",
        "working_dir": "--workdir",
        "mem_limit": "--memory",
        "memswap_limit": "--memory-swap",
        "mem_reservation": "--memory-reservation",
        "pids_limit": "--pids-limit",
        "cpu_quota": "--cpu-quota",
        "cpu_period": "--cpu-period",
        "cpu_shares": "--cpu-shares",
        "cpuset_cpus": "--cpuset-cpus",
        "shm_size": "--shm-size",
        "hostname": "--hostname",
        "pid_mode": "--pid",
        "ipc_mode": "--ipc",
        "platform": "--platform",
        "stop_timeout": "--stop-timeout",
    }
    lists = {
        "cap_add": "--cap-add",
        "cap_drop": "--cap-drop",
        "security_opt": "--security-opt",
        "dns": "--dns",
        "devices": "--device",
        "group_add": "--group-add",
    }
    for key, value in kwargs.items():
        if key in {"image", "command"}:
            continue
        if key == "detach":
            if value:
                add("-d")
        elif key == "remove":
            if value:
                add("--rm")
        elif key in simple:
            add(simple[key], value)
        elif key in lists:
            many(lists[key], value)
        elif key == "nano_cpus":
            add("--cpus", value / 1_000_000_000)
        elif key == "cpus":
            add("--cpus", value)
        elif key in {"privileged", "read_only", "init"}:
            if value:
                add("--" + key.replace("_", "-"))
        elif key == "labels":
            if isinstance(value, dict):
                for k, v in value.items():
                    add("--label", f"{k}={v}")
            else:
                many("--label", value)
        elif key == "environment":
            for name in _env_entries(value):
                add("--env", name + "=<redacted>")
        elif key == "volumes":
            if isinstance(value, dict):
                for source, spec in value.items():
                    if isinstance(spec, dict):
                        binding = spec.get("bind", "")
                        mode = spec.get("mode")
                        add("--volume", f"{source}:{binding}" + (f":{mode}" if mode else ""))
            else:
                many("--volume", value)
        elif key == "mounts":
            for mount in value or []:
                parts = []
                for field, label in (("Type", "type"), ("Source", "source"), ("Target", "target")):
                    if mount.get(field):
                        parts.append(f"{label}={mount[field]}")
                if mount.get("ReadOnly"):
                    parts.append("readonly")
                add("--mount", ",".join(parts))
        elif key == "tmpfs":
            for path, opts in (value or {}).items():
                add("--tmpfs", f"{path}:{opts}" if opts else path)
        elif key == "extra_hosts":
            if isinstance(value, dict):
                for host, addresses in value.items():
                    for address in addresses if isinstance(addresses, (list, tuple)) else [addresses]:
                        add("--add-host", f"{host}:{address}")
            else:
                many("--add-host", value)
        elif key == "entrypoint":
            if isinstance(value, (list, tuple)):
                add("--entrypoint", value[0] if value else "")
            else:
                add("--entrypoint", value)
        else:
            # Keep unexpected SDK options visible without exposing arbitrary values.
            add(f"<{key}=configured>")

    args.append(str(kwargs["image"]))
    entrypoint = kwargs.get("entrypoint")
    if isinstance(entrypoint, (list, tuple)) and len(entrypoint) > 1:
        args.extend(str(x) for x in entrypoint[1:])
    command = kwargs.get("command")
    if isinstance(command, str):
        args.extend(shlex.split(command))
    elif command:
        args.extend(str(x) for x in command)

    # One option per line keeps the recorded container specification readable.
    pieces: list[list[str]] = []
    i = 2
    boolean = {"-d", "--rm", "--privileged", "--read-only", "--init"}
    image_index = None
    while i < len(args):
        token = args[i]
        if token == str(kwargs["image"]) and image_index is None and (i == 2 or args[i - 1] in boolean or args[i-1] == "run" or pieces and pieces[-1] and args[i-1] == pieces[-1][-1]):
            image_index = i
            break
        if token in boolean or token.startswith("<"):
            pieces.append([token])
            i += 1
        elif token.startswith("-"):
            pieces.append(args[i:i + 2])
            i += 2
        else:
            break
    if image_index is None:
        return shlex.join(args)
    lines = ["docker run"] + [shlex.join(p) for p in pieces] + [shlex.join(args[image_index:])]
    if len(lines) <= 3:
        return " ".join(lines)
    return (" " + chr(92) + "\n  ").join([lines[0] + " " + lines[1]] + lines[2:])


def _container_defaults(attrs: dict) -> list[str]:
    config = attrs.get("Config") or {}
    host = attrs.get("HostConfig") or {}
    user = config.get("User") or "root (default)"
    workdir = config.get("WorkingDir") or "/ (default)"
    env_names = _env_entries(config.get("Env") or [])
    lines = [
        f"Effective user: {user}",
        f"Effective working directory: {workdir}",
        f"Effective network: {host.get('NetworkMode') or 'default'}",
    ]
    for mount in attrs.get("Mounts") or []:
        mode = "read-only" if mount.get("RW") is False else "read-write"
        lines.append(f"Mount: {mount.get('Source') or mount.get('Name') or '?'} -> {mount.get('Destination')} ({mode})")
    cap_drop = host.get("CapDrop") or []
    cap_add = host.get("CapAdd") or []
    security = host.get("SecurityOpt") or []
    lines.append(
        "Capabilities: "
        + (f"add={','.join(cap_add)}; " if cap_add else "")
        + (f"drop={','.join(cap_drop)}" if cap_drop else ("default set" if not cap_add else "default set"))
    )
    lines.append("Security options: " + (", ".join(security) if security else "Docker defaults"))
    memory = host.get("Memory") or 0
    nano = host.get("NanoCpus") or 0
    pids = host.get("PidsLimit")
    limits = []
    if memory:
        limits.append(f"memory={memory} bytes")
    if nano:
        limits.append(f"cpus={nano / 1_000_000_000:g}")
    if pids:
        limits.append(f"pids={pids}")
    lines.append("Resource limits: " + (", ".join(limits) if limits else "none set"))
    lines.append("Environment variable names: " + (", ".join(dict.fromkeys(env_names)) if env_names else "none"))
    return lines


def ensure_toolkit_image(client: docker.DockerClient, image_name: str, emit: Callable[[EventType, str, str, dict], None]) -> None:
    """Verify the scanner image exists locally, building it from docker/ if missing."""
    lookup = LifecycleStep(
        emit, "image_lookup", "Toolkit image",
        f"Check whether the selected scanner image {image_name} is already available locally.",
        shlex.join(["docker", "image", "inspect", image_name]),
        equivalent=True, image=image_name,
    )
    try:
        image = client.images.get(image_name)
        lookup.finish(
            f"Image: {image_name}\nSource: cached (already present locally)\n" + _image_details(image),
            source="cached", image_id=image.id,
        )
        return
    except ImageNotFound:
        lookup.finish(f"Image: {image_name}\nNot found locally.", status="completed", source="missing")
    except DockerException as exc:
        lookup.finish(f"Could not inspect image: {exc}", status="failed")
        raise

    repo_root = Path(__file__).resolve().parent.parent
    dockerfile = (
        repo_root / "docker" / "Dockerfile.web-scanner"
        if image_name == WEB_SCANNER_IMAGE
        else repo_root / "docker" / "Dockerfile.repo-scanner"
    )
    build_args = {
        "path": str(dockerfile.parent),
        "dockerfile": dockerfile.name,
        "tag": image_name,
        "rm": True,
    }
    command = shlex.join([
        "docker", "build", "--tag", build_args["tag"],
        "--file", str(Path(build_args["path"]) / build_args["dockerfile"]),
        build_args["path"],
    ])
    build = LifecycleStep(
        emit, "image_build", "Build toolkit image",
        f"The image is not cached, so build {image_name} from {dockerfile.name}.",
        command, equivalent=True, image=image_name, source="built",
    )
    try:
        image, logs = client.images.build(**build_args)
        chunks = []
        for entry in logs or []:
            if isinstance(entry, dict):
                text = entry.get("stream") or entry.get("error") or ""
                chunks.append(str(text))
        build.finish(
            f"Image: {image_name}\nSource: built locally\n" + _image_details(image)
            + (("\nBuild output:\n" + "\n".join("".join(chunks).splitlines()[-12:])) if chunks else ""),
            image_id=image.id,
        )
    except Exception as exc:
        build.finish(f"Build failed: {exc}", status="failed")
        raise


def _clip_process_output(stdout, stderr, limit: int = 12) -> str:
    def decode(v):
        if v is None:
            return ""
        return v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
    lines = [ln for ln in (decode(stdout) + "\n" + decode(stderr)).splitlines() if ln.strip()]
    return "\n".join(lines[-limit:])


def build_target_image_tar(repo_path: Path, dockerfile_rel: str, emit: Callable[[EventType, str, str, dict], None]) -> Path | None:
    """Build a temporary image from the target repo's Dockerfile and export as tar for Dockle."""
    tag = f"mantis-target-tmp:{int(time.time())}"
    tmp_dir = Path(tempfile.mkdtemp(prefix="mantis-dockle-"))
    tar_path = tmp_dir / "target-image.tar"
    env = docker_env()
    active: LifecycleStep | None = None
    success = False
    try:
        build_cmd = ["docker", "build", "-t", tag, "-f", str(repo_path / dockerfile_rel), str(repo_path)]
        active = LifecycleStep(
            emit, "target_image_build", "Build target image for Dockle",
            f"Build a temporary image from {dockerfile_rel} so Dockle can inspect the image without mounting the host Docker socket.",
            shlex.join(build_cmd), image=tag, dockerfile=dockerfile_rel,
        )
        result = subprocess.run(
            build_cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=180,
        )
        output = f"Built temporary image {tag}.\nExit code: {result.returncode}"
        captured = _clip_process_output(result.stdout, result.stderr)
        if captured:
            output += "\n" + captured
        active.finish(output, exit_code=result.returncode)

        save_cmd = ["docker", "save", "-o", str(tar_path), tag]
        active = LifecycleStep(
            emit, "target_image_save", "Save target image archive",
            "Export the temporary image as a tar archive that can be mounted read-only into the scanner container.",
            shlex.join(save_cmd), image=tag,
        )
        result = subprocess.run(
            save_cmd, env=env, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=120,
        )
        output = f"Saved archive: {tar_path}\nSize: {tar_path.stat().st_size:,} bytes\nExit code: {result.returncode}"
        captured = _clip_process_output(result.stdout, result.stderr)
        if captured:
            output += "\n" + captured
        active.finish(output, exit_code=result.returncode)
        success = True
        return tar_path
    except Exception as exc:
        detail = str(exc)
        code = None
        if isinstance(exc, subprocess.CalledProcessError):
            code = exc.returncode
            captured = _clip_process_output(exc.stdout, exc.stderr)
            if captured:
                detail += "\n" + captured
        if active is not None:
            active.finish(f"{detail}\nDockle will be skipped; the other scanners will continue.", status="failed", exit_code=code)
        return None
    finally:
        remove_cmd = ["docker", "rmi", "-f", tag]
        cleanup = LifecycleStep(
            emit, "target_image_remove", "Remove temporary target image",
            "The saved archive is sufficient for Dockle, so remove the temporary image tag from Docker."
            if success else "Remove any temporary image left by the unsuccessful build.",
            shlex.join(remove_cmd), image=tag,
        )
        try:
            result = subprocess.run(remove_cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            captured = _clip_process_output(result.stdout, result.stderr)
            cleanup.finish(
                f"Exit code: {result.returncode}" + ("\n" + captured if captured else ""),
                status="completed" if result.returncode == 0 else ("failed" if success else "skipped"),
                exit_code=result.returncode,
            )
        except OSError as exc:
            cleanup.finish(f"Could not remove temporary image: {exc}", status="failed")
        if not success:
            cleanup_temp_directory(tmp_dir, emit)


def cleanup_temp_directory(path: Path, emit: Emit) -> None:
    path = Path(path)
    try:
        entries = sorted(p.name for p in path.iterdir()) if path.is_dir() else []
    except OSError:
        entries = []
    command = shlex.join(["rm", "-rf", "--", str(path)])
    step = LifecycleStep(
        emit, "temp_cleanup", "Remove temporary files",
        "Delete temporary files that are no longer needed now that the scan has finished with them.",
        command, equivalent=True, path=str(path),
    )
    errors: list[str] = []
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        errors.append(str(exc))
    exists = path.exists()
    lines = []
    if entries:
        lines.append("Contents before cleanup: " + ", ".join(entries))
    lines.extend(errors)
    lines.append(f"Verification: {path} " + ("still exists." if exists else "no longer exists."))
    step.finish("\n".join(lines), status="failed" if exists else "completed")


SCANNER_REASONS = {
    "trivy": "Check the target for known vulnerabilities in its packages and for misconfigurations.",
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
        self.container_id = ""
        self.container_name = f"mantis-scan-{uuid.uuid4().hex[:8]}"
        self.started_at: float | None = None

    def _context(self) -> dict:
        return {
            "container_id": self.container_id_short,
            "container_name": self.container_name,
        }

    def __enter__(self) -> "EphemeralContainerSession":
        self.client = get_docker_client(autostart=True, emit=self.emit)
        try:
            ensure_toolkit_image(self.client, self.image, self.emit)
        except Exception:
            self.client.close()
            raise

        run_kwargs: dict = {
            "image": self.image,
            "name": self.container_name,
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

        if self.image == WEB_SCANNER_IMAGE:
            reason = "Start a separate web-scanner container running OWASP ZAP. Give it a writable working directory for its report."
            if self.network_mode == "host":
                reason += " Use the host network so the scanner can reach the local web application."
            elif self.network_mode:
                reason += f" Use the {self.network_mode} network to reach the web application."
        elif any(isinstance(v, dict) and v.get("bind") == "/image-input" for v in self.volumes.values()):
            reason = "Start a separate scanner container with Trivy, Grype, and Dockle. Mount the saved image archive read-only, without the host Docker socket."
        else:
            reason = "Start a separate repository-scanner container with Trivy, Grype, Gitleaks, Semgrep, and the other selected scanners."
            if any(isinstance(v, dict) and v.get("bind") == "/target" and v.get("mode") == "ro" for v in self.volumes.values()):
                reason += " Mount the repository read-only to prevent changes to its files."

        mounts = []
        for source, spec in self.volumes.items():
            mounts.append({
                "source": source,
                "target": spec.get("bind", ""),
                "read_only": spec.get("mode", "rw").split(",")[0] == "ro",
            })
        step = LifecycleStep(
            self.emit, "start", f"Create container {self.container_name}", reason,
            docker_run_command(run_kwargs), equivalent=True,
            container_name=self.container_name, image=self.image, mounts=mounts,
        )
        try:
            self.container = self.client.containers.run(**run_kwargs)
        except Exception as exc:
            # Docker can leave a created container behind if starting it fails.
            cleanup_lines = []
            try:
                leftover = self.client.containers.get(self.container_name)
                leftover.remove(force=True)
                cleanup_lines.append(f"Removed leftover container {self.container_name}.")
            except docker.errors.NotFound:
                cleanup_lines.append(f"No container named {self.container_name} remains.")
            except DockerException as cleanup_exc:
                cleanup_lines.append(f"Could not verify or remove leftover container: {cleanup_exc}")
            step.finish("\n".join([f"Container creation failed: {exc}", *cleanup_lines]), status="failed")
            self.client.close()
            raise

        self.container_id = self.container.id
        self.container_id_short = self.container.short_id
        self.started_at = time.monotonic()
        lines = [f"Container ID: {self.container_id}", f"Name: {self.container_name}"]
        try:
            self.container.reload()
            attrs = self.container.attrs or {}
            state = attrs.get("State") or {}
            lines.extend([
                f"Start time: {state.get('StartedAt') or 'not reported'}",
                f"Status: {state.get('Status') or 'not reported'}",
            ])
            lines.extend(_container_defaults(attrs))
            if attrs.get("Image"):
                lines.append(f"Image ID: {attrs['Image']}")
        except DockerException as exc:
            lines.append(f"Container was created, but inspection failed: {exc}")
        step.finish("\n".join(lines), **self._context())
        return self

    def exec_command(self, scanner: str, cmd: str, timeout: int = 240) -> tuple[int, str]:
        """Execute a scanner command inside the scanner container and emit start/output/complete events."""
        assert self.container is not None
        reason = SCANNER_REASONS.get(scanner)
        if reason:
            self.emit(
                EventType.AGENT_THOUGHT,
                f"Preparing {scanner}",
                reason,
                {"scanner": scanner, "stage": "before_command", "source": "scan-plan", **self._context()},
            )
        exec_cmd = ["/bin/sh", "-c", cmd]
        self.emit(
            EventType.COMMAND_START,
            f"Running {scanner}",
            cmd,
            {
                "scanner": scanner,
                **self._context(),
                "command": cmd,
                "exec_command": shlex.join(["docker", "exec", self.container_name, *exec_cmd]),
            },
        )
        t0 = time.monotonic()
        exec_res = self.container.exec_run(exec_cmd, demux=False)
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
                {"scanner": scanner, **self._context(), "lines": len(output.splitlines())},
            )

        self.emit(
            EventType.COMMAND_COMPLETE,
            f"{scanner} completed (exit {exit_code}, {elapsed}s)",
            f"Finished {scanner} in {elapsed}s inside container {self.container_name}.",
            {"scanner": scanner, "exit_code": exit_code, "duration_s": elapsed, **self._context()},
        )
        return exit_code, output

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        try:
            if self.container is not None:
                cid = self.container_id or self.container.id
                kill_cmd = shlex.join(["docker", "kill", "--signal", "SIGKILL", cid])
                inspect_cmd = shlex.join(["docker", "container", "inspect", cid])
                step = LifecycleStep(
                    self.emit, "destroy", f"Remove container {self.container_name}",
                    ("The scan stopped with an error, so terminate and remove its container."
                     if exc_type else "All scanner commands have finished. Terminate and remove the container and verify that it is gone."),
                    kill_cmd, equivalent=True, **self._context(), image=self.image,
                )
                commands: list[str] = []
                lines: list[str] = []
                status = "completed"
                verified = False
                container_exit = None
                force = False
                try:
                    try:
                        self.container.reload()
                        before = (self.container.attrs or {}).get("State") or {}
                        lines.append(f"Before teardown: status={before.get('Status', 'unknown')}")
                        if before.get("Running") or before.get("Status") in {"running", "paused", "restarting"}:
                            commands.append(kill_cmd)
                            self.container.kill(signal="SIGKILL")
                        self.container.reload()
                        stopped = (self.container.attrs or {}).get("State") or {}
                        container_exit = stopped.get("ExitCode")
                        lines.append(
                            f"Stopped: status={stopped.get('Status', 'unknown')}, "
                            f"container exit code={container_exit}"
                        )
                        if stopped.get("FinishedAt"):
                            lines.append(f"Stopped at: {stopped['FinishedAt']}")
                    except docker.errors.NotFound:
                        lines.append("Container was already absent.")
                    except DockerException as exc:
                        force = True
                        lines.append(f"Could not stop or inspect container separately: {exc}; using forced removal.")

                    remove_cmd = shlex.join(["docker", "rm", *(["--force"] if force else []), cid])
                    commands.append(remove_cmd)
                    if force:
                        self.container.remove(force=True)
                    else:
                        self.container.remove()
                    lines.append(f"Removed: {self.container_name}")
                    lines.append("Removal result: Docker API request succeeded.")
                except docker.errors.NotFound:
                    lines.append("Container was already absent when removal was requested.")
                except (DockerException, requests.RequestException) as exc:
                    status = "failed"
                    lines.append(f"Removal failed: {exc}")
                    if not force:
                        # Retry with forced removal to avoid leaving a scanner container behind.
                        try:
                            commands.append(shlex.join(["docker", "rm", "--force", cid]))
                            self.container.remove(force=True)
                            lines.append(f"Removed with forced fallback: {self.container_name}")
                            status = "completed"
                        except DockerException as retry_exc:
                            lines.append(f"Forced removal failed: {retry_exc}")

                commands.append(inspect_cmd)
                try:
                    try:
                        self.client.containers.get(cid)
                        verified = False
                        status = "failed"
                        lines.append(f"Verification: docker container inspect still finds {cid}.")
                    except docker.errors.NotFound as exc:
                        verified = True
                        lines.append(f"Verification: Docker returned {getattr(exc, 'status_code', 404) or 404} Not Found; container {self.container_id_short} no longer exists.")

                    filters = {"id": cid}
                    commands.append(shlex.join(["docker", "ps", "-a", "--filter", f"id={cid}", "--format", "{{.ID}} {{.Names}} {{.Status}}"]))
                    remaining = self.client.containers.list(all=True, filters=filters)
                    if remaining:
                        status = "failed"
                        lines.append("Remaining containers: " + ", ".join(
                            f"{c.short_id} {c.name} {c.status}" for c in remaining
                        ))
                    else:
                        lines.append("Remaining containers matching this ID: 0")
                except DockerException as exc:
                    status = "failed"
                    lines.append(f"Verification failed: {exc}")

                if self.started_at is not None:
                    lines.append(f"Container lifetime: {time.monotonic() - self.started_at:.2f}s")
                step.finish("\n".join(lines), status=status, commands=commands,
                            removed=verified and status == "completed", container_exit_code=container_exit)
        finally:
            if self.client is not None:
                self.client.close()


def rewrite_target_for_container(url: str) -> tuple[str, str]:
    """Choose container network mode so localhost targets on the host are reachable from ZAP container."""
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return url, "host"
    return url, "bridge"
