import json
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace

import docker
import pytest

from mantis import agent, containers
from mantis.models import EventType, ReconProfile, ScanEvent, ScanRecord, ScanStatus, TargetType
from mantis.pdf_report import generate_pdf_report


class FakeDocker:
    def __init__(self, cached=True):
        self.exists = False
        self.kwargs = None
        self.closed = False
        self.keep_after_remove = False
        self.image = SimpleNamespace(id="sha256:abc123", attrs={"RepoDigests": ["toolkit@sha256:def456"]})
        self.cached = cached
        self.images = SimpleNamespace(get=self.get_image, build=self.build_image)
        self.containers = SimpleNamespace(run=self.run, get=self.get, list=self.list)
        self.id = "a" * 64
        self.short_id = self.id[:12]
        self.name = ""
        self.status = "running"
        self.attrs = {}

    def get_image(self, name):
        if not self.cached:
            raise docker.errors.ImageNotFound("missing")
        return self.image

    def build_image(self, **kwargs):
        self.build_kwargs = kwargs
        return self.image, [{"stream": "Successfully built abc123\n"}]

    def run(self, **kwargs):
        self.kwargs = kwargs
        self.exists = True
        self.name = kwargs["name"]
        mounts = [
            {"Source": src, "Destination": spec["bind"], "RW": spec["mode"] != "ro"}
            for src, spec in kwargs["volumes"].items()
        ]
        self.attrs = {
            "State": {"Status": "running", "Running": True, "StartedAt": "2026-12-31T04:00:00Z", "ExitCode": 0},
            "Config": {"User": "zap", "WorkingDir": "/zap/wrk", "Env": ["API_TOKEN=inherited-secret"]},
            "HostConfig": {"NetworkMode": kwargs.get("network_mode", "bridge")},
            "Mounts": mounts,
            "Image": self.image.id,
        }
        return self

    def reload(self):
        if not self.exists:
            raise docker.errors.NotFound("missing")

    def exec_run(self, cmd, demux=False):
        return SimpleNamespace(output=b"{}", exit_code=0)

    def kill(self, signal):
        assert signal == "SIGKILL"
        self.status = "exited"
        self.attrs["State"].update(Status="exited", Running=False, ExitCode=137, FinishedAt="2026-12-31T04:01:00Z")

    def remove(self, **kwargs):
        if not self.keep_after_remove:
            self.exists = False

    def get(self, cid):
        if self.exists:
            return self
        raise docker.errors.NotFound("No such container")

    def list(self, all=False, filters=None):
        return [self] if self.exists else []

    def close(self):
        self.closed = True


class Recorder:
    def __init__(self):
        self.events = []

    def __call__(self, event_type, title, detail="", metadata=None):
        self.events.append(ScanEvent(scan_id="scan-life", event_type=event_type, title=title, detail=detail, metadata=metadata or {}))

    def starts(self, action=None):
        return [e for e in self.events if e.metadata.get("lifecycle_phase") == "start"
                and (action is None or e.metadata["action"] == action)]

    def end(self, action):
        return next(e for e in self.events if e.metadata.get("lifecycle_phase") == "end"
                    and e.metadata["action"] == action)


def test_container_lifecycle_records_creation_execution_and_removal(monkeypatch):
    fake = FakeDocker()
    emit = Recorder()
    monkeypatch.setattr(containers, "get_docker_client", lambda *args, **kwargs: fake)
    with containers.EphemeralContainerSession(
        image=containers.REPO_SCANNER_IMAGE, emit=emit,
        volumes={"/tmp/my repo": {"bind": "/target", "mode": "ro"}},
    ) as session:
        session.exec_command("trivy", "trivy fs /target")

    actions = [e.metadata["action"] for e in emit.starts()]
    assert actions == ["image_lookup", "start", "destroy"]
    assert "Source: cached" in emit.end("image_lookup").detail
    assert "sha256:abc123" in emit.end("image_lookup").detail

    command = emit.starts("start")[0].metadata["commands"][0].replace("\\\n", " ")
    args = shlex.split(command)
    assert args[:2] == ["docker", "run"]
    assert args[args.index("--name") + 1] == fake.kwargs["name"]
    assert args[args.index("--volume") + 1] == "/tmp/my repo:/target:ro"
    assert args[-1] == containers.REPO_SCANNER_IMAGE

    created = emit.end("start")
    assert fake.id in created.detail
    assert "2026-12-31T04:00:00Z" in created.detail
    assert "Status: running" in created.detail
    assert "API_TOKEN" in created.detail
    assert "inherited-secret" not in json.dumps([e.model_dump(mode="json") for e in emit.events])

    executed = next(e for e in emit.events if e.event_type == EventType.COMMAND_START)
    assert executed.metadata["container_name"] == fake.name
    assert shlex.split(executed.metadata["exec_command"]) == [
        "docker", "exec", fake.name, "/bin/sh", "-c", "trivy fs /target"
    ]

    removed = emit.end("destroy")
    assert removed.metadata["commands"][:2] == [
        f"docker kill --signal SIGKILL {fake.id}", f"docker rm {fake.id}"
    ]
    assert removed.metadata["container_exit_code"] == 137
    assert removed.metadata["removed"] is True
    assert "404 Not Found" in removed.detail
    assert "Remaining containers matching this ID: 0" in removed.detail
    assert fake.closed


def test_missing_toolkit_image_records_build(monkeypatch):
    fake = FakeDocker(cached=False)
    emit = Recorder()
    containers.ensure_toolkit_image(fake, containers.WEB_SCANNER_IMAGE, emit)
    assert [e.metadata["action"] for e in emit.starts()] == ["image_lookup", "image_build"]
    command = emit.starts("image_build")[0].metadata["commands"][0]
    assert command.startswith("docker build ")
    assert "Dockerfile.web-scanner" in command
    assert emit.end("image_build").metadata["source"] == "built"


def test_run_command_redacts_environment_and_includes_security_limits():
    command = containers.docker_run_command({
        "image": "scanner:1",
        "detach": True,
        "name": "mantis-scan-test",
        "user": "1000",
        "working_dir": "/work",
        "network_mode": "none",
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges"],
        "mem_limit": "512m",
        "pids_limit": 64,
        "environment": {"SECRET_KEY": "do-not-log", "MODE": "private"},
        "volumes": {"/tmp/work": {"bind": "/work", "mode": "rw"}},
        "command": ["sleep", "infinity"],
    })
    args = shlex.split(command.replace("\\\n", " "))
    for flag, value in [
        ("--user", "1000"), ("--workdir", "/work"), ("--network", "none"),
        ("--cap-drop", "ALL"), ("--security-opt", "no-new-privileges"),
        ("--memory", "512m"), ("--pids-limit", "64"), ("--volume", "/tmp/work:/work:rw"),
    ]:
        assert args[args.index(flag) + 1] == value
    assert "SECRET_KEY=<redacted>" in command
    assert "do-not-log" not in command
    assert "private" not in command


def test_teardown_reports_container_that_remains(monkeypatch):
    fake = FakeDocker()
    fake.keep_after_remove = True
    emit = Recorder()
    monkeypatch.setattr(containers, "get_docker_client", lambda *args, **kwargs: fake)
    with pytest.raises(RuntimeError):
        with containers.EphemeralContainerSession(image=containers.REPO_SCANNER_IMAGE, emit=emit):
            raise RuntimeError("scanner failed")
    removed = emit.end("destroy")
    assert removed.metadata["status"] == "failed"
    assert removed.metadata["removed"] is False
    assert "still finds" in removed.detail
    assert "error" in emit.starts("destroy")[0].detail


def test_target_image_build_export_and_cleanup(monkeypatch, tmp_path):
    calls = []

    def run(cmd, **kwargs):
        calls.append(cmd)
        if cmd[1] == "save":
            Path(cmd[cmd.index("-o") + 1]).write_bytes(b"archive")
        return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

    monkeypatch.setattr(containers.subprocess, "run", run)
    emit = Recorder()
    archive = containers.build_target_image_tar(tmp_path, "Dockerfile", emit)
    assert archive is not None and archive.exists()
    containers.cleanup_temp_directory(archive.parent, emit)
    assert [e.metadata["action"] for e in emit.starts()] == [
        "target_image_build", "target_image_save", "target_image_remove", "temp_cleanup"
    ]
    assert [shlex.split(e.metadata["commands"][0]) for e in emit.starts()[:3]] == calls
    assert not archive.parent.exists()
    assert "no longer exists" in emit.end("temp_cleanup").detail


def test_failed_target_build_cleans_up_temporary_directory(monkeypatch, tmp_path):
    def run(cmd, **kwargs):
        if cmd[1] == "build":
            raise subprocess.CalledProcessError(2, cmd, output="", stderr="build error")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="No such image")

    monkeypatch.setattr(containers.subprocess, "run", run)
    emit = Recorder()
    assert containers.build_target_image_tar(tmp_path, "Dockerfile", emit) is None
    assert emit.end("target_image_build").metadata["exit_code"] == 2
    path = Path(emit.end("temp_cleanup").metadata["path"])
    assert not path.exists()


def test_passive_scan_records_that_no_container_was_created(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(
        agent, "run_web_recon",
        lambda target: (ReconProfile(target=target, target_type=TargetType.WEB_APPLICATION), []),
    )

    def unexpected(*args, **kwargs):
        raise AssertionError("Passive scan must not start a container")

    monkeypatch.setattr(agent, "EphemeralContainerSession", unexpected)
    events = []
    record = agent.run_assessment("scan-passive", "https://example.com", False, on_event=events.append)
    assert record.status == ScanStatus.COMPLETED
    start = next(e for e in events if e.metadata.get("action") == "container_skipped"
                 and e.metadata.get("lifecycle_phase") == "start")
    end = next(e for e in events if e.metadata.get("action") == "container_skipped"
               and e.metadata.get("lifecycle_phase") == "end")
    assert start.title == "No container created"
    assert start.detail == record.authorization.reason
    assert end.metadata["containers_created"] == 0
    assert start.metadata["commands"] == []


def test_pdf_audit_includes_all_lifecycle_steps(monkeypatch, tmp_path):
    from mantis import pdf_report

    fake = FakeDocker()
    emit = Recorder()
    monkeypatch.setattr(containers, "get_docker_client", lambda *args, **kwargs: fake)
    with containers.EphemeralContainerSession(image=containers.REPO_SCANNER_IMAGE, emit=emit) as session:
        for _ in range(32):
            session.exec_command("trivy", "trivy fs /target")

    captured = []
    original = pdf_report.Paragraph

    def paragraph(text, *args, **kwargs):
        captured.append(text)
        return original(text, *args, **kwargs)

    monkeypatch.setattr(pdf_report, "Paragraph", paragraph)
    record = ScanRecord(id="scan-life", target=str(tmp_path), status=ScanStatus.COMPLETED)
    output = generate_pdf_report(record, emit.events, tmp_path / "report.pdf")
    text = "\n".join(captured)
    assert output.read_bytes().startswith(b"%PDF-")
    assert "docker run" in text
    assert f"docker rm {fake.id}" in text
    assert "404 Not Found" in text
    assert f"inside {fake.name}" in text


def test_get_docker_client_already_running_skips_autostart(monkeypatch):
    class AliveClient:
        def ping(self):
            return True

        def close(self):
            pass

    launched = []
    monkeypatch.setattr(containers, "_connect_docker", lambda: AliveClient())
    monkeypatch.setattr(containers, "_try_start_docker_daemon", lambda: launched.append(True) or "launched")
    client = containers.get_docker_client(autostart=True, emit=Recorder())
    assert isinstance(client, AliveClient)
    assert launched == []


def test_get_docker_client_autostart_launches_and_waits(monkeypatch):
    class FakeClient:
        def __init__(self, alive: bool):
            self.alive = alive

        def ping(self):
            if not self.alive:
                raise RuntimeError("daemon not running")
            return True

        def close(self):
            pass

    attempts = {"n": 0}

    def fake_connect():
        attempts["n"] += 1
        return FakeClient(alive=attempts["n"] >= 3)

    launched = []
    emit = Recorder()
    monkeypatch.delenv("MANTIS_AUTOSTART_DOCKER", raising=False)
    monkeypatch.setattr(containers, "_connect_docker", fake_connect)
    monkeypatch.setattr(containers, "_try_start_docker_daemon", lambda: launched.append(True) or "Launched Docker Desktop")
    monkeypatch.setattr(containers.time, "sleep", lambda _: None)

    client = containers.get_docker_client(autostart=True, emit=emit, timeout_s=10)
    assert client.alive is True
    assert launched == [True]
    assert emit.end("docker_autostart").metadata["status"] == "completed"


def test_get_docker_client_autostart_disabled_by_env(monkeypatch):
    class DeadClient:
        def ping(self):
            raise RuntimeError("daemon down")

        def close(self):
            pass

    launched = []
    monkeypatch.setenv("MANTIS_AUTOSTART_DOCKER", "0")
    monkeypatch.setattr(containers, "_connect_docker", lambda: DeadClient())
    monkeypatch.setattr(containers, "_try_start_docker_daemon", lambda: launched.append(True) or "launched")

    with pytest.raises(RuntimeError, match="daemon down"):
        containers.get_docker_client(autostart=True, emit=Recorder())
    assert launched == []


def test_get_docker_client_autostart_timeout_raises(monkeypatch):
    class DeadClient:
        def ping(self):
            raise RuntimeError("still starting")

        def close(self):
            pass

    clock = {"t": 0.0}

    def fake_monotonic():
        clock["t"] += 3.0
        return clock["t"]

    emit = Recorder()
    monkeypatch.delenv("MANTIS_AUTOSTART_DOCKER", raising=False)
    monkeypatch.setattr(containers, "_connect_docker", lambda: DeadClient())
    monkeypatch.setattr(containers, "_try_start_docker_daemon", lambda: "Launched Docker Desktop")
    monkeypatch.setattr(containers.time, "sleep", lambda _: None)
    monkeypatch.setattr(containers.time, "monotonic", fake_monotonic)

    with pytest.raises(RuntimeError, match="did not become ready"):
        containers.get_docker_client(autostart=True, emit=emit, timeout_s=5)
    assert emit.end("docker_autostart").metadata["status"] == "failed"
