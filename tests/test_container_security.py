import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from mantis import agent
from mantis.image_scan import assign_layers, container_posture
from mantis.models import Finding, ScanRecord, ScanStatus, Severity, TargetType
from mantis.parsers import deduplicate_and_prioritize
from mantis.recon import classify_target
from mantis.runtime_checks import evaluate_runtime
from mantis.server import create_app
from mantis.storage import ScanStore


@pytest.mark.parametrize("target,expected", [
    ("nginx:1.19", TargetType.CONTAINER_IMAGE),
    ("python:3.8-slim", TargetType.CONTAINER_IMAGE),
    ("mantis-vuln-webapp:latest", TargetType.CONTAINER_IMAGE),
    ("docker.io/library/nginx:1.19", TargetType.CONTAINER_IMAGE),
    ("ghcr.io/owner/app:v1", TargetType.CONTAINER_IMAGE),
    ("nginx@sha256:" + "a" * 64, TargetType.CONTAINER_IMAGE),
    ("image:nginx", TargetType.CONTAINER_IMAGE),
    ("container:mantis-lab-risky", TargetType.CONTAINER_RUNTIME),
    ("container:abc123", TargetType.CONTAINER_RUNTIME),
    ("http://127.0.0.1:3009", TargetType.WEB_APPLICATION),
    ("127.0.0.1:3009", TargetType.WEB_APPLICATION),
    ("localhost:8080", TargetType.WEB_APPLICATION),
    ("https://example.com", TargetType.WEB_APPLICATION),
    ("example.com:8443", TargetType.WEB_APPLICATION),
])
def test_classification(target, expected, tmp_path, monkeypatch):
    monkeypatch.setattr("mantis.targets.local_image_info", lambda ref: None)
    assert classify_target(target) == expected


@pytest.mark.skipif(os.name == "nt", reason="Windows forbids ':' in directory names")
def test_existing_paths_stay_repositories(tmp_path):
    repo = tmp_path / "myrepo:tag"
    repo.mkdir()
    assert classify_target(str(repo)) == TargetType.CONTAINER_REPO


def risky_inspect(**overrides):
    data = {
        "Name": "/mantis-lab-risky",
        "Id": "d7c6b90be343" + "0" * 52,
        "Image": "sha256:bf85",
        "State": {"Status": "running"},
        "Config": {"User": "root", "Image": "alpine:3.20", "Env": ["PATH=/usr/bin", "DB_PASSWORD=do-not-report"]},
        "HostConfig": {
            "Privileged": True,
            "CapAdd": ["CAP_SYS_ADMIN", "NET_ADMIN"],
            "SecurityOpt": ["seccomp=unconfined", "apparmor=unconfined"],
            "NetworkMode": "host",
            "PidMode": "host",
            "IpcMode": "host",
            "Memory": 0,
            "NanoCpus": 0,
            "CpuQuota": 0,
            "PidsLimit": None,
            "ReadonlyRootfs": False,
            "RestartPolicy": {"Name": "always"},
            "PortBindings": {"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8088"}]},
            "Binds": ["/var/run/docker.sock:/var/run/docker.sock", "/etc:/host-etc:ro"],
        },
        "Mounts": [
            {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True},
            {"Type": "bind", "Source": "/etc", "Destination": "/host-etc", "RW": False},
        ],
    }
    data.update(overrides)
    return data


def test_runtime_rules_flag_risky_fixture_without_secret_values():
    findings = evaluate_runtime(risky_inspect(), "mantis-lab-risky")
    by_rule = {f.rule_id: f for f in findings}
    for rule in [
        "CIS-4.1", "CIS-5.4", "CIS-5.3", "CIS-5.31", "CIS-5.5", "CIS-5.9",
        "CIS-5.15", "CIS-5.16", "CIS-5.10/5.11/5.28", "CIS-5.12", "CIS-5.25",
        "CIS-5.21", "CIS-5.1", "CIS-5.13", "CIS-4.10", "CIS-5.14",
    ]:
        assert rule in by_rule, rule
    assert all(f.layer == "runtime" for f in findings)
    assert by_rule["CIS-5.4"].severity == Severity.CRITICAL
    assert by_rule["CIS-5.31"].severity == Severity.CRITICAL
    blob = json.dumps([f.model_dump(mode="json") for f in findings])
    assert "do-not-report" not in blob
    assert "DB_PASSWORD" in blob


def test_hardened_runtime_has_no_findings():
    data = risky_inspect()
    data["Config"] = {"User": "1000", "Image": "alpine:3.20", "Env": ["PATH=/usr/bin"]}
    data["HostConfig"] = {
        "Privileged": False,
        "CapAdd": [],
        "SecurityOpt": ["no-new-privileges:true"],
        "NetworkMode": "bridge",
        "PidMode": "",
        "IpcMode": "private",
        "Memory": 268435456,
        "NanoCpus": 1000000000,
        "PidsLimit": 200,
        "ReadonlyRootfs": True,
        "RestartPolicy": {"Name": "on-failure"},
        "PortBindings": {"80/tcp": [{"HostIp": "127.0.0.1", "HostPort": "8088"}]},
    }
    data["Mounts"] = [{"Type": "bind", "Source": "/tmp/mantis-lab-bind", "Destination": "/lab-data", "RW": False}]
    assert evaluate_runtime(data, "safe") == []


def _vuln(scanner, location, cve="CVE-2021-1234"):
    return Finding(
        id=f"{scanner}-{cve}", scanner=scanner, scanners=[scanner], rule_id=cve,
        title=cve, severity=Severity.HIGH, category="Dependency Vulnerability (SCA)",
        description="", location=location, cve_or_cwe=cve,
    )


def test_image_scan_dedup_matches_trivy_and_grype_packages():
    trivy = _vuln("trivy", "/image-input/image.tar (debian 10.9) (libwebp6@0.6.1-2)", "CVE-2018-25009")
    grype = _vuln("grype", "/usr/share/doc/libwebp6/copyright (libwebp6@0.6.1-2)", "CVE-2018-25009")
    other = _vuln("grype", "/usr/share/doc/zlib/copyright (zlib@1.2)", "CVE-2018-25009")
    merged = deduplicate_and_prioritize([trivy, grype, other])
    assert len(merged) == 2
    both = next(f for f in merged if "libwebp6" in f.location)
    assert both.scanners == ["trivy", "grype"]


def test_repo_dedup_still_merges_same_package():
    a = _vuln("trivy", "requirements.txt (PyYAML@5.3.1)")
    b = _vuln("grype", "requirements.txt (PyYAML@5.3.1)")
    assert len(deduplicate_and_prioritize([a, b])) == 1


def test_layers_and_posture():
    findings = [
        Finding(id="h", scanner="hadolint", scanners=["hadolint"], rule_id="DL1", title="h", severity=Severity.MEDIUM,
                category="Container Hardening", description="", location="Dockerfile:1"),
        Finding(id="d", scanner="dockle", scanners=["dockle"], rule_id="CIS-DI-0001", title="d", severity=Severity.CRITICAL,
                category="Container Image CIS Benchmark", description="", location="Container Image"),
        Finding(id="r", scanner="runtime-check", scanners=["runtime-check"], rule_id="CIS-4.1", title="r", severity=Severity.HIGH,
                category="Container Runtime Configuration", description="", location="container x", layer="runtime"),
    ]
    assign_layers(findings, TargetType.CONTAINER_RUNTIME)
    assert [f.layer for f in findings] == ["dockerfile", "image", "runtime"]
    posture = container_posture(findings, TargetType.CONTAINER_RUNTIME, ["runtime-check", "trivy", "dockle"])
    assert posture["layers"][0]["status"] == "not_checked"
    assert posture["layers"][1]["total"] == 1
    assert posture["layers"][2]["status"] == "at_risk"


def test_api_accepts_container_targets(monkeypatch, tmp_path):
    store = ScanStore(db_path=tmp_path / "api.db")
    started = []

    def fake_run(
        scan_id,
        target,
        authorized=False,
        owner_github=None,
        require_verification=False,
        verify_token=None,
        on_event=None,
    ):
        started.append(target)
        return ScanRecord(id=scan_id, target=target, status=ScanStatus.COMPLETED, target_type=classify_target(target))

    monkeypatch.setattr("mantis.server.run_assessment", fake_run)
    monkeypatch.setattr("mantis.targets.local_image_info", lambda ref: None)
    client = TestClient(create_app(store=store))
    for target in ["nginx:1.19", "container:mantis-lab-risky"]:
        response = client.post("/api/scans", json={"target": target, "authorized": False})
        assert response.status_code == 202
        scan_id = response.json()["id"]
        detail = client.get(f"/api/scans/{scan_id}").json()
        assert detail["target"] == target
    assert started == ["nginx:1.19", "container:mantis-lab-risky"]


def test_image_and_runtime_auth_modes(monkeypatch):
    from mantis.auth_gate import evaluate_authorization
    from mantis.models import AuthorizationMode, ReconProfile

    monkeypatch.setattr("mantis.targets.local_image_info", lambda ref: None)
    public = ReconProfile(target="nginx:1.19", target_type=TargetType.CONTAINER_IMAGE, image_origin="registry")
    local = ReconProfile(target="mantis-vuln-webapp:latest", target_type=TargetType.CONTAINER_IMAGE, image_origin="local")
    runtime = ReconProfile(target="container:mantis-lab-risky", target_type=TargetType.CONTAINER_RUNTIME)
    assert evaluate_authorization("nginx:1.19", TargetType.CONTAINER_IMAGE, public).mode == AuthorizationMode.PUBLIC_REGISTRY_IMAGE
    assert evaluate_authorization("mantis-vuln-webapp:latest", TargetType.CONTAINER_IMAGE, local).mode == AuthorizationMode.LOCAL_CONTAINER
    decision = evaluate_authorization("container:mantis-lab-risky", TargetType.CONTAINER_RUNTIME, runtime)
    assert decision.mode == AuthorizationMode.LOCAL_CONTAINER
    assert decision.allowed_active
