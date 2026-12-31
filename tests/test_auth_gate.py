"""Unit tests for Mantis target classification and authorization gate."""

from pathlib import Path

from mantis.auth_gate import evaluate_authorization, extract_github_owner, is_local_or_private_host
from mantis.models import AuthorizationMode, ReconProfile, TargetType
from mantis.recon import classify_target


def test_classify_targets(tmp_path: Path):
    assert classify_target(str(tmp_path)) == TargetType.CONTAINER_REPO
    assert classify_target("https://github.com/ritvikindupuri/Mantis") == TargetType.CONTAINER_REPO
    assert classify_target("git@github.com:ritvikindupuri/Mantis.git") == TargetType.CONTAINER_REPO
    assert classify_target("http://127.0.0.1:3009") == TargetType.WEB_APPLICATION
    assert classify_target("https://example.com") == TargetType.WEB_APPLICATION


def test_local_host_detection():
    assert is_local_or_private_host("localhost") is True
    assert is_local_or_private_host("127.0.0.1") is True
    assert is_local_or_private_host("192.168.1.50") is True
    assert is_local_or_private_host("10.0.0.5") is True
    assert is_local_or_private_host("example.com") is False
    assert is_local_or_private_host("8.8.8.8") is False


def test_extract_github_owner():
    assert extract_github_owner("https://github.com/ritvikindupuri/Mantis") == "ritvikindupuri"
    assert extract_github_owner("git@github.com:OrgName/Repo.git") == "orgname"
    assert extract_github_owner("https://example.com/app") is None


def test_auth_gate_allows_local_lab_practice_app():
    recon = ReconProfile(
        target="http://127.0.0.1:3009",
        target_type=TargetType.WEB_APPLICATION,
        practice_app_signature="OWASP Juice Shop",
    )
    decision = evaluate_authorization("http://127.0.0.1:3009", TargetType.WEB_APPLICATION, recon, explicit_authorized=False)
    assert decision.allowed_active is True
    assert decision.mode == AuthorizationMode.LAB_PRACTICE_TARGET


def test_auth_gate_blocks_active_scan_on_unowned_public_url():
    recon = ReconProfile(target="https://example.com", target_type=TargetType.WEB_APPLICATION)
    decision = evaluate_authorization("https://example.com", TargetType.WEB_APPLICATION, recon, explicit_authorized=False)
    assert decision.allowed_active is False
    assert decision.mode == AuthorizationMode.PASSIVE_RECON_ONLY


def test_auth_gate_allows_public_url_with_explicit_confirmation():
    recon = ReconProfile(target="https://staging.my-owned-app.example", target_type=TargetType.WEB_APPLICATION)
    decision = evaluate_authorization(
        "https://staging.my-owned-app.example",
        TargetType.WEB_APPLICATION,
        recon,
        explicit_authorized=True,
    )
    assert decision.allowed_active is True
    assert decision.mode == AuthorizationMode.EXPLICIT_OWNER_CONFIRMATION


def test_auth_gate_allows_owned_github_repo_and_blocks_third_party():
    recon = ReconProfile(target="https://github.com/ritvikindupuri/Mantis", target_type=TargetType.CONTAINER_REPO)
    owned = evaluate_authorization(
        "https://github.com/ritvikindupuri/Mantis",
        TargetType.CONTAINER_REPO,
        recon,
        explicit_authorized=False,
        owner_github="ritvikindupuri",
    )
    assert owned.allowed_active is True
    assert owned.mode == AuthorizationMode.OWNED_REPOSITORY

    third_party = evaluate_authorization(
        "https://github.com/other-org/external-app",
        TargetType.CONTAINER_REPO,
        recon,
        explicit_authorized=False,
        owner_github="ritvikindupuri",
    )
    assert third_party.allowed_active is False
    assert third_party.mode == AuthorizationMode.PASSIVE_RECON_ONLY


def test_auth_gate_allows_local_repo_path(tmp_path: Path):
    recon = ReconProfile(target=str(tmp_path), target_type=TargetType.CONTAINER_REPO)
    decision = evaluate_authorization(str(tmp_path), TargetType.CONTAINER_REPO, recon, explicit_authorized=False)
    assert decision.allowed_active is True
    assert decision.mode == AuthorizationMode.OWNED_REPOSITORY
