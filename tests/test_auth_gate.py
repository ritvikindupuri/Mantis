"""Unit tests for Mantis target classification and authorization gate."""

from pathlib import Path

import httpx

from mantis.auth_gate import evaluate_authorization, extract_github_owner, is_local_or_private_host
from mantis.models import AuthorizationMode, ReconProfile, TargetType
from mantis.recon import classify_target
from mantis.verification import (
    VerificationResult,
    check_dns_txt,
    check_well_known,
    expected_token_for_host,
    is_allowlisted_host,
    is_allowlisted_repo,
    load_allowlist,
    verify_domain_ownership,
)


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
    assert decision.self_attested is True
    assert decision.verification_method == "self_attested"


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


def test_expected_token_is_deterministic_per_host(tmp_path: Path):
    secret_file = tmp_path / "verify_secret"
    t1 = expected_token_for_host("app.example.com", secret_file=secret_file)
    t2 = expected_token_for_host("APP.EXAMPLE.COM.", secret_file=secret_file)
    other = expected_token_for_host("other.example.com", secret_file=secret_file)
    assert t1 == t2
    assert t1 != other
    assert len(t1) == 24


def test_dns_txt_verification_handles_subdomain_apex_and_quoted_chunks():
    token = "abc123def456"
    # Match on _mantis-verify.<host> with split quoted TXT chunks
    ok, detail = check_dns_txt(
        "staging.example.com",
        token,
        txt_fetcher=lambda fqdn: ['"mantis-ver" "ify=abc123def456"'] if fqdn == "_mantis-verify.staging.example.com" else [],
    )
    assert ok is True
    assert "_mantis-verify.staging.example.com" in detail

    # Fallback to apex host
    ok_apex, detail_apex = check_dns_txt(
        "staging.example.com",
        token,
        txt_fetcher=lambda fqdn: [f'"mantis-verify={token}"'] if fqdn == "staging.example.com" else [],
    )
    assert ok_apex is True
    assert "staging.example.com" in detail_apex

    # Wrong token rejected
    bad, _ = check_dns_txt(
        "staging.example.com",
        token,
        txt_fetcher=lambda fqdn: ['"mantis-verify=wrongtoken"'],
    )
    assert bad is False

    # Raw IP rejected
    ip_ok, ip_msg = check_dns_txt("93.184.216.34", token, txt_fetcher=lambda _: [f"mantis-verify={token}"])
    assert ip_ok is False
    assert "IP" in ip_msg


def test_well_known_verification_refuses_redirects_and_checks_token():
    token = "tok987654321"

    def handler_ok(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/.well-known/mantis-verify.txt"
        return httpx.Response(200, text=f"# comment\nmantis-verify={token}\n")

    with httpx.Client(transport=httpx.MockTransport(handler_ok)) as client:
        ok, _ = check_well_known("https://app.example.com/login", token, http_client=client)
        assert ok is True

    def handler_redirect(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://attacker.example/token"})

    with httpx.Client(transport=httpx.MockTransport(handler_redirect)) as client:
        ok, msg = check_well_known("https://app.example.com", token, http_client=client)
        assert ok is False
        assert "redirect" in msg.lower()

    def handler_mismatch(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="mantis-verify=different")

    with httpx.Client(transport=httpx.MockTransport(handler_mismatch)) as client:
        ok, _ = check_well_known("https://app.example.com", token, http_client=client)
        assert ok is False


def test_verify_domain_ownership_auto_falls_back_to_http():
    token = "fallback123456"

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=f"mantis-verify={token}")

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        res = verify_domain_ownership(
            "https://app.example.com",
            expected_token=token,
            method="auto",
            txt_fetcher=lambda _: [],
            http_client=client,
        )
    assert res.verified is True
    assert res.method == "http_well_known"


def test_allowlist_matching_and_loading(tmp_path: Path, monkeypatch):
    al_file = tmp_path / "allowlist.txt"
    al_file.write_text("# comment\n\n*.corp.example\nexact.example.org\ngithub:my-org\ngithub:other/allowed-repo\n")
    monkeypatch.setenv("MANTIS_ALLOWLIST", "env.example.net, https://github.com/acme/service")
    entries = load_allowlist(allowlist_file=al_file)

    assert is_allowlisted_host("staging.corp.example", entries) is True
    assert is_allowlisted_host("corp.example", entries) is False
    assert is_allowlisted_host("evil-corp.example", entries) is False
    assert is_allowlisted_host("exact.example.org", entries) is True
    assert is_allowlisted_host("env.example.net", entries) is True

    assert is_allowlisted_repo("https://github.com/my-org/any-repo", entries) is True
    assert is_allowlisted_repo("https://github.com/other/allowed-repo.git", entries) is True
    assert is_allowlisted_repo("https://github.com/other/blocked-repo", entries) is False
    assert is_allowlisted_repo("https://github.com/acme/service", entries) is True


def test_auth_gate_strict_verification_rejects_self_attested_and_accepts_verified():
    recon = ReconProfile(target="https://staging.example.com", target_type=TargetType.WEB_APPLICATION)

    # Strict mode rejects --authorized alone when verification fails
    denied = evaluate_authorization(
        "https://staging.example.com",
        TargetType.WEB_APPLICATION,
        recon,
        explicit_authorized=True,
        require_verification=True,
        allowlist=[],
        verifier=lambda t, tok: VerificationResult(False, None, "staging.example.com", "abcd...wxyz", "no record"),
    )
    assert denied.allowed_active is False
    assert denied.mode == AuthorizationMode.PASSIVE_RECON_ONLY

    # DNS verified unlocks active scanning with self_attested=False
    dns_ok = evaluate_authorization(
        "https://staging.example.com",
        TargetType.WEB_APPLICATION,
        recon,
        explicit_authorized=False,
        require_verification=True,
        allowlist=[],
        verifier=lambda t, tok: VerificationResult(True, "dns_txt", "staging.example.com", "abcd...wxyz", "Verified TXT"),
    )
    assert dns_ok.allowed_active is True
    assert dns_ok.mode == AuthorizationMode.VERIFIED_DOMAIN_DNS
    assert dns_ok.self_attested is False

    # HTTP verified unlocks active scanning
    http_ok = evaluate_authorization(
        "https://staging.example.com",
        TargetType.WEB_APPLICATION,
        recon,
        explicit_authorized=False,
        require_verification=True,
        allowlist=[],
        verifier=lambda t, tok: VerificationResult(True, "http_well_known", "staging.example.com", "abcd...wxyz", "Verified HTTP"),
    )
    assert http_ok.allowed_active is True
    assert http_ok.mode == AuthorizationMode.VERIFIED_DOMAIN_HTTP
    assert http_ok.self_attested is False

    # Allowlist unlocks active scanning
    al_ok = evaluate_authorization(
        "https://staging.example.com",
        TargetType.WEB_APPLICATION,
        recon,
        explicit_authorized=False,
        require_verification=True,
        allowlist=["*.example.com"],
    )
    assert al_ok.allowed_active is True
    assert al_ok.mode == AuthorizationMode.ALLOWLISTED_TARGET
    assert al_ok.verification_method == "allowlist"


def test_auth_gate_env_require_verification_blocks_third_party_repo(monkeypatch):
    monkeypatch.setenv("MANTIS_REQUIRE_VERIFICATION", "1")
    recon = ReconProfile(target="https://github.com/other-org/external-app", target_type=TargetType.CONTAINER_REPO)
    decision = evaluate_authorization(
        "https://github.com/other-org/external-app",
        TargetType.CONTAINER_REPO,
        recon,
        explicit_authorized=True,
        owner_github="ritvikindupuri",
        allowlist=[],
    )
    assert decision.allowed_active is False
    assert decision.mode == AuthorizationMode.PASSIVE_RECON_ONLY

    allowed = evaluate_authorization(
        "https://github.com/other-org/external-app",
        TargetType.CONTAINER_REPO,
        recon,
        explicit_authorized=False,
        owner_github="ritvikindupuri",
        allowlist=["github:other-org"],
    )
    assert allowed.allowed_active is True
    assert allowed.mode == AuthorizationMode.ALLOWLISTED_TARGET
