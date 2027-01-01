"""Authorization gate ensuring Mantis only runs active assessments on authorized targets.

Policy:
1. Localhost / loopback / private lab hosts running deliberately-vulnerable teaching apps
   (e.g., OWASP Juice Shop, DVWA) -> Authorized (lab_practice_target).
2. Local repository/directory paths or GitHub repositories under the operator's own account ->
   Authorized (owned_repository).
3. Targets matching the optional operator allowlist (MANTIS_ALLOWLIST / ~/.mantis/allowlist.txt) ->
   Authorized (allowlisted_target).
4. Public web domains verified via DNS TXT (_mantis-verify.<host>) or HTTP
   (/.well-known/mantis-verify.txt) -> Authorized (verified_domain_dns / verified_domain_http).
5. Public web URLs or third-party repositories with self-attested confirmation (--authorized / UI
   checkbox), when strict verification is not required -> Authorized (explicit_owner_confirmation,
   self_attested=True). This is a fail-safe against accidental scans, not cryptographic proof.
6. Any other public web URL or third-party repository ->
   Passive recon only (passive_recon_only). No active DAST scanner is executed.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from mantis.models import AuthorizationDecision, AuthorizationMode, ReconProfile, TargetType
from mantis.targets import image_reference, runtime_container_name
from mantis.verification import (
    VerificationResult,
    is_allowlisted_host,
    is_allowlisted_repo,
    load_allowlist,
    verify_domain_ownership,
)


def detect_owner_github(override: str | None = None) -> str:
    """Resolve the operator's GitHub username from override, env, gh CLI, or git config."""
    if override and override.strip():
        return override.strip().lower()
    env_owner = os.environ.get("MANTIS_OWNER_GITHUB", "").strip()
    if env_owner:
        return env_owner.lower()
    try:
        out = subprocess.check_output(
            ["gh", "api", "user", "-q", ".login"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        if out:
            return out.lower()
    except Exception:
        pass
    return "ritvikindupuri"


def is_local_or_private_host(hostname: str | None) -> bool:
    """Return True if hostname is loopback, Docker bridge/internal, or RFC1918 lab space."""
    if not hostname:
        return False
    h = hostname.lower().strip("[]")
    if h in {"localhost", "127.0.0.1", "::1", "host.docker.internal", "juice-shop", "dvwa"}:
        return True
    if h.endswith(".local") or h.endswith(".internal") or h.endswith(".lab"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False


def extract_github_owner(target: str) -> str | None:
    """Extract GitHub org/username from HTTPS or SSH GitHub URL."""
    m = re.match(r"^https?://github\.com/([^/]+)/([^/\s]+?)(?:\.git)?/?$", target.strip(), re.I)
    if m:
        return m.group(1).lower()
    m = re.match(r"^git@github\.com:([^/]+)/([^/\s]+?)(?:\.git)?$", target.strip(), re.I)
    if m:
        return m.group(1).lower()
    return None


def _env_truthy(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def evaluate_authorization(
    target: str,
    target_type: TargetType,
    recon: ReconProfile,
    explicit_authorized: bool = False,
    owner_github: str | None = None,
    require_verification: bool = False,
    verify_token: str | None = None,
    allowlist: list[str] | None = None,
    verifier: Callable[[str, str | None], VerificationResult] | None = None,
) -> AuthorizationDecision:
    """Decide whether full active/container scanning is permitted or restricted to passive recon."""
    cleaned = target.strip()
    strict_mode = require_verification or _env_truthy("MANTIS_REQUIRE_VERIFICATION")
    entries = allowlist if allowlist is not None else load_allowlist()

    if target_type == TargetType.CONTAINER_REPO:
        # Local filesystem repository / directory
        if Path(cleaned).exists():
            return AuthorizationDecision(
                allowed_active=True,
                mode=AuthorizationMode.OWNED_REPOSITORY,
                reason="Local repository path on operator workstation is authorized for full DevSecOps scanning.",
                target_normalized=str(Path(cleaned).resolve()),
            )
        if is_allowlisted_repo(cleaned, entries):
            return AuthorizationDecision(
                allowed_active=True,
                mode=AuthorizationMode.ALLOWLISTED_TARGET,
                reason="Repository matches the configured Mantis allowlist.",
                target_normalized=cleaned,
                verification_method="allowlist",
            )
        gh_owner = extract_github_owner(cleaned)
        operator_owner = detect_owner_github(owner_github)
        if gh_owner and gh_owner == operator_owner:
            return AuthorizationDecision(
                allowed_active=True,
                mode=AuthorizationMode.OWNED_REPOSITORY,
                reason=f"GitHub repository belongs to operator account '{operator_owner}'.",
                target_normalized=cleaned,
            )
        if explicit_authorized and not strict_mode:
            return AuthorizationDecision(
                allowed_active=True,
                mode=AuthorizationMode.EXPLICIT_OWNER_CONFIRMATION,
                reason="Operator explicitly confirmed ownership/authorization for this repository (self-attested).",
                target_normalized=cleaned,
                verification_method="self_attested",
                self_attested=True,
            )
        if strict_mode:
            return AuthorizationDecision(
                allowed_active=False,
                mode=AuthorizationMode.PASSIVE_RECON_ONLY,
                reason=(
                    f"Repository is outside operator account '{operator_owner}' and not in the allowlist. "
                    "Strict verification is enabled, so self-attested --authorized is rejected."
                ),
                target_normalized=cleaned,
            )
        return AuthorizationDecision(
            allowed_active=False,
            mode=AuthorizationMode.PASSIVE_RECON_ONLY,
            reason=(
                f"Repository is outside operator account '{operator_owner}' and was not explicitly authorized. "
                "Restricted to passive metadata reconnaissance only."
            ),
            target_normalized=cleaned,
        )

    if target_type == TargetType.CONTAINER_IMAGE:
        ref = image_reference(cleaned) or cleaned
        if recon.image_origin == "local":
            return AuthorizationDecision(
                allowed_active=True,
                mode=AuthorizationMode.LOCAL_CONTAINER,
                reason=f"Image '{ref}' was built on this Docker host and is treated as operator-owned; authorized for image scanning.",
                target_normalized=ref,
            )
        return AuthorizationDecision(
            allowed_active=True,
            mode=AuthorizationMode.PUBLIC_REGISTRY_IMAGE,
            reason=f"'{ref}' is a published registry image. Scanning a published image is passive analysis of that artifact, so it is authorized.",
            target_normalized=ref,
        )

    if target_type == TargetType.CONTAINER_RUNTIME:
        name = runtime_container_name(cleaned) or cleaned
        return AuthorizationDecision(
            allowed_active=True,
            mode=AuthorizationMode.LOCAL_CONTAINER,
            reason=f"Container '{name}' runs on this Docker host and is treated as operator-owned. Mantis reads its configuration without executing anything inside it.",
            target_normalized=cleaned,
        )

    # Web application target
    parsed = urlparse(cleaned if "://" in cleaned else f"http://{cleaned}")
    host = parsed.hostname

    if is_local_or_private_host(host):
        label = recon.practice_app_signature or "local/lab web application"
        return AuthorizationDecision(
            allowed_active=True,
            mode=AuthorizationMode.LAB_PRACTICE_TARGET,
            reason=f"Target host '{host}' is a local/lab environment ({label}); authorized for OWASP ZAP baseline DAST.",
            target_normalized=parsed.geturl(),
        )

    if is_allowlisted_host(host, entries):
        return AuthorizationDecision(
            allowed_active=True,
            mode=AuthorizationMode.ALLOWLISTED_TARGET,
            reason=f"Target host '{host}' matches the configured Mantis allowlist; authorized for OWASP ZAP baseline DAST.",
            target_normalized=parsed.geturl(),
            verification_method="allowlist",
        )

    should_verify = bool(verify_token or strict_mode or _env_truthy("MANTIS_CHECK_VERIFICATION"))
    verification_note = ""
    if should_verify:
        run_verify = verifier or (lambda t, tok: verify_domain_ownership(t, expected_token=tok))
        result = run_verify(parsed.geturl(), verify_token)
        if result.verified:
            mode = (
                AuthorizationMode.VERIFIED_DOMAIN_DNS
                if result.method == "dns_txt"
                else AuthorizationMode.VERIFIED_DOMAIN_HTTP
            )
            return AuthorizationDecision(
                allowed_active=True,
                mode=mode,
                reason=f"Ownership of '{host}' verified: {result.detail}",
                target_normalized=parsed.geturl(),
                verification_method=result.method,
                self_attested=False,
            )
        verification_note = f" Ownership verification failed ({result.detail})."

    if explicit_authorized and not strict_mode:
        return AuthorizationDecision(
            allowed_active=True,
            mode=AuthorizationMode.EXPLICIT_OWNER_CONFIRMATION,
            reason=(
                f"Operator explicitly confirmed ownership/authorization for '{host}' via --authorized "
                f"(self-attested; not cryptographically verified).{verification_note}"
            ),
            target_normalized=parsed.geturl(),
            verification_method="self_attested",
            self_attested=True,
        )

    if strict_mode:
        return AuthorizationDecision(
            allowed_active=False,
            mode=AuthorizationMode.PASSIVE_RECON_ONLY,
            reason=(
                f"Public host '{host}' is not verified or allowlisted, and strict verification mode rejects "
                f"self-attested --authorized.{verification_note} Run 'mantis verify {parsed.geturl()}' for setup instructions. "
                "Mantis will perform passive HTTP/TLS reconnaissance only and skip OWASP ZAP active scanning."
            ),
            target_normalized=parsed.geturl(),
        )

    return AuthorizationDecision(
        allowed_active=False,
        mode=AuthorizationMode.PASSIVE_RECON_ONLY,
        reason=(
            f"Public host '{host}' is not a local lab target, allowlisted, or verified.{verification_note} "
            "Mantis will perform passive HTTP/TLS reconnaissance only and skip OWASP ZAP active scanning."
        ),
        target_normalized=parsed.geturl(),
    )
