"""Data models for Mantis scans, recon, authorization, events, and findings."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from enum import Enum
from typing import Any
from pydantic import BaseModel, Field, ConfigDict, field_validator


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class TargetType(str, Enum):
    WEB_APPLICATION = "web_application"
    CONTAINER_REPO = "container_repo"
    CONTAINER_IMAGE = "container_image"
    CONTAINER_RUNTIME = "container_runtime"


class AuthorizationMode(str, Enum):
    LAB_PRACTICE_TARGET = "lab_practice_target"
    OWNED_REPOSITORY = "owned_repository"
    VERIFIED_DOMAIN_DNS = "verified_domain_dns"
    VERIFIED_DOMAIN_HTTP = "verified_domain_http"
    ALLOWLISTED_TARGET = "allowlisted_target"
    EXPLICIT_OWNER_CONFIRMATION = "explicit_owner_confirmation"
    PASSIVE_RECON_ONLY = "passive_recon_only"
    PUBLIC_REGISTRY_IMAGE = "public_registry_image"
    LOCAL_CONTAINER = "local_container"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


SEVERITY_ORDER: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class EventType(str, Enum):
    PHASE_CHANGE = "phase_change"
    RECON_RESULT = "recon_result"
    AUTH_DECISION = "auth_decision"
    AGENT_THOUGHT = "agent_thought"
    AGENT_PLAN = "agent_plan"
    CONTAINER_LIFECYCLE = "container_lifecycle"
    COMMAND_START = "command_start"
    COMMAND_OUTPUT = "command_output"
    COMMAND_COMPLETE = "command_complete"
    FINDING_DISCOVERED = "finding_discovered"
    RESULTS_UPDATE = "results_update"
    SCAN_SUMMARY = "scan_summary"
    ERROR = "error"


class AuthorizationDecision(BaseModel):
    allowed_active: bool
    mode: AuthorizationMode
    reason: str
    target_normalized: str
    verification_method: str | None = None
    self_attested: bool = False


class ReconProfile(BaseModel):
    target: str
    target_type: TargetType
    detected_stack: list[str] = Field(default_factory=list)
    languages: list[str] = Field(default_factory=list)
    frameworks: list[str] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    has_dockerfile: bool = False
    dockerfile_paths: list[str] = Field(default_factory=list)
    has_compose: bool = False
    has_git: bool = False
    http_status: int | None = None
    server_header: str | None = None
    security_headers: dict[str, str | None] = Field(default_factory=dict)
    missing_security_headers: list[str] = Field(default_factory=list)
    robots_txt_present: bool = False
    tls_enabled: bool = False
    practice_app_signature: str | None = None
    notes: list[str] = Field(default_factory=list)
    image_reference: str | None = None
    image_origin: str | None = None
    image_id: str | None = None
    container_name: str | None = None


class Finding(BaseModel):
    id: str
    scanner: str
    scanners: list[str] = Field(default_factory=list)
    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    location: str
    cve_or_cwe: str | None = None
    remediation: str = ""
    evidence: str = ""
    layer: str | None = None
    cis_control: str | None = None


class ScanEvent(BaseModel):
    id: int | None = None
    scan_id: str
    timestamp: str = Field(default_factory=utc_now_iso)
    event_type: EventType
    title: str
    detail: str = ""
    metadata: dict[str, Any] = Field(default_factory=dict)


class ScannerStep(BaseModel):
    scanner: str
    rationale: str
    command: str
    container_image: str


class ScanRequest(BaseModel):
    target: str = Field(..., min_length=1, description="GitHub repo URL, local directory path, or web application URL")
    authorized: bool = Field(
        default=False,
        description="Self-attested confirmation that the operator owns or is authorized to assess this target",
    )
    owner_github: str | None = Field(
        default=None,
        description="Optional GitHub username override for owned-repository authorization",
    )
    require_verification: bool = Field(
        default=False,
        description="Require DNS TXT, /.well-known/mantis-verify.txt, or allowlist verification instead of self-attested confirmation",
    )
    verify_token: str | None = Field(
        default=None,
        description="Optional expected domain verification token (overrides derived token / MANTIS_VERIFY_TOKEN)",
    )


class StructuredSummary(BaseModel):
    model_config = ConfigDict(strict=False)

    verdict: str
    key_points: list[str]
    top_fixes: list[str]
    details: str
    key_point_severities: list[Severity] = Field(default_factory=list)
    engine: str = ""

    @field_validator("verdict", "details")
    @classmethod
    def validate_text(cls, value: str, info):
        value = value.strip()
        if not value:
            raise ValueError("Summary text cannot be empty")
        if info.field_name == "verdict":
            if len(value.split()) > 12 or len(value) > 140:
                raise ValueError("Verdict must be at most 12 words")
            if re.search(r"[.!?][\"')\]]*\s+\S", value):
                raise ValueError("Verdict must be one sentence")
        elif len(value) > 4000:
            raise ValueError("Details are too long")
        return value

    @field_validator("key_points", "top_fixes")
    @classmethod
    def validate_items(cls, values: list[str], info):
        cleaned = [v.strip() for v in values]
        if info.field_name == "key_points" and len(cleaned) != 3:
            raise ValueError("Exactly three key points are required")
        if info.field_name == "top_fixes" and len(cleaned) > 3:
            raise ValueError("At most three fixes are allowed")
        for value in cleaned:
            if not value or len(value.split()) > 12 or len(value) > 140:
                raise ValueError("Summary items must contain 1 to 12 words")
        return cleaned


class ScanSummary(BaseModel):
    risk_rating: str = "LOW"
    risk_score: int = 0
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    )
    scanners_executed: list[str] = Field(default_factory=list)
    executive_summary: str = ""
    structured_summary: StructuredSummary | None = None
    top_priorities: list[str] = Field(default_factory=list)
    ai_provider: str = "deterministic-fallback"
    container_posture: dict[str, Any] | None = None


class ScanRecord(BaseModel):
    id: str
    target: str
    target_type: TargetType | None = None
    status: ScanStatus = ScanStatus.QUEUED
    created_at: str = Field(default_factory=utc_now_iso)
    started_at: str | None = None
    completed_at: str | None = None
    duration_seconds: float | None = None
    authorization: AuthorizationDecision | None = None
    recon: ReconProfile | None = None
    summary: ScanSummary = Field(default_factory=ScanSummary)
    findings: list[Finding] = Field(default_factory=list)
    pdf_path: str | None = None
    error_message: str | None = None
