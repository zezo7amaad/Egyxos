from datetime import datetime, timezone
from enum import Enum
from typing import Any

from sqlalchemy import Boolean, DateTime, Enum as SqlEnum, Float, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ScanMode(str, Enum):
    passive_recon = "passive_recon"
    full_reconnaissance = "full_reconnaissance"
    active_vuln = "active_vuln"
    advanced_assessment = "advanced_assessment"


class ScopeRuleType(str, Enum):
    allow = "allow"
    deny = "deny"


class ApprovalStatus(str, Enum):
    not_required = "NOT_REQUIRED"
    pending = "PENDING_APPROVAL"
    approved = "APPROVED"
    rejected = "REJECTED"


class ScanStatus(str, Enum):
    queued = "QUEUED"
    paused = "PAUSED_AT_APPROVAL_GATE"
    running = "RUNNING"
    completed = "COMPLETED"
    completed_passive_only = "COMPLETED_PASSIVE_ONLY"
    blocked = "BLOCKED"
    failed = "FAILED"


class AssessmentProject(Base):
    """Represents a Project entity (Figure 7 ERD) with ScopeRules and written authorisation."""

    __tablename__ = "assessment_projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(140), unique=True, index=True)
    owner: Mapped[str] = mapped_column(String(120), default="Security Operator")
    description: Mapped[str] = mapped_column(Text, default="")
    authorisation_ref: Mapped[str] = mapped_column(String(160), default="AUTH-LAB-LOCAL-001")
    authorisation_notes: Mapped[str] = mapped_column(Text, default="Authorized local evaluation scope.")
    rate_limit_rps: Mapped[float] = mapped_column(Float, default=5.0)
    require_active_approval: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    scope_rules: Mapped[list["ScopeRule"]] = relationship(
        back_populates="project", cascade="all, delete-orphan", order_by="ScopeRule.id"
    )
    scans: Mapped[list["ScanSession"]] = relationship(
        back_populates="project", cascade="all, delete-orphan", order_by="ScanSession.id.desc()"
    )
    audit_events: Mapped[list["AuditLog"]] = relationship(back_populates="project")

    @property
    def allowed_targets(self) -> list[str]:
        return [r.pattern for r in self.scope_rules if r.rule_type == ScopeRuleType.allow]

    @property
    def denied_targets(self) -> list[str]:
        return [r.pattern for r in self.scope_rules if r.rule_type == ScopeRuleType.deny]


# Backward-compatible alias for tests/importers using AssessmentScope
AssessmentScope = AssessmentProject


class ScopeRule(Base):
    """Explicit allow/deny scope boundary rule tied to a Project (FR1, FR2, Figure 7)."""

    __tablename__ = "scope_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("assessment_projects.id"), index=True)
    pattern: Mapped[str] = mapped_column(String(255))
    rule_type: Mapped[ScopeRuleType] = mapped_column(SqlEnum(ScopeRuleType), default=ScopeRuleType.allow)
    authorisation_ref: Mapped[str] = mapped_column(String(160), default="AUTH-LAB-LOCAL-001")
    notes: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    project: Mapped[AssessmentProject] = relationship(back_populates="scope_rules")


class ScanSession(Base):
    """Assessment job / session orchestrating passive and active modules (Figure 7 ScanJob)."""

    __tablename__ = "scan_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int] = mapped_column(ForeignKey("assessment_projects.id"), index=True)
    objective: Mapped[str] = mapped_column(String(255), default="Scope-controlled web security assessment")
    target: Mapped[str] = mapped_column(String(255))
    scan_mode: Mapped[ScanMode] = mapped_column(SqlEnum(ScanMode), default=ScanMode.passive_recon)
    selected_modules: Mapped[list[str]] = mapped_column(JSON, default=list)
    approval_status: Mapped[ApprovalStatus] = mapped_column(SqlEnum(ApprovalStatus), default=ApprovalStatus.not_required)
    status: Mapped[ScanStatus] = mapped_column(SqlEnum(ScanStatus), default=ScanStatus.queued)
    rate_limit_rps: Mapped[float] = mapped_column(Float, default=5.0)
    discovered_candidates: Mapped[list[str]] = mapped_column(JSON, default=list)
    approved_hosts: Mapped[list[str]] = mapped_column(JSON, default=list)
    blocked_hosts: Mapped[list[str]] = mapped_column(JSON, default=list)
    scope_snapshot: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    engine_metadata: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    stage_timings: Mapped[list[dict[str, Any]]] = mapped_column(JSON, default=list)
    execution_logs: Mapped[list[str]] = mapped_column(JSON, default=list)
    total_duration_ms: Mapped[int] = mapped_column(Integer, default=0)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    project: Mapped[AssessmentProject] = relationship(back_populates="scans")
    approvals: Mapped[list["ApprovalRecord"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="ApprovalRecord.id.desc()"
    )
    assets: Mapped[list["DiscoveredAsset"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="DiscoveredAsset.id"
    )
    findings: Mapped[list["NormalizedFinding"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="NormalizedFinding.id"
    )
    reports: Mapped[list["GeneratedReport"]] = relationship(
        back_populates="scan", cascade="all, delete-orphan", order_by="GeneratedReport.id.desc()"
    )

    @property
    def scope_id(self) -> int:
        return self.project_id

    @property
    def scope(self) -> AssessmentProject:
        return self.project

    @property
    def selected_tools(self) -> list[str]:
        return self.selected_modules


class ApprovalRecord(Base):
    """Explicit human approval gate record before active stages (FR8, Figure 7 Approval)."""

    __tablename__ = "approval_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_sessions.id"), index=True)
    stage: Mapped[str] = mapped_column(String(80), default="active_probing_and_scanning")
    requested_modules: Mapped[list[str]] = mapped_column(JSON, default=list)
    scoped_targets: Mapped[list[str]] = mapped_column(JSON, default=list)
    decision: Mapped[str] = mapped_column(String(30), default="PENDING")
    decided_by: Mapped[str] = mapped_column(String(120), default="")
    notes: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    scan: Mapped[ScanSession] = relationship(back_populates="approvals")


class DiscoveredAsset(Base):
    """Normalized host / web service asset inventory record (FR5, FR6, Figure 7 Asset)."""

    __tablename__ = "discovered_assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_sessions.id"), index=True)
    hostname: Mapped[str] = mapped_column(String(255), index=True)
    url: Mapped[str] = mapped_column(String(500), default="")
    ip_address: Mapped[str | None] = mapped_column(String(80), nullable=True)
    port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    is_live: Mapped[bool] = mapped_column(Boolean, default=False)
    in_scope: Mapped[bool] = mapped_column(Boolean, default=True)
    http_status: Mapped[int | None] = mapped_column(Integer, nullable=True)
    page_title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    server_header: Mapped[str | None] = mapped_column(String(255), nullable=True)
    technologies: Mapped[list[str]] = mapped_column(JSON, default=list)
    tls_summary: Mapped[str | None] = mapped_column(String(255), nullable=True)
    discovered_by: Mapped[str] = mapped_column(String(60), default="egyxos-recon-passive")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan: Mapped[ScanSession] = relationship(back_populates="assets")
    findings: Mapped[list["NormalizedFinding"]] = relationship(back_populates="asset_record")


class NormalizedFinding(Base):
    """Unified, deduplicated finding with advisory AI triage & human decision (FR9, FR10, FR11, Figure 7)."""

    __tablename__ = "normalized_findings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_sessions.id"), index=True)
    asset_id: Mapped[int | None] = mapped_column(ForeignKey("discovered_assets.id"), nullable=True)
    dedup_fingerprint: Mapped[str] = mapped_column(String(64), default="", index=True)
    duplicate_count: Mapped[int] = mapped_column(Integer, default=1)
    source_module: Mapped[str] = mapped_column(String(60), default="egyxos-vuln-scanner")
    source_layer: Mapped[str] = mapped_column(String(20), default="core")
    check_id: Mapped[str] = mapped_column(String(60), default="EGX-OBS-001")
    asset: Mapped[str] = mapped_column(String(255))
    endpoint: Mapped[str] = mapped_column(String(500), default="")
    category: Mapped[str] = mapped_column(String(100), default="Security Observation")
    cwe_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    owasp_category: Mapped[str | None] = mapped_column(String(120), nullable=True)
    technology: Mapped[str | None] = mapped_column(String(255), nullable=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    raw_severity: Mapped[str] = mapped_column(String(30), default="Info")
    confidence: Mapped[str] = mapped_column(String(30), default="Potential")
    raw_evidence: Mapped[str] = mapped_column(Text, default="")
    reproduction_steps: Mapped[str] = mapped_column(Text, default="")

    # Advisory AI Analysis (FR10)
    ai_provider: Mapped[str] = mapped_column(String(60), default="egyxos-advisory-engine")
    ai_model_name: Mapped[str] = mapped_column(String(80), default="egyxos-deterministic-triage-v2")
    ai_classification: Mapped[str] = mapped_column(String(80), default="observation")
    ai_severity: Mapped[str] = mapped_column(String(30), default="Info")
    is_likely_false_positive: Mapped[bool] = mapped_column(Boolean, default=False)
    fp_confidence: Mapped[float] = mapped_column(Float, default=0.0)
    ai_reasoning: Mapped[str] = mapped_column(Text, default="")
    ai_remediation: Mapped[str] = mapped_column(Text, default="")

    # Human Oversight & Override (FR11)
    tester_decision: Mapped[str] = mapped_column(String(40), default="pending_review")
    final_severity: Mapped[str] = mapped_column(String(30), default="Info")
    tester_notes: Mapped[str] = mapped_column(Text, default="")
    reviewed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan: Mapped[ScanSession] = relationship(back_populates="findings")
    asset_record: Mapped[DiscoveredAsset | None] = relationship(back_populates="findings")

    @property
    def source_tool(self) -> str:
        return self.source_module


class GeneratedReport(Base):
    """Exported report metadata record (FR13, Figure 7 Report)."""

    __tablename__ = "generated_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scan_sessions.id"), index=True)
    format: Mapped[str] = mapped_column(String(20))
    filename: Mapped[str] = mapped_column(String(255))
    file_path: Mapped[str] = mapped_column(String(500))
    size_bytes: Mapped[int] = mapped_column(Integer, default=0)
    generated_by: Mapped[str] = mapped_column(String(120), default="Security Operator")
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    scan: Mapped[ScanSession] = relationship(back_populates="reports")


class AuditLog(Base):
    """Tamper-evident hash-chained audit trail record (FR14, NFR2, Figure 7 AuditEvent)."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    project_id: Mapped[int | None] = mapped_column(ForeignKey("assessment_projects.id"), nullable=True, index=True)
    actor: Mapped[str] = mapped_column(String(120), default="operator")
    role: Mapped[str] = mapped_column(String(40), default="tester")
    action: Mapped[str] = mapped_column(String(120), index=True)
    target: Mapped[str] = mapped_column(String(255), default="")
    details: Mapped[str] = mapped_column(Text, default="")
    prev_hash: Mapped[str] = mapped_column(String(64), default="GENESIS")
    entry_hash: Mapped[str] = mapped_column(String(64), default="")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)

    project: Mapped[AssessmentProject | None] = relationship(back_populates="audit_events")


class PlatformSetting(Base):
    """Key-value configuration preferences editable from the Settings Center (UC10)."""

    __tablename__ = "platform_settings"

    key: Mapped[str] = mapped_column(String(80), primary_key=True)
    value: Mapped[Any] = mapped_column(JSON)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
