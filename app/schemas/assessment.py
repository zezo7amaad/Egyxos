from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field, model_validator

from app.core.governance import normalize_module_list
from app.models.assessment import ApprovalStatus, ScanMode, ScanStatus, ScopeRuleType


class ScopeRuleSchema(BaseModel):
    id: int | None = None
    pattern: str = Field(min_length=1, max_length=255)
    rule_type: ScopeRuleType = ScopeRuleType.allow
    authorisation_ref: str = Field(default="AUTH-LAB-LOCAL-001", max_length=160)
    notes: str = Field(default="", max_length=255)

    model_config = {"from_attributes": True}


class ScopeCreate(BaseModel):
    name: str = Field(min_length=1, max_length=140)
    owner: str = Field(default="Abdelaziz Mohamed", max_length=120)
    description: str = Field(default="Authorized web reconnaissance and vulnerability assessment project.")
    authorisation_ref: str = Field(default="AUTH-AOU-TM471A-2026-LAB", min_length=3, max_length=160)
    authorisation_notes: str = Field(default="Written authorization recorded for scoped assessment.")
    allowed_targets: list[str] = Field(default_factory=list)
    denied_targets: list[str] = Field(default_factory=list)
    rate_limit_rps: float = Field(default=5.0, ge=0.5, le=100.0)
    require_active_approval: bool = True

    @model_validator(mode="after")
    def validate_targets(self) -> "ScopeCreate":
        self.allowed_targets = [t.strip() for t in self.allowed_targets if t and t.strip()]
        self.denied_targets = [t.strip() for t in self.denied_targets if t and t.strip()]
        if not self.allowed_targets:
            raise ValueError("At least one allowed target pattern is required.")
        return self


class ScopeRuleAdd(BaseModel):
    pattern: str = Field(min_length=1, max_length=255)
    rule_type: ScopeRuleType = ScopeRuleType.allow
    authorisation_ref: str | None = None
    notes: str = ""


class ScopeResponse(BaseModel):
    id: int
    name: str
    owner: str
    description: str
    authorisation_ref: str
    authorisation_notes: str
    allowed_targets: list[str]
    denied_targets: list[str]
    rate_limit_rps: float
    require_active_approval: bool
    scope_rules: list[ScopeRuleSchema] = Field(default_factory=list)
    created_at: datetime

    model_config = {"from_attributes": True}


class ScopeCheckRequest(BaseModel):
    project_id: int
    target: str = Field(min_length=1, max_length=255)


class ScanCreate(BaseModel):
    scope_id: int | None = None
    project_id: int | None = None
    objective: str = Field(default="Scope-controlled web security assessment", max_length=255)
    target: str = Field(min_length=1, max_length=500)
    scan_mode: ScanMode = ScanMode.passive_recon
    selected_modules: list[str] = Field(default_factory=list)
    selected_tools: list[str] = Field(default_factory=list)
    actor: str = Field(default="Abdelaziz Mohamed", max_length=120)

    @model_validator(mode="after")
    def normalize_fields(self) -> "ScanCreate":
        if self.project_id is None and self.scope_id is not None:
            self.project_id = self.scope_id
        if self.scope_id is None and self.project_id is not None:
            self.scope_id = self.project_id
        if self.project_id is None:
            raise ValueError("project_id (or scope_id) is required.")

        combined = self.selected_modules or self.selected_tools
        if not combined:
            if self.scan_mode == ScanMode.passive_recon:
                combined = ["egyxos-recon-passive"]
            elif self.scan_mode == ScanMode.full_reconnaissance:
                combined = ["egyxos-recon-passive", "egyxos-http-probe"]
            else:
                combined = ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner"]
        self.selected_modules = normalize_module_list(combined)
        self.selected_tools = list(self.selected_modules)
        return self


class ApprovalDecision(BaseModel):
    approved: bool
    decided_by: str = Field(default="Dr. Marwa Khashaba (Reviewer)", max_length=120)
    notes: str = Field(default="", max_length=500)


class HumanTriageDecision(BaseModel):
    decision: str = Field(pattern="^(accepted|overridden|dismissed_fp|pending_review)$")
    final_severity: str | None = Field(default=None, pattern="^(Critical|High|Medium|Low|Info)$")
    tester_notes: str = Field(default="", max_length=1000)
    reviewed_by: str = Field(default="Abdelaziz Mohamed", max_length=120)


class AssetResponse(BaseModel):
    id: int
    scan_id: int
    hostname: str
    url: str
    ip_address: str | None
    port: int | None
    is_live: bool
    in_scope: bool
    http_status: int | None
    page_title: str | None
    server_header: str | None
    technologies: list[str]
    tls_summary: str | None
    discovered_by: str
    created_at: datetime

    model_config = {"from_attributes": True}


class FindingResponse(BaseModel):
    id: int
    scan_id: int
    asset_id: int | None
    duplicate_count: int
    source_module: str
    source_tool: str
    source_layer: str
    check_id: str
    asset: str
    endpoint: str
    category: str
    cwe_id: str | None
    owasp_category: str | None
    technology: str | None
    title: str
    description: str
    raw_severity: str
    confidence: str
    raw_evidence: str
    reproduction_steps: str
    ai_provider: str
    ai_model_name: str
    ai_classification: str
    ai_severity: str
    is_likely_false_positive: bool
    fp_confidence: float
    ai_reasoning: str
    ai_remediation: str
    tester_decision: str
    final_severity: str
    tester_notes: str
    reviewed_by: str | None
    reviewed_at: datetime | None
    created_at: datetime

    model_config = {"from_attributes": True}


class ApprovalRecordResponse(BaseModel):
    id: int
    scan_id: int
    stage: str
    requested_modules: list[str]
    scoped_targets: list[str]
    decision: str
    decided_by: str
    notes: str
    created_at: datetime
    decided_at: datetime | None

    model_config = {"from_attributes": True}


class ScanResponse(BaseModel):
    id: int
    project_id: int
    scope_id: int
    objective: str
    target: str
    scan_mode: ScanMode
    selected_modules: list[str]
    selected_tools: list[str]
    approval_status: ApprovalStatus
    status: ScanStatus
    rate_limit_rps: float
    discovered_candidates: list[str]
    approved_hosts: list[str]
    blocked_hosts: list[str]
    scope_snapshot: dict[str, Any]
    engine_metadata: dict[str, Any]
    stage_timings: list[dict[str, Any]]
    execution_logs: list[str]
    total_duration_ms: int
    error_message: str | None
    created_at: datetime
    started_at: datetime | None
    completed_at: datetime | None

    model_config = {"from_attributes": True}


class AIAnalysis(BaseModel):
    ai_provider: str = "egyxos-advisory-engine"
    ai_model_name: str = "egyxos-deterministic-triage-v2"
    ai_classification: str
    ai_severity: str
    is_likely_false_positive: bool
    fp_confidence: float = 0.0
    ai_reasoning: str = ""
    ai_remediation: str


class ModuleExecuteRequest(BaseModel):
    project_id: int
    module_id: str
    target: str = Field(min_length=1, max_length=500)
    approved: bool = False
    actor: str = "Abdelaziz Mohamed"


class PlaybookAdvisorRequest(BaseModel):
    playbook_id: str
    context: str = Field(min_length=3, max_length=6000)


class SettingsUpdateRequest(BaseModel):
    default_rate_limit_rps: float | None = Field(default=None, ge=0.5, le=100.0)
    request_timeout_seconds: float | None = Field(default=None, ge=2.0, le=60.0)
    ai_provider_preference: str | None = Field(default=None, pattern="^(auto|gemini|ollama|deterministic)$")
    gemini_model: str | None = None
    ollama_url: str | None = None
    ollama_model: str | None = None
    high_contrast_mode: bool | None = None
    require_active_approval_default: bool | None = None
