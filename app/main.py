import json
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.branding import OutputMode, build_scanner_metadata, build_session_brand_header
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db, init_db
from app.core.governance import (
    ACTIVE_MODULES,
    evaluate_scope,
    is_target_in_scope,
    normalize_module_id,
    record_audit_event,
    requires_approval_gate,
    verify_audit_chain,
)
from app.models.assessment import (
    ApprovalRecord,
    ApprovalStatus,
    AssessmentProject,
    AuditLog,
    DiscoveredAsset,
    GeneratedReport,
    NormalizedFinding,
    PlatformSetting,
    ScanMode,
    ScanSession,
    ScanStatus,
    ScopeRule,
    ScopeRuleType,
    utcnow,
)
from app.schemas.assessment import (
    ApprovalDecision,
    ApprovalRecordResponse,
    AssetResponse,
    FindingResponse,
    HumanTriageDecision,
    ModuleExecuteRequest,
    PlaybookAdvisorRequest,
    ScanCreate,
    ScanResponse,
    ScopeCheckRequest,
    ScopeCreate,
    ScopeResponse,
    ScopeRuleAdd,
    SettingsUpdateRequest,
)
from app.services.ai_analyzer import analyze_finding, run_playbook_advisor
from app.services.catalog import get_curriculum, get_module_catalog, get_module_map, get_playbooks
from app.services.diagnostics import run_platform_diagnostics
from app.services.evaluator import run_benchmark_evaluation
from app.services.lab_targets import BENCHMARK_GROUND_TRUTH, lab_router
from app.services.orchestrator import (
    RateLimitedHTTPTransport,
    deduplicate_findings,
    resolve_target_url,
    run_passive_discovery,
    run_single_module,
)
from app.services.reporter import build_report, render_report, save_report


def _seed_default_lab_project() -> None:
    """Seed an authorized Local Evaluation Lab project on a fresh database so demos work immediately."""
    settings = get_settings()
    if not settings.lab_mode:
        return
    with SessionLocal() as db:
        existing = db.scalars(select(AssessmentProject).limit(1)).first()
        if existing is not None:
            return
        project = AssessmentProject(
            name="AOU TM471A Local Evaluation Lab",
            owner="Abdelaziz Mohamed (ID: 23512883)",
            description="Authorized local evaluation workspace for DVWA and OWASP Juice Shop benchmark testing.",
            authorisation_ref="AUTH-AOU-TM471A-2026-LAB",
            authorisation_notes="Isolated loopback evaluation authorized under TM471A Graduation Project Plan (Dr. Marwa Khashaba).",
            rate_limit_rps=settings.default_rate_limit_rps,
            require_active_approval=True,
        )
        db.add(project)
        db.flush()
        for allow_pat in ("local.egyxos.lab", "*.local.egyxos.lab", "localhost", "127.0.0.1", "dvwa", "juice-shop"):
            db.add(
                ScopeRule(
                    project_id=project.id,
                    pattern=allow_pat,
                    rule_type=ScopeRuleType.allow,
                    authorisation_ref=project.authorisation_ref,
                    notes="Authorized local lab target",
                )
            )
        for deny_pat in ("restricted.local.egyxos.lab", "*.thirdparty.invalid", "169.254.0.0/16"):
            db.add(
                ScopeRule(
                    project_id=project.id,
                    pattern=deny_pat,
                    rule_type=ScopeRuleType.deny,
                    authorisation_ref=project.authorisation_ref,
                    notes="Explicit safety exclusion boundary",
                )
            )
        db.commit()
        record_audit_event(
            db,
            action="LAB_WORKSPACE_INITIALIZED",
            target=project.name,
            details=f"Initialized default authorized lab scope ({project.authorisation_ref}).",
            actor="system",
            role="system",
            project_id=project.id,
        )


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    _seed_default_lab_project()
    yield


app = FastAPI(
    title="Egyxos — AI-Assisted Web Reconnaissance and Vulnerability Assessment Platform",
    version="2.0.0",
    lifespan=lifespan,
)

# Mount isolated local benchmark target routes (/lab-targets/dvwa & /lab-targets/juice-shop)
if get_settings().lab_mode:
    app.include_router(lab_router)

from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

from app.api.dashboard import router as dashboard_api_router, ws_router as dashboard_ws_router  # noqa: E402

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:8000", "http://localhost:8000"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-Request-ID"],
    expose_headers=["X-Request-ID", "X-Process-Time-Ms"],
)


@app.middleware("http")
async def security_and_telemetry_headers(request: Request, call_next):
    req_id = request.headers.get("X-Request-ID") or uuid.uuid4().hex[:12]
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    response.headers["X-Request-ID"] = req_id
    response.headers["X-Process-Time-Ms"] = f"{elapsed_ms:.2f}"
    if not request.url.path.startswith("/lab-targets/"):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response
app.include_router(dashboard_api_router)
app.include_router(dashboard_ws_router)

_static_dir = Path(__file__).parent / "dashboard" / "static"
_static_dir.mkdir(parents=True, exist_ok=True)
app.mount("/static", StaticFiles(directory=str(_static_dir)), name="static")
_templates = Jinja2Templates(directory=str(Path(__file__).parent / "dashboard" / "templates"))


def _get_pref(db: Session, key: str, default: Any) -> Any:
    row = db.get(PlatformSetting, key)
    return row.value if row is not None else default


def _persist_findings(
    db: Session,
    scan: ScanSession,
    raw_findings: list[dict[str, Any]],
    asset_lookup: dict[str, int],
) -> None:
    provider_pref = str(_get_pref(db, "ai_provider_preference", "auto"))
    existing_fps = {f.dedup_fingerprint: f for f in scan.findings if f.dedup_fingerprint}

    for item in deduplicate_findings(raw_findings):
        fp = item["dedup_fingerprint"]
        if fp in existing_fps:
            existing_fps[fp].duplicate_count += int(item.get("duplicate_count", 1))
            continue
        triage = analyze_finding(item, provider_preference=provider_pref)
        merged = {**item, **triage}
        asset_id = asset_lookup.get(merged.get("asset", ""))
        record = NormalizedFinding(
            scan_id=scan.id,
            asset_id=asset_id,
            dedup_fingerprint=fp,
            duplicate_count=int(merged.get("duplicate_count", 1)),
            source_module=str(merged.get("source_module", "egyxos-vuln-scanner")),
            source_layer=str(merged.get("source_layer", "core")),
            check_id=str(merged.get("check_id", "EGX-OBS-001")),
            asset=str(merged.get("asset", scan.target)),
            endpoint=str(merged.get("endpoint", scan.target)),
            category=str(merged.get("category", "Security Observation")),
            cwe_id=merged.get("cwe_id"),
            owasp_category=merged.get("owasp_category"),
            technology=merged.get("technology"),
            title=str(merged.get("title", "Security Observation")),
            description=str(merged.get("description", "")),
            raw_severity=str(merged.get("raw_severity", "Info")),
            confidence=str(merged.get("confidence", "Confirmed")),
            raw_evidence=str(merged.get("raw_evidence", "")),
            reproduction_steps=str(merged.get("reproduction_steps", "")),
            ai_provider=str(merged.get("ai_provider", "egyxos-advisory-engine")),
            ai_model_name=str(merged.get("ai_model_name", "egyxos-deterministic-triage-v2")),
            ai_classification=str(merged.get("ai_classification", "observation")),
            ai_severity=str(merged.get("ai_severity", "Info")),
            is_likely_false_positive=bool(merged.get("is_likely_false_positive", False)),
            fp_confidence=float(merged.get("fp_confidence", 0.0)),
            ai_reasoning=str(merged.get("ai_reasoning", "")),
            ai_remediation=str(merged.get("ai_remediation", "")),
            final_severity=str(merged.get("final_severity", merged.get("ai_severity", "Info"))),
            tester_decision="pending_review",
        )
        db.add(record)
        existing_fps[fp] = record


def _run_passive_phase(scan: ScanSession, project: AssessmentProject, db: Session) -> dict[str, int]:
    """Execute passive discovery modules immediately and filter discovered hosts against project scope."""
    scan.started_at = scan.started_at or utcnow()
    passive_res = run_passive_discovery(scan.target, project.allowed_targets, project.denied_targets)
    scan.discovered_candidates = passive_res["candidates"]
    scan.approved_hosts = passive_res["approved_hosts"]
    scan.blocked_hosts = passive_res["blocked_hosts"]

    logs = list(scan.execution_logs or [])
    timings = list(scan.stage_timings or [])
    logs.extend(passive_res["logs"])

    # Audit every passively discovered out-of-scope candidate blocked by scope policy (Figure 6)
    for blocked_host in passive_res["blocked_hosts"]:
        record_audit_event(
            db,
            action="DISCOVERED_HOST_BLOCKED_BY_SCOPE",
            target=blocked_host,
            details=f"scan_id={scan.id}; blocked before active probing",
            actor="scope-engine",
            role="system",
            project_id=project.id,
        )

    asset_lookup: dict[str, int] = {}
    for a in passive_res["assets"]:
        asset_rec = DiscoveredAsset(scan_id=scan.id, **a)
        db.add(asset_rec)
        db.flush()
        asset_lookup[asset_rec.hostname] = asset_rec.id

    raw_findings: list[dict[str, Any]] = []
    if "egyxos-recon-passive" in scan.selected_modules:
        timings.append(passive_res["timing"])
        raw_findings.extend(passive_res["findings"])

    # Run any additional selected passive modules (DNS / TLS) right away
    passive_extras = [m for m in scan.selected_modules if m not in ACTIVE_MODULES and m != "egyxos-recon-passive"]
    if passive_extras:
        transport = RateLimitedHTTPTransport(rate_limit_rps=scan.rate_limit_rps)
        try:
            resolved_url = resolve_target_url(scan.target)
            for mod_id in passive_extras:
                mod_res = run_single_module(mod_id, resolved_url, transport)
                timings.append(mod_res["timing"])
                logs.extend(mod_res["logs"])
                raw_findings.extend(mod_res["findings"])
        finally:
            transport.close()

    if raw_findings:
        _persist_findings(db, scan, raw_findings, asset_lookup)

    scan.stage_timings = timings
    scan.execution_logs = logs
    scan.total_duration_ms = sum(int(t.get("duration_ms", 0)) for t in timings)
    db.commit()
    db.refresh(scan)
    return asset_lookup


def _run_active_phase(scan: ScanSession, project: AssessmentProject, db: Session, actor: str = "operator") -> None:
    """Execute scope-approved active probing and scanning modules under per-target rate limiting."""
    scan.status = ScanStatus.running
    scan.started_at = scan.started_at or utcnow()
    db.commit()

    record_audit_event(
        db,
        action="ACTIVE_SCAN_STARTED",
        target=scan.target,
        details=f"scan_id={scan.id}; modules={scan.selected_modules}; rate_limit_rps={scan.rate_limit_rps}",
        actor=actor,
        role="tester",
        project_id=project.id,
    )

    asset_lookup = {a.hostname: a.id for a in scan.assets}
    logs = list(scan.execution_logs or [])
    timings = list(scan.stage_timings or [])
    raw_findings: list[dict[str, Any]] = []

    active_mods = [m for m in scan.selected_modules if m in ACTIVE_MODULES]
    resolved_url = resolve_target_url(scan.target)
    timeout_sec = float(_get_pref(db, "request_timeout_seconds", get_settings().request_timeout_seconds))
    transport = RateLimitedHTTPTransport(rate_limit_rps=scan.rate_limit_rps, timeout_seconds=timeout_sec)

    try:
        for mod_id in active_mods:
            # Re-verify target against project scope immediately prior to active module execution (NFR1)
            ok, reason = evaluate_scope(resolved_url, project.allowed_targets, project.denied_targets)
            if not ok:
                logs.append(f"[EGYXOS::SCOPE-GATE] Active stage aborted: {reason}")
                scan.status = ScanStatus.blocked
                scan.error_message = reason
                db.commit()
                return

            res = run_single_module(mod_id, resolved_url, transport)
            timings.append(res["timing"])
            logs.extend(res["logs"])
            raw_findings.extend(res["findings"])

            for upd in res["assets"]:
                existing_asset = next((a for a in scan.assets if a.hostname == upd["hostname"]), None)
                if existing_asset:
                    existing_asset.is_live = upd.get("is_live", existing_asset.is_live)
                    existing_asset.http_status = upd.get("http_status", existing_asset.http_status)
                    existing_asset.page_title = upd.get("page_title", existing_asset.page_title)
                    existing_asset.server_header = upd.get("server_header", existing_asset.server_header)
                    if upd.get("technologies"):
                        existing_asset.technologies = upd["technologies"]
                else:
                    new_asset = DiscoveredAsset(scan_id=scan.id, in_scope=True, discovered_by=mod_id, **upd)
                    db.add(new_asset)
                    db.flush()
                    asset_lookup[new_asset.hostname] = new_asset.id
    finally:
        transport.close()

    if raw_findings:
        _persist_findings(db, scan, raw_findings, asset_lookup)

    scan.stage_timings = timings
    scan.execution_logs = logs
    scan.total_duration_ms = sum(int(t.get("duration_ms", 0)) for t in timings)
    scan.status = ScanStatus.completed
    scan.completed_at = utcnow()
    db.commit()
    db.refresh(scan)

    record_audit_event(
        db,
        action="SCAN_COMPLETED",
        target=scan.target,
        details=f"scan_id={scan.id}; findings={len(scan.findings)}; duration_ms={scan.total_duration_ms}",
        actor=actor,
        role="tester",
        project_id=project.id,
    )


# ===========================================================================
# UI & STATIC ASSET ROUTES
# ===========================================================================
@app.get("/", response_class=HTMLResponse)
def security_dashboard(request: Request) -> HTMLResponse:
    """Egyxos Security Dashboard (floating sidebar, light/dark, live WebSocket console)."""
    return _templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"request": request, "app_version": get_settings().app_version},
    )


@app.get("/console", response_class=HTMLResponse)
def governance_console() -> str:
    """Full governance console (projects, approval gates, benchmark, audit chain, academy)."""
    template = Path(__file__).parent / "dashboard" / "templates" / "index.html"
    return template.read_text(encoding="utf-8")


@app.get("/assets/logo.svg")
def logo() -> FileResponse:
    return FileResponse(Path(__file__).parent.parent / "assets" / "logo.svg", media_type="image/svg+xml")


@app.get("/assets/egyxos_pyramid_sword_transparent.png")
def hero_emblem() -> FileResponse:
    return FileResponse(
        Path(__file__).parent.parent / "assets" / "egyxos_pyramid_sword_transparent.png",
        media_type="image/png",
    )


# ===========================================================================
# OVERVIEW & TELEMETRY
# ===========================================================================
@app.get("/api/v1/overview")
def get_overview(db: Session = Depends(get_db)) -> dict[str, Any]:
    projects = list(db.scalars(select(AssessmentProject)))
    scans = list(db.scalars(select(ScanSession).order_by(ScanSession.created_at.desc())))
    findings = list(db.scalars(select(NormalizedFinding)))
    assets = list(db.scalars(select(DiscoveredAsset)))
    reports = list(db.scalars(select(GeneratedReport)))
    chain = verify_audit_chain(db)

    actionable = [
        f for f in findings
        if not f.is_likely_false_positive
        and f.tester_decision != "dismissed_fp"
        and f.ai_classification != "informational_asset"
    ]
    flagged_fp = [f for f in findings if f.is_likely_false_positive or f.tester_decision == "dismissed_fp"]
    pending_approvals = [s for s in scans if s.approval_status == ApprovalStatus.pending]
    pending_reviews = [f for f in actionable if f.tester_decision == "pending_review"]

    severity_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in actionable:
        sev = f.final_severity or f.ai_severity or "Info"
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    return {
        "platform": {
            "name": "Egyxos",
            "version": "2.0.0",
            "lab_mode": get_settings().lab_mode,
        },
        "counts": {
            "projects": len(projects),
            "scans": len(scans),
            "pending_approvals": len(pending_approvals),
            "assets": len(assets),
            "live_assets": sum(1 for a in assets if a.is_live),
            "total_observations": len(findings),
            "actionable_findings": len(actionable),
            "flagged_false_positives": len(flagged_fp),
            "pending_human_review": len(pending_reviews),
            "reports_generated": len(reports),
        },
        "severity_distribution": severity_counts,
        "audit_integrity": chain,
    }


# ===========================================================================
# PROJECTS & SCOPE GOVERNANCE (FR1, FR2, FR3, NFR1)
# ===========================================================================
@app.post("/api/v1/scopes", response_model=ScopeResponse)
@app.post("/api/v1/projects", response_model=ScopeResponse)
def create_scope(payload: ScopeCreate, db: Session = Depends(get_db)) -> AssessmentProject:
    existing = db.scalars(select(AssessmentProject).where(AssessmentProject.name == payload.name)).first()
    if existing:
        raise HTTPException(409, f"A project named '{payload.name}' already exists.")

    project = AssessmentProject(
        name=payload.name,
        owner=payload.owner,
        description=payload.description,
        authorisation_ref=payload.authorisation_ref,
        authorisation_notes=payload.authorisation_notes,
        rate_limit_rps=payload.rate_limit_rps,
        require_active_approval=payload.require_active_approval,
    )
    db.add(project)
    db.flush()

    for pat in payload.allowed_targets:
        db.add(
            ScopeRule(
                project_id=project.id,
                pattern=pat,
                rule_type=ScopeRuleType.allow,
                authorisation_ref=payload.authorisation_ref,
                notes="Authorized allow rule",
            )
        )
    for pat in payload.denied_targets:
        db.add(
            ScopeRule(
                project_id=project.id,
                pattern=pat,
                rule_type=ScopeRuleType.deny,
                authorisation_ref=payload.authorisation_ref,
                notes="Explicit deny rule",
            )
        )

    db.commit()
    db.refresh(project)
    record_audit_event(
        db,
        action="SCOPE_CREATED",
        target=project.name,
        details=json.dumps(
            {
                "authorisation_ref": project.authorisation_ref,
                "allow": project.allowed_targets,
                "deny": project.denied_targets,
            }
        ),
        actor=project.owner,
        role="tester",
        project_id=project.id,
    )
    return project


@app.get("/api/v1/scopes", response_model=list[ScopeResponse])
@app.get("/api/v1/projects", response_model=list[ScopeResponse])
def list_scopes(db: Session = Depends(get_db)) -> list[AssessmentProject]:
    return list(db.scalars(select(AssessmentProject).order_by(AssessmentProject.created_at.desc())))


@app.post("/api/v1/scopes/{scope_id}/rules", response_model=ScopeResponse)
def add_scope_rule(scope_id: int, payload: ScopeRuleAdd, db: Session = Depends(get_db)) -> AssessmentProject:
    project = db.get(AssessmentProject, scope_id)
    if not project:
        raise HTTPException(404, "Project scope not found.")
    rule = ScopeRule(
        project_id=project.id,
        pattern=payload.pattern.strip(),
        rule_type=payload.rule_type,
        authorisation_ref=payload.authorisation_ref or project.authorisation_ref,
        notes=payload.notes,
    )
    db.add(rule)
    db.commit()
    db.refresh(project)
    record_audit_event(
        db,
        action="SCOPE_RULE_ADDED",
        target=project.name,
        details=f"{payload.rule_type.value.upper()}: {payload.pattern}",
        actor=project.owner,
        role="tester",
        project_id=project.id,
    )
    return project


@app.delete("/api/v1/scopes/{scope_id}/rules/{rule_id}", response_model=ScopeResponse)
def remove_scope_rule(scope_id: int, rule_id: int, db: Session = Depends(get_db)) -> AssessmentProject:
    project = db.get(AssessmentProject, scope_id)
    if not project:
        raise HTTPException(404, "Project scope not found.")
    rule = db.get(ScopeRule, rule_id)
    if not rule or rule.project_id != project.id:
        raise HTTPException(404, "Scope rule not found.")
    if rule.rule_type == ScopeRuleType.allow and len(project.allowed_targets) <= 1:
        raise HTTPException(400, "Project must retain at least one allow rule.")
    removed_desc = f"{rule.rule_type.value}:{rule.pattern}"
    db.delete(rule)
    db.commit()
    db.refresh(project)
    record_audit_event(
        db,
        action="SCOPE_RULE_REMOVED",
        target=project.name,
        details=removed_desc,
        actor=project.owner,
        role="tester",
        project_id=project.id,
    )
    return project


@app.post("/api/v1/scopes/validate")
def check_target_scope(payload: ScopeCheckRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    project = db.get(AssessmentProject, payload.project_id)
    if not project:
        raise HTTPException(404, "Project scope not found.")
    resolved = resolve_target_url(payload.target)
    allowed, reason = evaluate_scope(resolved, project.allowed_targets, project.denied_targets)
    return {
        "project_id": project.id,
        "project_name": project.name,
        "target": payload.target,
        "resolved_url": resolved,
        "in_scope": allowed,
        "authorisation_ref": project.authorisation_ref,
        "reason": reason,
    }


@app.delete("/api/v1/projects/{project_id}")
def purge_project_data(project_id: int, db: Session = Depends(get_db)) -> dict[str, str]:
    """Purge project assessment data post-engagement (Section 3.8 Privacy and Retention)."""
    project = db.get(AssessmentProject, project_id)
    if not project:
        raise HTTPException(404, "Project not found.")
    name = project.name
    db.delete(project)
    db.commit()
    record_audit_event(
        db,
        action="PROJECT_DATA_PURGED",
        target=name,
        details=f"Purged project #{project_id} scans, assets, and findings per retention policy.",
        actor="operator",
        role="tester",
    )
    return {"status": "purged", "project": name}


# ===========================================================================
# ASSESSMENT WORKFLOW & APPROVAL GATES (FR4–FR9, NFR3, NFR7, NFR9)
# ===========================================================================
@app.post("/api/v1/scans", response_model=ScanResponse, status_code=201)
def create_scan(payload: ScanCreate, db: Session = Depends(get_db)) -> ScanSession:
    project = db.get(AssessmentProject, payload.project_id)
    if not project:
        raise HTTPException(404, "Assessment project scope not found.")
    if not project.authorisation_ref.strip():
        raise HTTPException(422, "A written authorisation reference is required before starting any scan.")

    resolved_target = resolve_target_url(payload.target)
    if not is_target_in_scope(
        resolved_target,
        project.allowed_targets,
        db=db,
        actor=payload.actor,
        denied_patterns=project.denied_targets,
        project_id=project.id,
    ):
        raise HTTPException(403, "Target is outside the authorized project scope.")

    gated = requires_approval_gate(
        payload.selected_modules,
        payload.scan_mode.value,
        require_active_approval=project.require_active_approval,
    )
    module_map = get_module_map()

    scan = ScanSession(
        project_id=project.id,
        objective=payload.objective,
        target=payload.target,
        scan_mode=payload.scan_mode,
        selected_modules=payload.selected_modules,
        approval_status=ApprovalStatus.pending if gated else ApprovalStatus.not_required,
        status=ScanStatus.paused if gated else ScanStatus.running,
        rate_limit_rps=project.rate_limit_rps,
        scope_snapshot={
            "project_name": project.name,
            "authorisation_ref": project.authorisation_ref,
            "allowed_targets": project.allowed_targets,
            "denied_targets": project.denied_targets,
        },
        engine_metadata={
            "platform_version": "2.0.0",
            "modules": [
                {"id": m, "name": module_map.get(m, {}).get("name", m), "layer": module_map.get(m, {}).get("layer", "core")}
                for m in payload.selected_modules
            ],
        },
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    record_audit_event(
        db,
        action="SCAN_CREATED",
        target=payload.target,
        details=f"scan_id={scan.id}; mode={scan.scan_mode.value}; modules={scan.selected_modules}; approval_required={gated}",
        actor=payload.actor,
        role="tester",
        project_id=project.id,
    )

    # Always run passive discovery & post-discovery scope filtering immediately (Figure 6 & Figure 8)
    _run_passive_phase(scan, project, db)

    if gated:
        active_requested = [m for m in scan.selected_modules if m in ACTIVE_MODULES]
        approval = ApprovalRecord(
            scan_id=scan.id,
            stage="active_probing_and_scanning",
            requested_modules=active_requested,
            scoped_targets=scan.approved_hosts,
            decision="PENDING",
        )
        db.add(approval)
        scan.status = ScanStatus.paused
        logs = list(scan.execution_logs or [])
        logs.append(
            f"[EGYXOS::APPROVAL-GATE] Paused before active modules ({', '.join(active_requested)}). "
            f"Awaiting explicit human approval for {len(scan.approved_hosts)} scope-verified host(s)."
        )
        scan.execution_logs = logs
        db.commit()
        db.refresh(scan)
        return scan

    # Non-gated scan: execute any remaining modules immediately so scans never stay stuck in QUEUED!
    remaining_active = [m for m in scan.selected_modules if m in ACTIVE_MODULES]
    if remaining_active:
        _run_active_phase(scan, project, db, actor=payload.actor)
    else:
        scan.status = ScanStatus.completed
        scan.completed_at = utcnow()
        db.commit()
        db.refresh(scan)
        record_audit_event(
            db,
            action="SCAN_COMPLETED",
            target=scan.target,
            details=f"scan_id={scan.id}; passive_only=true; findings={len(scan.findings)}",
            actor=payload.actor,
            role="tester",
            project_id=project.id,
        )
    return scan


@app.get("/api/v1/scans", response_model=list[ScanResponse])
def list_scans(project_id: int | None = Query(default=None), db: Session = Depends(get_db)) -> list[ScanSession]:
    stmt = select(ScanSession).order_by(ScanSession.created_at.desc())
    if project_id is not None:
        stmt = stmt.where(ScanSession.project_id == project_id)
    return list(db.scalars(stmt))


@app.get("/api/v1/scans/{scan_id}", response_model=ScanResponse)
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> ScanSession:
    scan = db.get(ScanSession, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    return scan


@app.get("/api/v1/approvals", response_model=list[ApprovalRecordResponse])
def list_approvals(db: Session = Depends(get_db)) -> list[ApprovalRecord]:
    return list(db.scalars(select(ApprovalRecord).order_by(ApprovalRecord.created_at.desc())))


@app.post("/api/v1/scans/{scan_id}/approval", response_model=ScanResponse)
def decide_scan(scan_id: int, decision: ApprovalDecision, db: Session = Depends(get_db)) -> ScanSession:
    scan = db.get(ScanSession, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    if scan.approval_status != ApprovalStatus.pending:
        raise HTTPException(409, "This scan has no pending approval gate.")

    approval_rec = next((a for a in scan.approvals if a.decision == "PENDING"), None)
    if approval_rec:
        approval_rec.decision = "APPROVED" if decision.approved else "REJECTED"
        approval_rec.decided_by = decision.decided_by
        approval_rec.notes = decision.notes
        approval_rec.decided_at = utcnow()

    if not decision.approved:
        scan.approval_status = ApprovalStatus.rejected
        scan.status = ScanStatus.blocked
        scan.completed_at = utcnow()
        logs = list(scan.execution_logs or [])
        logs.append(f"[EGYXOS::APPROVAL-GATE] REJECTED by {decision.decided_by}. Stopped safely at passive results.")
        scan.execution_logs = logs
        db.commit()
        db.refresh(scan)
        record_audit_event(
            db,
            action="SCAN_REJECTED",
            target=scan.target,
            details=f"scan_id={scan.id}; decided_by={decision.decided_by}; notes={decision.notes}",
            actor=decision.decided_by,
            role="reviewer",
            project_id=scan.project_id,
        )
        return scan

    scan.approval_status = ApprovalStatus.approved
    logs = list(scan.execution_logs or [])
    logs.append(f"[EGYXOS::APPROVAL-GATE] APPROVED by {decision.decided_by}. Proceeding with rate-limited active modules.")
    scan.execution_logs = logs
    db.commit()

    record_audit_event(
        db,
        action="ACTIVE_SCAN_APPROVED",
        target=scan.target,
        details=f"scan_id={scan.id}; decided_by={decision.decided_by}; notes={decision.notes}",
        actor=decision.decided_by,
        role="reviewer",
        project_id=scan.project_id,
    )
    _run_active_phase(scan, scan.project, db, actor=decision.decided_by)
    return scan


# ===========================================================================
# ASSETS, FINDINGS & HUMAN TRIAGE OVERRIDE (FR10, FR11, FR12)
# ===========================================================================
@app.get("/api/v1/assets", response_model=list[AssetResponse])
def list_assets(scan_id: int | None = Query(default=None), db: Session = Depends(get_db)) -> list[DiscoveredAsset]:
    stmt = select(DiscoveredAsset).order_by(DiscoveredAsset.id.desc())
    if scan_id is not None:
        stmt = stmt.where(DiscoveredAsset.scan_id == scan_id)
    return list(db.scalars(stmt))


@app.get("/api/v1/findings", response_model=list[FindingResponse])
def list_findings(
    scan_id: int | None = Query(default=None),
    severity: str | None = Query(default=None),
    include_fp: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> list[NormalizedFinding]:
    statement = select(NormalizedFinding).order_by(NormalizedFinding.id.desc())
    if scan_id is not None:
        statement = statement.where(NormalizedFinding.scan_id == scan_id)
    if severity:
        statement = statement.where(NormalizedFinding.final_severity == severity)
    if not include_fp:
        statement = statement.where(NormalizedFinding.is_likely_false_positive.is_(False))
    return list(db.scalars(statement))


@app.get("/api/v1/findings/{finding_id}", response_model=FindingResponse)
def get_finding(finding_id: int, db: Session = Depends(get_db)) -> NormalizedFinding:
    finding = db.get(NormalizedFinding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found.")
    return finding


@app.patch("/api/v1/findings/{finding_id}/decision", response_model=FindingResponse)
def decide_finding_triage(
    finding_id: int,
    payload: HumanTriageDecision,
    db: Session = Depends(get_db),
) -> NormalizedFinding:
    """Human oversight decision accepting, overriding, or dismissing AI triage (FR11)."""
    finding = db.get(NormalizedFinding, finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found.")

    prev_decision = finding.tester_decision
    prev_sev = finding.final_severity
    finding.tester_decision = payload.decision
    if payload.final_severity:
        finding.final_severity = payload.final_severity
    elif payload.decision == "accepted":
        finding.final_severity = finding.ai_severity
    elif payload.decision == "dismissed_fp":
        finding.is_likely_false_positive = True
    finding.tester_notes = payload.tester_notes
    finding.reviewed_by = payload.reviewed_by
    finding.reviewed_at = utcnow()
    db.commit()
    db.refresh(finding)

    record_audit_event(
        db,
        action="HUMAN_TRIAGE_DECISION",
        target=f"finding#{finding.id} ({finding.check_id})",
        details=(
            f"decision: {prev_decision} -> {finding.tester_decision}; "
            f"severity: {prev_sev} -> {finding.final_severity}; notes: {payload.tester_notes}"
        ),
        actor=payload.reviewed_by,
        role="tester",
        project_id=finding.scan.project_id if finding.scan else None,
    )
    return finding


# ===========================================================================
# INTEGRATED MODULES, PLAYBOOKS & SECURITY ACADEMY (Requirement 2 & 4)
# ===========================================================================
@app.get("/api/v1/modules")
def list_integrated_modules() -> dict[str, Any]:
    mods = get_module_catalog()
    return {
        "core_modules": [m for m in mods if m["layer"] == "core"],
        "advanced_modules": [m for m in mods if m["layer"] == "advanced"],
        "all": mods,
    }


@app.post("/api/v1/modules/execute")
def execute_integrated_module(payload: ModuleExecuteRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    """Run an individual Egyxos module directly from the Integrated Tools Workbench under full scope governance."""
    project = db.get(AssessmentProject, payload.project_id)
    if not project:
        raise HTTPException(404, "Project scope not found.")

    mod_id = normalize_module_id(payload.module_id)
    mod_map = get_module_map()
    if mod_id not in mod_map:
        raise HTTPException(404, f"Unknown Egyxos module '{payload.module_id}'.")

    meta = mod_map[mod_id]
    resolved_url = resolve_target_url(payload.target)
    if not is_target_in_scope(
        resolved_url,
        project.allowed_targets,
        db=db,
        actor=payload.actor,
        denied_patterns=project.denied_targets,
        project_id=project.id,
    ):
        raise HTTPException(403, "Target is outside the authorized project scope.")

    if meta["requires_approval"] and project.require_active_approval and not payload.approved:
        raise HTTPException(
            428,
            f"{meta['name']} executes active probes and requires explicit operator approval confirmation.",
        )

    transport = RateLimitedHTTPTransport(rate_limit_rps=project.rate_limit_rps)
    try:
        if mod_id == "egyxos-recon-passive":
            res = run_passive_discovery(resolved_url, project.allowed_targets, project.denied_targets)
        else:
            res = run_single_module(mod_id, resolved_url, transport)
    finally:
        transport.close()

    triaged = [{**f, **analyze_finding(f)} for f in deduplicate_findings(res["findings"])]
    record_audit_event(
        db,
        action="MODULE_WORKBENCH_EXECUTED",
        target=payload.target,
        details=f"module={mod_id}; observations={len(triaged)}; duration_ms={res['timing']['duration_ms']}",
        actor=payload.actor,
        role="tester",
        project_id=project.id,
    )
    return {
        "module": meta,
        "target": payload.target,
        "resolved_url": resolved_url,
        "timing": res["timing"],
        "logs": res["logs"],
        "findings": triaged,
    }


@app.get("/api/v1/playbooks")
def list_security_playbooks() -> list[dict[str, Any]]:
    return get_playbooks()


@app.post("/api/v1/playbooks/advise")
def advise_with_playbook(payload: PlaybookAdvisorRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    try:
        result = run_playbook_advisor(payload.playbook_id, payload.context)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    record_audit_event(
        db,
        action="PLAYBOOK_ADVISOR_CONSULTED",
        target=payload.playbook_id,
        details=f"provider={result['provider']}; model={result['model']}",
        actor="operator",
        role="tester",
    )
    return result


@app.get("/api/v1/curriculum")
def list_security_curriculum() -> list[dict[str, Any]]:
    return get_curriculum()


# ===========================================================================
# EVALUATION BENCHMARK, REPORTS, AUDIT, SETTINGS & DIAGNOSTICS
# ===========================================================================
@app.get("/api/v1/evaluation/ground-truth")
def get_benchmark_ground_truth() -> dict[str, Any]:
    return BENCHMARK_GROUND_TRUTH


@app.post("/api/v1/evaluation/run")
def execute_benchmark(db: Session = Depends(get_db)) -> dict[str, Any]:
    return run_benchmark_evaluation(db=db)


@app.get("/api/v1/audit")
def list_audit(limit: int = Query(default=100, ge=1, le=500), db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit))
    return [
        {
            "id": event.id,
            "project_id": event.project_id,
            "actor": event.actor,
            "role": event.role,
            "action": event.action,
            "target": event.target,
            "details": event.details,
            "prev_hash": event.prev_hash,
            "entry_hash": event.entry_hash,
            "timestamp": event.timestamp.isoformat(),
        }
        for event in rows
    ]


@app.get("/api/v1/audit/verify")
def verify_audit(db: Session = Depends(get_db)) -> dict[str, Any]:
    return verify_audit_chain(db)


@app.get("/api/v1/reports")
def list_generated_reports(db: Session = Depends(get_db)) -> list[dict[str, Any]]:
    rows = db.scalars(select(GeneratedReport).order_by(GeneratedReport.id.desc()))
    return [
        {
            "id": r.id,
            "scan_id": r.scan_id,
            "format": r.format,
            "filename": r.filename,
            "size_bytes": r.size_bytes,
            "generated_by": r.generated_by,
            "generated_at": r.generated_at.isoformat(),
        }
        for r in rows
    ]


@app.get("/api/v1/reports/{scan_id}")
def get_report(
    scan_id: int,
    format: str = Query(default="json", pattern="^(json|markdown|html)$"),
    download: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> Response:
    scan = db.get(ScanSession, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    audit_rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())))
    report = build_report(scan, list(scan.findings), audit_rows, list(scan.assets))
    content, media_type = render_report(report, format)
    saved_path = save_report(report, scan_id, format, get_settings().reports_dir)

    ext = "md" if format == "markdown" else format
    filename = f"egyxos-assessment-{scan_id}.{ext}"
    db.add(
        GeneratedReport(
            scan_id=scan.id,
            format=format,
            filename=filename,
            file_path=str(saved_path),
            size_bytes=len(content.encode("utf-8")),
        )
    )
    db.commit()
    record_audit_event(
        db,
        action="REPORT_EXPORTED",
        target=f"scan#{scan.id}",
        details=f"format={format}; file={filename}",
        actor="operator",
        role="tester",
        project_id=scan.project_id,
    )

    headers = {"Content-Disposition": f'attachment; filename="{filename}"'} if download else {}
    return Response(content=content, media_type=media_type, headers=headers)


@app.get("/api/v1/doctor")
def system_doctor(db: Session = Depends(get_db)) -> dict[str, Any]:
    return run_platform_diagnostics(db)


@app.get("/api/v1/settings")
def get_platform_settings(db: Session = Depends(get_db)) -> dict[str, Any]:
    s = get_settings()
    return {
        "app_name": s.app_name,
        "app_version": s.app_version,
        "lab_mode": s.lab_mode,
        "demo_mode": s.demo_mode,
        "default_rate_limit_rps": _get_pref(db, "default_rate_limit_rps", s.default_rate_limit_rps),
        "request_timeout_seconds": _get_pref(db, "request_timeout_seconds", s.request_timeout_seconds),
        "ai_provider_preference": _get_pref(db, "ai_provider_preference", "auto"),
        "gemini_configured": bool(s.gemini_api_key),
        "gemini_model": _get_pref(db, "gemini_model", s.gemini_model),
        "ollama_configured": bool(s.ollama_url),
        "ollama_url": _get_pref(db, "ollama_url", s.ollama_url or ""),
        "ollama_model": _get_pref(db, "ollama_model", s.ollama_model),
        "high_contrast_mode": _get_pref(db, "high_contrast_mode", False),
        "require_active_approval_default": _get_pref(db, "require_active_approval_default", True),
    }


@app.put("/api/v1/settings")
def update_platform_settings(payload: SettingsUpdateRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    updates = payload.model_dump(exclude_none=True)
    for k, v in updates.items():
        row = db.get(PlatformSetting, k)
        if row:
            row.value = v
        else:
            db.add(PlatformSetting(key=k, value=v))
    db.commit()
    record_audit_event(
        db,
        action="SETTINGS_UPDATED",
        target="platform_settings",
        details=json.dumps(updates),
        actor="operator",
        role="tester",
    )
    return get_platform_settings(db)


@app.get("/api/v1/brand-header")
def get_brand_header(mode: OutputMode = Query(default=OutputMode.plain)) -> Response:
    """Serve the exact unmodified brand header for interactive/plain consoles, or structured metadata in JSON mode."""
    if mode == OutputMode.json:
        return JSONResponse(content=build_scanner_metadata())
    raw = build_session_brand_header(mode=mode)
    return PlainTextResponse(content=raw, media_type="text/plain; charset=utf-8")


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "platform": "Egyxos", "version": "2.0.0", "mode": "lab" if get_settings().lab_mode else "production"}
