"""
Egyxos Security Dashboard API (/api/*) + live WebSocket scan streaming (/ws/scans/{id}).

Wired directly to the real Egyxos engines: scope governance (allow/deny rules),
passive recon, rate-limited HTTP probe / vulnerability engine / advanced modules,
SHA-256 deduplication, redacted advisory AI triage, report builder (MD/HTML/JSON/CSV/SARIF),
and tamper-evident audit chain.
"""

import asyncio
import csv
import io
import json
from collections import defaultdict
from datetime import timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.branding import OutputMode, build_session_brand_header
from app.core.config import get_settings
from app.core.database import SessionLocal, get_db
from app.core.governance import (
    ACTIVE_MODULES,
    evaluate_scope,
    extract_host,
    normalize_module_list,
    record_audit_event,
)
from app.models.assessment import (
    ApprovalRecord,
    ApprovalStatus,
    AssessmentProject,
    AuditLog,
    DiscoveredAsset,
    NormalizedFinding,
    ScanMode,
    ScanSession,
    ScanStatus,
    ScopeRule,
    ScopeRuleType,
    utcnow,
)
from app.services.ai_analyzer import analyze_finding
from app.services.catalog import get_module_map
from app.services.orchestrator import (
    RateLimitedHTTPTransport,
    deduplicate_findings,
    resolve_target_url,
    run_passive_discovery,
    run_single_module,
)
from app.services.reporter import build_report, render_report

router = APIRouter(prefix="/api", tags=["Egyxos Dashboard"])
ws_router = APIRouter(tags=["Egyxos Live Streaming"])

SCAN_PROFILES: dict[str, dict[str, Any]] = {
    "passive": {
        "name": "Passive Surface Recon",
        "mode": ScanMode.passive_recon,
        "modules": ["egyxos-recon-passive", "egyxos-dns-inspector", "egyxos-tls-inspector"],
    },
    "standard": {
        "name": "Standard Assessment (Core Pipeline)",
        "mode": ScanMode.active_vuln,
        "modules": ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner"],
    },
    "web-hardening": {
        "name": "Web Hardening & Policy Audit",
        "mode": ScanMode.full_reconnaissance,
        "modules": ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-header-auditor", "egyxos-tls-inspector"],
    },
    "api-surface": {
        "name": "API & Endpoint Surface Mapping",
        "mode": ScanMode.advanced_assessment,
        "modules": ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-web-crawler", "egyxos-api-analyzer"],
    },
    "full": {
        "name": "Full Extended Assessment (All Modules)",
        "mode": ScanMode.advanced_assessment,
        "modules": [
            "egyxos-recon-passive", "egyxos-dns-inspector", "egyxos-tls-inspector", "egyxos-http-probe",
            "egyxos-header-auditor", "egyxos-web-crawler", "egyxos-path-discoverer", "egyxos-port-inspector",
            "egyxos-api-analyzer", "egyxos-vuln-scanner",
        ],
    },
}


# ---------------------------------------------------------------------------
# Live log broker & cooperative task registry
# ---------------------------------------------------------------------------
class ScanEventBroker:
    def __init__(self) -> None:
        self.history: dict[int, list[dict[str, Any]]] = defaultdict(list)
        self.subscribers: dict[int, set[asyncio.Queue]] = defaultdict(set)

    def publish(self, scan_id: int, event: dict[str, Any]) -> None:
        self.history[scan_id].append(event)
        if len(self.history[scan_id]) > 2000:
            self.history[scan_id] = self.history[scan_id][-2000:]
        for q in list(self.subscribers[scan_id]):
            q.put_nowait(event)

    def subscribe(self, scan_id: int) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self.subscribers[scan_id].add(q)
        return q

    def unsubscribe(self, scan_id: int, q: asyncio.Queue) -> None:
        self.subscribers[scan_id].discard(q)


broker = ScanEventBroker()
_running_tasks: dict[int, asyncio.Task] = {}
_cancelled_scans: set[int] = set()


# ---------------------------------------------------------------------------
# Schemas
# ---------------------------------------------------------------------------
class TargetCreate(BaseModel):
    pattern: str = Field(min_length=1, max_length=255)
    rule_type: ScopeRuleType = ScopeRuleType.allow
    notes: str = Field(default="", max_length=255)
    project_id: int | None = None


class DashboardScanCreate(BaseModel):
    target: str = Field(min_length=1, max_length=500)
    profile: str = Field(default="standard")
    modules: list[str] | None = None
    project_id: int | None = None
    operator: str = Field(default="Abdelaziz Mohamed", max_length=120)
    rate_limit_rps: float | None = Field(default=None, ge=0.5, le=100.0)
    require_approval: bool = False


class BulkDecisionRequest(BaseModel):
    finding_ids: list[int] = Field(min_length=1)
    decision: str = Field(pattern="^(accepted|overridden|dismissed_fp|pending_review)$")
    severity: str | None = Field(default=None, pattern="^(Critical|High|Medium|Low|Info)$")
    notes: str = Field(default="", max_length=1000)
    operator: str = Field(default="Security Operator", max_length=120)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _default_project(db: Session, project_id: int | None = None) -> AssessmentProject:
    if project_id is not None:
        proj = db.get(AssessmentProject, project_id)
        if not proj:
            raise HTTPException(404, "Project not found.")
        return proj
    proj = db.scalars(select(AssessmentProject).order_by(AssessmentProject.id.asc()).limit(1)).first()
    if proj is None:
        proj = AssessmentProject(
            name="Egyxos Default Workspace",
            owner="Abdelaziz Mohamed",
            authorisation_ref="AUTH-EGYXOS-DEFAULT",
            rate_limit_rps=get_settings().default_rate_limit_rps,
        )
        db.add(proj)
        db.flush()
        for pat in ("local.egyxos.lab", "*.local.egyxos.lab", "localhost", "127.0.0.1"):
            db.add(ScopeRule(project_id=proj.id, pattern=pat, rule_type=ScopeRuleType.allow, authorisation_ref=proj.authorisation_ref))
        db.commit()
        db.refresh(proj)
    return proj


def _finding_summary(f: NormalizedFinding) -> dict[str, Any]:
    return {
        "id": f.id,
        "scan_id": f.scan_id,
        "check_id": f.check_id,
        "title": f.title,
        "severity": f.final_severity or f.ai_severity or f.raw_severity,
        "category": f.category,
        "asset": f.asset,
        "endpoint": f.endpoint or f.asset,
        "module": f.source_module,
        "module_name": get_module_map().get(f.source_module, {}).get("name", f.source_module),
        "cwe_id": f.cwe_id,
        "owasp": f.owasp_category,
        "is_likely_false_positive": f.is_likely_false_positive,
        "ai_classification": f.ai_classification,
        "status": f.tester_decision,
        "created_at": f.created_at.isoformat() if f.created_at else None,
    }


def _scan_dict(s: ScanSession) -> dict[str, Any]:
    timings = s.stage_timings or []
    total = len(s.selected_modules or []) or 1
    done = len(timings)
    progress = 100 if s.status in (ScanStatus.completed, ScanStatus.completed_passive_only) else int(min(99, done / total * 100))
    if s.status in (ScanStatus.failed, ScanStatus.blocked):
        progress = 100
    return {
        "id": s.id,
        "project_id": s.project_id,
        "target": s.target,
        "status": s.status.value,
        "approval_status": s.approval_status.value,
        "mode": s.scan_mode.value,
        "modules": s.selected_modules,
        "progress": progress,
        "findings_count": len(s.findings),
        "duration_ms": s.total_duration_ms,
        "error": s.error_message,
        "created_at": s.created_at.isoformat() if s.created_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
    }


def _persist(db: Session, scan: ScanSession, raw: list[dict[str, Any]], asset_lookup: dict[str, int]) -> int:
    existing = {f.dedup_fingerprint: f for f in scan.findings if f.dedup_fingerprint}
    added = 0
    for item in deduplicate_findings(raw):
        fp = item["dedup_fingerprint"]
        if fp in existing:
            existing[fp].duplicate_count += int(item.get("duplicate_count", 1))
            continue
        m = {**item, **analyze_finding(item)}
        rec = NormalizedFinding(
            scan_id=scan.id,
            asset_id=asset_lookup.get(m.get("asset", "")),
            dedup_fingerprint=fp,
            duplicate_count=int(m.get("duplicate_count", 1)),
            source_module=str(m.get("source_module")),
            source_layer=str(m.get("source_layer", "core")),
            check_id=str(m.get("check_id", "EGX-OBS-001")),
            asset=str(m.get("asset", scan.target)),
            endpoint=str(m.get("endpoint", scan.target)),
            category=str(m.get("category", "Security Observation")),
            cwe_id=m.get("cwe_id"),
            owasp_category=m.get("owasp_category"),
            technology=m.get("technology"),
            title=str(m.get("title", "Observation")),
            description=str(m.get("description", "")),
            raw_severity=str(m.get("raw_severity", "Info")),
            confidence=str(m.get("confidence", "Confirmed")),
            raw_evidence=str(m.get("raw_evidence", "")),
            reproduction_steps=str(m.get("reproduction_steps", "")),
            ai_provider=str(m.get("ai_provider")),
            ai_model_name=str(m.get("ai_model_name")),
            ai_classification=str(m.get("ai_classification")),
            ai_severity=str(m.get("ai_severity", "Info")),
            is_likely_false_positive=bool(m.get("is_likely_false_positive")),
            fp_confidence=float(m.get("fp_confidence", 0.0)),
            ai_reasoning=str(m.get("ai_reasoning", "")),
            ai_remediation=str(m.get("ai_remediation", "")),
            final_severity=str(m.get("final_severity", m.get("ai_severity", "Info"))),
        )
        db.add(rec)
        existing[fp] = rec
        added += 1
    db.commit()
    return added


async def _run_scan_job(scan_id: int, operator: str) -> None:
    """Async background worker: executes each real Egyxos module in a thread and streams progress."""
    loop = asyncio.get_running_loop()

    def emit(kind: str, message: str = "", **extra: Any) -> None:
        broker.publish(scan_id, {"type": kind, "message": message, "ts": utcnow().isoformat(), **extra})

    db = SessionLocal()
    try:
        await asyncio.sleep(0.05)
        scan = db.get(ScanSession, scan_id)
        if scan is None:
            return
        project = scan.project
        scan.status = ScanStatus.running
        scan.started_at = utcnow()
        db.commit()
        modules = list(scan.selected_modules)
        target_url = resolve_target_url(scan.target)
        emit("banner", build_session_brand_header(OutputMode.plain))
        emit("status", f"[EGYXOS] Session #{scan_id} started against {target_url}", status="RUNNING", progress=0)
        emit("log", f"[EGYXOS::SCOPE-GATE] Authorization {project.authorisation_ref} · allow={project.allowed_targets} deny={project.denied_targets}")

        asset_lookup: dict[str, int] = {}
        chained_hosts: list[str] = []
        timings: list[dict[str, Any]] = []
        logs: list[str] = []
        transport = RateLimitedHTTPTransport(rate_limit_rps=scan.rate_limit_rps)
        try:
            for idx, mod in enumerate(modules):
                if scan_id in _cancelled_scans:
                    scan.status = ScanStatus.blocked
                    scan.error_message = "Cancelled by operator."
                    scan.completed_at = utcnow()
                    db.commit()
                    record_audit_event(db, "SCAN_CANCELLED", scan.target, f"scan_id={scan_id}", operator, "tester", project.id)
                    emit("status", f"[EGYXOS] Session #{scan_id} cancelled by operator", status="BLOCKED", progress=100)
                    return

                # Re-validate scope before every module (NFR1)
                ok, reason = evaluate_scope(target_url, project.allowed_targets, project.denied_targets)
                if not ok:
                    emit("log", f"[EGYXOS::SCOPE-GATE] ABORT: {reason}")
                    scan.status = ScanStatus.blocked
                    scan.error_message = reason
                    db.commit()
                    emit("status", reason, status="BLOCKED", progress=100)
                    return

                emit("log", f"[EGYXOS::{mod.upper()}] ▶ running module {idx + 1}/{len(modules)}")
                if mod == "egyxos-recon-passive":
                    res = await loop.run_in_executor(
                        None, run_passive_discovery, target_url, project.allowed_targets, project.denied_targets
                    )
                    scan.discovered_candidates = res["candidates"]
                    scan.approved_hosts = res["approved_hosts"]
                    scan.blocked_hosts = res["blocked_hosts"]
                    chained_hosts = [
                        a["hostname"] for a in (res.get("assets") or [])
                        if a.get("in_scope") and a.get("ip_address")
                    ]
                    for bh in res["blocked_hosts"]:
                        record_audit_event(db, "DISCOVERED_HOST_BLOCKED_BY_SCOPE", bh, f"scan_id={scan_id}", "scope-engine", "system", project.id)
                    for a in res["assets"]:
                        rec = DiscoveredAsset(scan_id=scan.id, **a)
                        db.add(rec)
                        db.flush()
                        asset_lookup[rec.hostname] = rec.id
                else:
                    res = await loop.run_in_executor(
                        None, run_single_module, mod, target_url, transport, chained_hosts
                    )
                    for upd in res.get("assets", []):
                        existing = db.scalars(
                            select(DiscoveredAsset).where(
                                DiscoveredAsset.scan_id == scan.id,
                                DiscoveredAsset.hostname == upd["hostname"],
                            )
                        ).first()
                        if existing:
                            for k in ("is_live", "http_status", "page_title", "server_header", "technologies"):
                                if upd.get(k) is not None:
                                    setattr(existing, k, upd[k])
                            db.flush()
                        else:
                            rec = DiscoveredAsset(scan_id=scan.id, in_scope=True, discovered_by=mod, **upd)
                            db.add(rec)
                            db.flush()
                            asset_lookup[rec.hostname] = rec.id

                for line in res.get("logs", []):
                    emit("log", line)
                logs.extend(res.get("logs", []))
                timings.append(res["timing"])
                added = _persist(db, scan, res.get("findings", []), asset_lookup)
                scan.stage_timings = list(timings)
                scan.execution_logs = list(logs)
                scan.total_duration_ms = sum(int(t.get("duration_ms", 0)) for t in timings)
                db.commit()
                for f in scan.findings[-added:] if added else []:
                    emit("finding", f"[{(f.final_severity or 'Info').upper()}] {f.title}", finding=_finding_summary(f))
                progress = int((idx + 1) / len(modules) * 100)
                emit("status", f"[EGYXOS::{mod.upper()}] ✓ {res['timing']['summary']}", status="RUNNING", progress=min(progress, 99))
        finally:
            transport.close()

        scan.status = ScanStatus.completed
        scan.completed_at = utcnow()
        db.commit()
        record_audit_event(db, "SCAN_COMPLETED", scan.target, f"scan_id={scan_id}; findings={len(scan.findings)}", operator, "tester", project.id)
        emit("status", f"[EGYXOS] Session #{scan_id} completed · {len(scan.findings)} finding(s) in {scan.total_duration_ms} ms", status="COMPLETED", progress=100)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        scan = db.get(ScanSession, scan_id)
        if scan:
            scan.status = ScanStatus.failed
            scan.error_message = str(exc)[:500]
            db.commit()
        emit("status", f"[EGYXOS] Session #{scan_id} failed: {exc}", status="FAILED", progress=100)
    finally:
        emit("end", "stream-closed")
        db.close()
        _running_tasks.pop(scan_id, None)
        _cancelled_scans.discard(scan_id)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@router.get("/overview")
def overview(
    time_range: str = Query(default="7D", alias="range", pattern="^(7D|30D|1Y)$"),
    project_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> dict[str, Any]:
    all_projects = list(db.scalars(select(AssessmentProject).order_by(AssessmentProject.id.asc())))
    project = _default_project(db, project_id)
    if not all_projects:
        all_projects = [project]

    scan_stmt = select(ScanSession)
    if project_id is not None:
        scan_stmt = scan_stmt.where(ScanSession.project_id == project.id)
    scans = list(db.scalars(scan_stmt))
    scan_ids = {s.id for s in scans}

    findings_all = list(db.scalars(select(NormalizedFinding)))
    findings = [f for f in findings_all if project_id is None or f.scan_id in scan_ids]

    assets_all = list(db.scalars(select(DiscoveredAsset)))
    assets = [a for a in assets_all if project_id is None or a.scan_id in scan_ids]

    actionable = [f for f in findings if not f.is_likely_false_positive and f.ai_classification != "informational_asset"]
    crit_high = [f for f in actionable if (f.final_severity or f.ai_severity) in ("Critical", "High")]
    active = [s for s in scans if s.status in (ScanStatus.running, ScanStatus.queued, ScanStatus.paused)]

    now = utcnow()
    if time_range == "7D":
        buckets = [(now - timedelta(days=i)).date() for i in range(6, -1, -1)]
        labels = [d.strftime("%a") for d in buckets]
        key = lambda dt: dt.date()  # noqa: E731
    elif time_range == "30D":
        buckets = [(now - timedelta(days=i)).date() for i in range(29, -1, -1)]
        labels = [d.strftime("%d %b") for d in buckets]
        key = lambda dt: dt.date()  # noqa: E731
    else:
        buckets = []
        y, m = now.year, now.month
        for _ in range(12):
            buckets.insert(0, (y, m))
            m -= 1
            if m == 0:
                y, m = y - 1, 12
        labels = [f"{['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][mm-1]} {str(yy)[2:]}" for yy, mm in buckets]
        key = lambda dt: (dt.year, dt.month)  # noqa: E731

    idx = {b: i for i, b in enumerate(buckets)}
    series_findings = [0] * len(buckets)
    series_scans = [0] * len(buckets)
    series_crit = [0] * len(buckets)
    for f in actionable:
        if f.created_at and key(f.created_at) in idx:
            series_findings[idx[key(f.created_at)]] += 1
            if (f.final_severity or f.ai_severity) in ("Critical", "High"):
                series_crit[idx[key(f.created_at)]] += 1
    for s in scans:
        if s.created_at and key(s.created_at) in idx:
            series_scans[idx[key(s.created_at)]] += 1

    sev = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in actionable:
        k = f.final_severity or f.ai_severity or "Info"
        sev[k] = sev.get(k, 0) + 1

    risk_score = min(100, sev["Critical"] * 25 + sev["High"] * 12 + sev["Medium"] * 5 + sev["Low"] * 2)

    return {
        "kpis": {
            "total_findings": len(actionable),
            "critical_high": len(crit_high),
            "active_scans": len(active),
            "targets_in_scope": len(project.allowed_targets),
            "flagged_false_positives": sum(1 for f in findings if f.is_likely_false_positive),
            "total_scans": len(scans),
            "live_assets": sum(1 for a in assets if a.is_live),
            "risk_score": risk_score,
        },
        "severity": sev,
        "chart": {"range": time_range, "labels": labels, "findings": series_findings, "critical_high": series_crit, "scans": series_scans},
        "project": {"id": project.id, "name": project.name, "authorisation_ref": project.authorisation_ref},
        "projects": [
            {"id": p.id, "name": p.name, "authorisation_ref": p.authorisation_ref, "targets_count": len(p.allowed_targets)}
            for p in all_projects
        ],
        "version": get_settings().app_version,
    }


@router.get("/profiles")
def list_profiles() -> list[dict[str, Any]]:
    mm = get_module_map()
    return [
        {"id": pid, "name": p["name"], "modules": [{"id": m, "name": mm[m]["name"], "layer": mm[m]["layer"]} for m in p["modules"]]}
        for pid, p in SCAN_PROFILES.items()
    ]


@router.get("/targets")
def list_targets(project_id: int | None = Query(default=None), db: Session = Depends(get_db)) -> dict[str, Any]:
    project = _default_project(db, project_id)
    return {
        "project": {"id": project.id, "name": project.name, "authorisation_ref": project.authorisation_ref},
        "targets": [
            {"id": r.id, "pattern": r.pattern, "rule_type": r.rule_type.value, "notes": r.notes, "created_at": r.created_at.isoformat()}
            for r in project.scope_rules
        ],
    }


@router.post("/targets", status_code=201)
def add_target(payload: TargetCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    project = _default_project(db, payload.project_id)
    pattern = payload.pattern.strip()
    if "://" in pattern:
        pattern = extract_host(pattern) or pattern
    if any(r.pattern == pattern and r.rule_type == payload.rule_type for r in project.scope_rules):
        raise HTTPException(409, f"Rule '{pattern}' already exists.")
    rule = ScopeRule(project_id=project.id, pattern=pattern, rule_type=payload.rule_type, authorisation_ref=project.authorisation_ref, notes=payload.notes)
    db.add(rule)
    db.commit()
    record_audit_event(db, "SCOPE_RULE_ADDED", project.name, f"{payload.rule_type.value.upper()}: {pattern}", "operator", "tester", project.id)
    return {"id": rule.id, "pattern": rule.pattern, "rule_type": rule.rule_type.value, "notes": rule.notes}


@router.delete("/targets/{rule_id}")
def delete_target(rule_id: int, db: Session = Depends(get_db)) -> dict[str, str]:
    rule = db.get(ScopeRule, rule_id)
    if not rule:
        raise HTTPException(404, "Target rule not found.")
    project = rule.project
    if rule.rule_type == ScopeRuleType.allow and len(project.allowed_targets) <= 1:
        raise HTTPException(400, "At least one allow rule must remain in scope.")
    desc = f"{rule.rule_type.value}:{rule.pattern}"
    db.delete(rule)
    db.commit()
    record_audit_event(db, "SCOPE_RULE_REMOVED", project.name, desc, "operator", "tester", project.id)
    return {"status": "removed", "rule": desc}


@router.get("/assets")
def list_assets(
    project_id: int | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(DiscoveredAsset).order_by(DiscoveredAsset.id.desc())
    if scan_id is not None:
        stmt = stmt.where(DiscoveredAsset.scan_id == scan_id)
    rows = list(db.scalars(stmt))
    if project_id is not None:
        allowed_scan_ids = {s.id for s in db.scalars(select(ScanSession).where(ScanSession.project_id == project_id))}
        rows = [a for a in rows if a.scan_id in allowed_scan_ids]
    return [
        {
            "id": a.id,
            "scan_id": a.scan_id,
            "hostname": a.hostname,
            "url": a.url,
            "ip_address": a.ip_address,
            "port": a.port,
            "is_live": a.is_live,
            "http_status": a.http_status,
            "page_title": a.page_title,
            "server_header": a.server_header,
            "technologies": a.technologies or [],
            "discovered_by": a.discovered_by,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        }
        for a in rows
    ]


@router.get("/scans")
def list_scans(
    status: str | None = Query(default=None),
    project_id: int | None = Query(default=None),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(ScanSession).order_by(ScanSession.id.desc())
    if project_id is not None:
        stmt = stmt.where(ScanSession.project_id == project_id)
    rows = [_scan_dict(s) for s in db.scalars(stmt)]
    if status == "active":
        rows = [r for r in rows if r["status"] in ("RUNNING", "QUEUED", "PAUSED_AT_APPROVAL_GATE")]
    return rows


@router.get("/scans/{scan_id}")
def get_scan(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    s = db.get(ScanSession, scan_id)
    if not s:
        raise HTTPException(404, "Scan not found.")
    d = _scan_dict(s)
    d["logs"] = s.execution_logs
    d["approved_hosts"] = s.approved_hosts
    d["blocked_hosts"] = s.blocked_hosts
    d["stage_timings"] = s.stage_timings
    return d


@router.post("/scans", status_code=202)
async def launch_scan(payload: DashboardScanCreate, db: Session = Depends(get_db)) -> dict[str, Any]:
    project = _default_project(db, payload.project_id)
    profile = SCAN_PROFILES.get(payload.profile)
    if profile is None and not payload.modules:
        raise HTTPException(422, f"Unknown scan profile '{payload.profile}'.")
    modules = normalize_module_list(payload.modules or profile["modules"])  # type: ignore[index]
    mm = get_module_map()
    unknown = [m for m in modules if m not in mm]
    if unknown:
        raise HTTPException(422, f"Unknown Egyxos module(s): {', '.join(unknown)}")

    resolved = resolve_target_url(payload.target)
    ok, reason = evaluate_scope(resolved, project.allowed_targets, project.denied_targets)
    if not ok:
        record_audit_event(db, "SCOPE_VIOLATION_BLOCKED", payload.target, reason, payload.operator, "tester", project.id)
        raise HTTPException(403, f"Target is outside the authorized scope: {reason}")

    has_active = any(m in ACTIVE_MODULES for m in modules)
    paused_at_gate = bool(payload.require_approval and has_active)

    scan = ScanSession(
        project_id=project.id,
        objective=f"Dashboard launch · {profile['name'] if profile else 'Custom modules'}",
        target=payload.target,
        scan_mode=profile["mode"] if profile else ScanMode.advanced_assessment,
        selected_modules=modules,
        approval_status=ApprovalStatus.pending if paused_at_gate else (ApprovalStatus.approved if has_active else ApprovalStatus.not_required),
        status=ScanStatus.paused if paused_at_gate else ScanStatus.queued,
        rate_limit_rps=payload.rate_limit_rps or project.rate_limit_rps,
        scope_snapshot={"allowed_targets": project.allowed_targets, "denied_targets": project.denied_targets, "authorisation_ref": project.authorisation_ref},
        engine_metadata={"platform_version": get_settings().app_version, "profile": payload.profile},
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)

    if paused_at_gate:
        db.add(ApprovalRecord(
            scan_id=scan.id,
            requested_modules=[m for m in modules if m in ACTIVE_MODULES],
            scoped_targets=[resolved],
            decision="PENDING",
        ))
        db.commit()
        record_audit_event(db, "SCAN_PAUSED_AT_GATE", payload.target, f"scan_id={scan.id}; modules={modules}", payload.operator, "tester", project.id)
        broker.publish(scan.id, {"type": "status", "message": f"[EGYXOS::APPROVAL-GATE] Session #{scan.id} paused awaiting supervisor approval.", "status": "PAUSED_AT_APPROVAL_GATE", "progress": 0, "ts": utcnow().isoformat()})
        return _scan_dict(scan)

    if scan.approval_status == ApprovalStatus.approved:
        db.add(ApprovalRecord(scan_id=scan.id, requested_modules=[m for m in modules if m in ACTIVE_MODULES], scoped_targets=[resolved],
                              decision="APPROVED", decided_by=payload.operator, notes="Explicit operator launch from dashboard", decided_at=utcnow()))
        db.commit()
    record_audit_event(db, "SCAN_CREATED", payload.target, f"scan_id={scan.id}; profile={payload.profile}; modules={modules}", payload.operator, "tester", project.id)

    _cancelled_scans.discard(scan.id)
    broker.history.pop(scan.id, None)
    broker.publish(scan.id, {"type": "status", "message": f"[EGYXOS] Session #{scan.id} queued ({len(modules)} modules)", "status": "QUEUED", "progress": 0, "ts": utcnow().isoformat()})
    _running_tasks[scan.id] = asyncio.create_task(_run_scan_job(scan.id, payload.operator))
    return _scan_dict(scan)


@router.post("/scans/{scan_id}/approve")
async def approve_dashboard_scan(scan_id: int, operator: str = Query(default="Supervisor"), db: Session = Depends(get_db)) -> dict[str, Any]:
    scan = db.get(ScanSession, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    if scan.approval_status != ApprovalStatus.pending:
        raise HTTPException(409, "This scan is not awaiting approval.")
    rec = next((a for a in scan.approvals if a.decision == "PENDING"), None)
    if rec:
        rec.decision = "APPROVED"
        rec.decided_by = operator
        rec.decided_at = utcnow()
    scan.approval_status = ApprovalStatus.approved
    scan.status = ScanStatus.queued
    db.commit()
    record_audit_event(db, "ACTIVE_SCAN_APPROVED", scan.target, f"scan_id={scan.id}; decided_by={operator}", operator, "reviewer", scan.project_id)
    broker.publish(scan.id, {"type": "status", "message": f"[EGYXOS::APPROVAL-GATE] Approved by {operator}. Launching active modules...", "status": "QUEUED", "progress": 0, "ts": utcnow().isoformat()})
    _running_tasks[scan.id] = asyncio.create_task(_run_scan_job(scan.id, operator))
    return _scan_dict(scan)


@router.post("/scans/{scan_id}/cancel")
def cancel_scan(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    scan = db.get(ScanSession, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    if scan.status in (ScanStatus.completed, ScanStatus.completed_passive_only, ScanStatus.failed, ScanStatus.blocked):
        return _scan_dict(scan)

    if scan_id in _running_tasks:
        _cancelled_scans.add(scan_id)
    else:
        _cancelled_scans.discard(scan_id)
        scan.status = ScanStatus.blocked
        if scan.approval_status == ApprovalStatus.pending:
            scan.approval_status = ApprovalStatus.rejected
        scan.error_message = "Cancelled by operator."
        scan.completed_at = utcnow()
        db.commit()
        record_audit_event(db, "SCAN_CANCELLED", scan.target, f"scan_id={scan_id}", "operator", "tester", scan.project_id)
        broker.publish(scan_id, {"type": "status", "message": f"[EGYXOS] Session #{scan_id} cancelled by operator", "status": "BLOCKED", "progress": 100, "ts": utcnow().isoformat()})
        broker.publish(scan_id, {"type": "end", "message": "stream-closed", "ts": utcnow().isoformat()})
    return _scan_dict(scan)


@router.delete("/scans/{scan_id}")
def delete_scan(scan_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    if scan_id in _running_tasks:
        raise HTTPException(409, "Cannot delete an actively running scan. Cancel it first.")
    scan = db.get(ScanSession, scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    target = scan.target
    pid = scan.project_id
    db.delete(scan)
    db.commit()
    _cancelled_scans.discard(scan_id)
    broker.history.pop(scan_id, None)
    record_audit_event(db, "SCAN_DELETED", target, f"scan_id={scan_id}", "operator", "tester", pid)
    return {"status": "deleted", "id": scan_id}


@router.get("/findings")
def list_findings(
    q: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    status: str | None = Query(default=None),
    scan_id: int | None = Query(default=None),
    project_id: int | None = Query(default=None),
    include_fp: bool = Query(default=True),
    limit: int = Query(default=500, ge=1, le=2000),
    db: Session = Depends(get_db),
) -> list[dict[str, Any]]:
    stmt = select(NormalizedFinding).order_by(NormalizedFinding.id.desc())
    if scan_id is not None:
        stmt = stmt.where(NormalizedFinding.scan_id == scan_id)
    if project_id is not None:
        allowed_scans = [s.id for s in db.scalars(select(ScanSession).where(ScanSession.project_id == project_id))]
        if not allowed_scans:
            return []
        stmt = stmt.where(NormalizedFinding.scan_id.in_(allowed_scans))
    rows = list(db.scalars(stmt.limit(limit)))
    out = []
    for f in rows:
        d = _finding_summary(f)
        if severity and d["severity"] != severity:
            continue
        if status and d["status"] != status:
            continue
        if not include_fp and f.is_likely_false_positive:
            continue
        if q:
            hay = f"{f.title} {f.check_id} {f.asset} {f.endpoint} {f.category} {f.cwe_id or ''}".lower()
            if q.lower() not in hay:
                continue
        out.append(d)
    return out


@router.post("/findings/bulk-decision")
def bulk_triage_decision(payload: BulkDecisionRequest, db: Session = Depends(get_db)) -> dict[str, int]:
    rows = list(db.scalars(select(NormalizedFinding).where(NormalizedFinding.id.in_(payload.finding_ids))))
    if not rows:
        raise HTTPException(404, "No matching findings found.")
    ts = utcnow()
    for f in rows:
        f.tester_decision = payload.decision
        if payload.severity:
            f.final_severity = payload.severity
        elif payload.decision == "accepted":
            f.final_severity = f.ai_severity
        elif payload.decision == "dismissed_fp":
            f.is_likely_false_positive = True
        if payload.notes:
            f.tester_notes = payload.notes
        f.reviewed_by = payload.operator
        f.reviewed_at = ts
    db.commit()
    record_audit_event(
        db,
        action="BULK_TRIAGE_DECISION",
        target=f"{len(rows)} finding(s)",
        details=f"decision={payload.decision}; ids={payload.finding_ids[:20]}",
        actor=payload.operator,
        role="tester",
    )
    return {"updated": len(rows)}


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: int, db: Session = Depends(get_db)) -> dict[str, Any]:
    f = db.get(NormalizedFinding, finding_id)
    if not f:
        raise HTTPException(404, "Finding not found.")
    evidence = f.raw_evidence or ""
    request_line = evidence.split("->")[0].strip() if "->" in evidence else f"GET {f.endpoint or f.asset}"
    response_part = evidence.split("->", 1)[1].strip() if "->" in evidence else evidence
    return {
        **_finding_summary(f),
        "description": f.description,
        "technology": f.technology,
        "confidence": f.confidence,
        "raw_severity": f.raw_severity,
        "ai_severity": f.ai_severity,
        "ai_model": f.ai_model_name,
        "ai_reasoning": f.ai_reasoning,
        "remediation": f.ai_remediation,
        "fp_confidence": f.fp_confidence,
        "duplicate_count": f.duplicate_count,
        "reviewed_by": f.reviewed_by,
        "tester_notes": f.tester_notes,
        "poc": {
            "request": f"{request_line}\nHost: {f.asset}\nUser-Agent: Egyxos-Assessment-Engine/2.0 (Authorized-Scope)",
            "response": response_part,
            "raw_evidence": evidence,
            "reproduction_steps": f.reproduction_steps,
        },
    }


def _render_csv_report(report: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([
        "ID", "CheckID", "Title", "FinalSeverity", "AISeverity", "Classification",
        "LikelyFP", "Status", "Asset", "Endpoint", "Module", "CWE", "OWASP", "Remediation",
    ])
    for item in report["findings"]:
        writer.writerow([
            item["id"], item["check_id"], item["title"], item["final_severity"], item["ai_severity"],
            item["ai_classification"], item["is_likely_false_positive"], item["tester_decision"],
            item["asset"], item["endpoint"], item["module_display_name"],
            item.get("cwe_id") or "", item.get("owasp_category") or "", item.get("remediation") or "",
        ])
    return buf.getvalue()


def _render_sarif_report(report: dict[str, Any]) -> str:
    level_map = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for item in report["findings"]:
        cid = item["check_id"]
        if cid not in rules_map:
            rules_map[cid] = {
                "id": cid,
                "name": item["title"],
                "shortDescription": {"text": item["title"]},
                "help": {"text": item.get("remediation") or ""},
                "properties": {"category": item["category"], "cwe": item.get("cwe_id")},
            }
        results.append({
            "ruleId": cid,
            "level": level_map.get(item["final_severity"], "note"),
            "message": {"text": f"{item['title']} — {item.get('ai_reasoning') or item.get('description') or ''}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item["endpoint"] or item["asset"]},
                }
            }],
            "properties": {
                "final_severity": item["final_severity"],
                "likely_false_positive": item["is_likely_false_positive"],
                "module": item["module_display_name"],
                "tester_decision": item["tester_decision"],
            },
        })
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Egyxos",
                    "version": get_settings().app_version,
                    "informationUri": "https://github.com/zezo7amaad/Egyxos",
                    "rules": list(rules_map.values()),
                }
            },
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


@router.get("/reports/export")
def export_report(
    format: str = Query(default="markdown", pattern="^(markdown|md|html|json|csv|sarif)$"),
    scan_id: int | None = Query(default=None),
    download: bool = Query(default=True),
    db: Session = Depends(get_db),
) -> Response:
    if scan_id is None:
        latest = db.scalars(select(ScanSession).order_by(ScanSession.id.desc()).limit(1)).first()
        if latest is None:
            raise HTTPException(404, "No scans available to report on yet.")
        scan = latest
    else:
        scan = db.get(ScanSession, scan_id)
        if not scan:
            raise HTTPException(404, "Scan not found.")

    audit_rows = list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())))
    report = build_report(scan, list(scan.findings), audit_rows, list(scan.assets))

    if format == "csv":
        content, media, ext = _render_csv_report(report), "text/csv", "csv"
    elif format == "sarif":
        content, media, ext = _render_sarif_report(report), "application/sarif+json", "sarif.json"
    else:
        fmt = "markdown" if format in ("markdown", "md") else format
        content, media = render_report(report, fmt)
        ext = "md" if fmt == "markdown" else fmt

    record_audit_event(db, "REPORT_EXPORTED", f"scan#{scan.id}", f"format={format}", "operator", "tester", scan.project_id)
    headers = {"Content-Disposition": f'attachment; filename="egyxos-report-{scan.id}.{ext}"'} if download else {}
    return Response(content=content, media_type=f"{media}; charset=utf-8", headers=headers)


# ---------------------------------------------------------------------------
# WebSocket live stream with heartbeat
# ---------------------------------------------------------------------------
@ws_router.websocket("/ws/scans/{scan_id}")
async def scan_stream(websocket: WebSocket, scan_id: int) -> None:
    await websocket.accept()
    with SessionLocal() as db:
        scan = db.get(ScanSession, scan_id)
        if scan is None:
            await websocket.send_json({"type": "error", "message": f"Scan #{scan_id} not found."})
            await websocket.close()
            return
        snapshot = _scan_dict(scan)
        stored_logs = list(scan.execution_logs or [])

    q = broker.subscribe(scan_id)
    try:
        history = list(broker.history.get(scan_id, []))
        if history:
            for ev in history:
                await websocket.send_json(ev)
        else:
            for line in stored_logs:
                await websocket.send_json({"type": "log", "message": line})
        await websocket.send_json({"type": "status", "message": "", "status": snapshot["status"], "progress": snapshot["progress"]})

        if snapshot["status"] not in ("RUNNING", "QUEUED") and scan_id not in _running_tasks:
            await websocket.send_json({"type": "end", "message": "stream-closed"})
            return
        if any(ev.get("type") == "end" for ev in history):
            return

        while True:
            try:
                ev = await asyncio.wait_for(q.get(), timeout=15.0)
            except asyncio.TimeoutError:
                await websocket.send_json({"type": "ping"})
                continue
            await websocket.send_json(ev)
            if ev.get("type") == "end":
                break
    except WebSocketDisconnect:
        pass
    finally:
        broker.unsubscribe(scan_id, q)
        try:
            await websocket.close()
        except RuntimeError:
            pass
