import json
from html import escape
from pathlib import Path
from typing import Any

from app.core.governance import redact_sensitive_text
from app.models.assessment import AuditLog, DiscoveredAsset, NormalizedFinding, ScanSession, utcnow
from app.services.catalog import get_module_map


def build_report(
    scan: ScanSession,
    findings: list[NormalizedFinding],
    audit: list[AuditLog],
    assets: list[DiscoveredAsset] | None = None,
) -> dict[str, Any]:
    module_map = get_module_map()
    asset_rows = assets if assets is not None else list(getattr(scan, "assets", []) or [])
    project = scan.project

    actionable = [
        f for f in findings
        if not f.is_likely_false_positive
        and f.tester_decision != "dismissed_fp"
        and f.ai_classification != "informational_asset"
    ]
    flagged_fp = [f for f in findings if f.is_likely_false_positive or f.tester_decision == "dismissed_fp"]
    inventory_obs = [
        f for f in findings
        if f.ai_classification == "informational_asset" and not f.is_likely_false_positive and f.tester_decision != "dismissed_fp"
    ]

    sev_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in actionable:
        sev_key = f.final_severity or f.ai_severity or f.raw_severity
        sev_counts[sev_key] = sev_counts.get(sev_key, 0) + 1

    def _serialize_finding(item: NormalizedFinding) -> dict[str, Any]:
        mod_meta = module_map.get(item.source_module, {})
        return {
            "id": item.id,
            "check_id": item.check_id,
            "source_module": item.source_module,
            "module_display_name": mod_meta.get("name", item.source_module),
            "layer": item.source_layer,
            "asset": item.asset,
            "endpoint": item.endpoint or item.asset,
            "category": item.category,
            "cwe_id": item.cwe_id,
            "owasp_category": item.owasp_category,
            "technology": item.technology,
            "title": item.title,
            "description": item.description,
            "raw_severity": item.raw_severity,
            "ai_severity": item.ai_severity,
            "final_severity": item.final_severity or item.ai_severity,
            "confidence": item.confidence,
            "ai_provider": item.ai_provider,
            "ai_model_name": item.ai_model_name,
            "ai_classification": item.ai_classification,
            "is_likely_false_positive": item.is_likely_false_positive,
            "fp_confidence": item.fp_confidence,
            "ai_reasoning": item.ai_reasoning,
            "remediation": item.ai_remediation,
            "tester_decision": item.tester_decision,
            "tester_notes": item.tester_notes,
            "reviewed_by": item.reviewed_by,
            "duplicate_count": item.duplicate_count,
            "evidence": redact_sensitive_text(item.raw_evidence),
            "reproduction_steps": item.reproduction_steps,
        }

    return {
        "platform": {
            "name": "Egyxos",
            "subtitle": "AI-Assisted Web Reconnaissance and Vulnerability Assessment Platform",
            "version": "2.0.0",
            "generated_at": utcnow().isoformat(),
        },
        "scan": {
            "id": scan.id,
            "project_name": project.name if project else "Default Project",
            "owner": project.owner if project else "Security Operator",
            "authorisation_ref": project.authorisation_ref if project else "AUTH-LOCAL",
            "objective": scan.objective,
            "target": scan.target,
            "mode": scan.scan_mode.value,
            "status": scan.status.value,
            "approval_status": scan.approval_status.value,
            "rate_limit_rps": scan.rate_limit_rps,
            "scope": project.allowed_targets if project else [],
            "denied_scope": project.denied_targets if project else [],
            "selected_modules": [
                {"id": m, "name": module_map.get(m, {}).get("name", m)} for m in scan.selected_modules
            ],
            "selected_tools": scan.selected_modules,
            "approved_hosts": scan.approved_hosts,
            "blocked_hosts": scan.blocked_hosts,
            "total_duration_ms": scan.total_duration_ms,
            "stage_timings": scan.stage_timings,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        },
        "executive_summary": (
            f"Assessment #{scan.id} against '{scan.target}' collected {len(findings)} normalized observation(s) "
            f"({len(actionable)} actionable security finding(s), {len(flagged_fp)} flagged likely false positive(s), "
            f"and {len(inventory_obs)} surface inventory record(s)) under authorization '{project.authorisation_ref if project else 'AUTH-LOCAL'}'. "
            "AI triage annotations are strictly advisory and remain distinct from raw evidence and human reviewer decisions."
        ),
        "severity_breakdown": sev_counts,
        "assets": [
            {
                "hostname": a.hostname,
                "url": a.url,
                "ip_address": a.ip_address,
                "port": a.port,
                "is_live": a.is_live,
                "http_status": a.http_status,
                "page_title": a.page_title,
                "technologies": a.technologies,
            }
            for a in asset_rows
        ],
        "findings": [_serialize_finding(f) for f in findings],
        "actionable_findings": [_serialize_finding(f) for f in actionable],
        "flagged_false_positives": [_serialize_finding(f) for f in flagged_fp],
        "audit_trail": [
            {
                "id": event.id,
                "actor": event.actor,
                "role": event.role,
                "action": event.action,
                "target": event.target,
                "details": event.details,
                "entry_hash": event.entry_hash[:16] if event.entry_hash else "",
                "timestamp": event.timestamp.isoformat(),
            }
            for event in audit[-40:]
        ],
    }


def render_report(report: dict[str, Any], output_format: str) -> tuple[str, str]:
    if output_format == "json":
        return json.dumps(report, indent=2), "application/json"

    scan = report["scan"]
    sev = report["severity_breakdown"]

    if output_format == "html":
        sev_icons = {
            "Critical": "◆ CRITICAL",
            "High": "▲ HIGH",
            "Medium": "● MEDIUM",
            "Low": "▽ LOW",
            "Info": "○ INFO",
        }
        sev_colors = {
            "Critical": "#7f1d1d;color:#fecaca;border:1px solid #ef4444",
            "High": "#7c2d12;color:#fed7aa;border:1px solid #f97316",
            "Medium": "#78350f;color:#fde68a;border:1px solid #f59e0b",
            "Low": "#1e3a8a;color:#bfdbfe;border:1px solid #3b82f6",
            "Info": "#1e293b;color:#cbd5e1;border:1px solid #64748b",
        }
        finding_cards = "".join(
            f"""
            <article class="finding-card {'fp-card' if item['is_likely_false_positive'] else ''}">
              <div class="finding-head">
                <div>
                  <span class="check-tag">{escape(str(item['check_id']))}</span>
                  <h3>{escape(str(item['title']))}</h3>
                  <p class="meta">{escape(str(item['endpoint']))} · Module: <strong>{escape(str(item['module_display_name']))}</strong>
                  {f" · {escape(str(item['cwe_id']))}" if item.get('cwe_id') else ""}
                  {f" · {escape(str(item['owasp_category']))}" if item.get('owasp_category') else ""}</p>
                </div>
                <div class="badges">
                  <span class="badge" style="background:{sev_colors.get(item['final_severity'], sev_colors['Info'])}">{sev_icons.get(item['final_severity'], '○ INFO')}</span>
                  <span class="decision-badge">Reviewer: {escape(str(item['tester_decision']))}</span>
                </div>
              </div>
              <p>{escape(str(item['description'] or ''))}</p>
              <div class="grid-two">
                <div class="box">
                  <strong>Sanitized Evidence (Raw Module Capture)</strong>
                  <pre>{escape(str(item['evidence']))}</pre>
                </div>
                <div class="box advisory">
                  <strong>Advisory AI Triage ({escape(str(item['ai_model_name']))})</strong>
                  <p><em>Classification:</em> {escape(str(item['ai_classification']))}
                  {" · <strong>Flagged Likely False Positive</strong>" if item['is_likely_false_positive'] else ""}</p>
                  <p>{escape(str(item['ai_reasoning']))}</p>
                  <p><strong>Remediation:</strong> {escape(str(item['remediation']))}</p>
                  {f"<p><strong>Analyst Override Notes ({escape(str(item['reviewed_by'] or 'Tester'))}):</strong> {escape(str(item['tester_notes']))}</p>" if item.get('tester_notes') else ""}
                </div>
              </div>
            </article>
            """
            for item in report["findings"]
        ) or "<p>No observations recorded for this assessment session.</p>"

        asset_rows = "".join(
            f"<tr><td>{escape(str(a['hostname']))}</td><td>{escape(str(a['url']))}</td>"
            f"<td>{'LIVE (' + str(a['http_status']) + ')' if a['is_live'] else 'Passive Record'}</td>"
            f"<td>{escape(str(a['page_title'] or '—'))}</td>"
            f"<td>{escape(', '.join(a['technologies']) or '—')}</td></tr>"
            for a in report["assets"]
        ) or "<tr><td colspan='5'>No asset records captured.</td></tr>"

        audit_rows = "".join(
            f"<tr><td>{escape(str(e['timestamp']))}</td><td>{escape(str(e['actor']))} ({escape(str(e['role']))})</td>"
            f"<td><code>{escape(str(e['action']))}</code></td><td>{escape(str(e['target']))}</td>"
            f"<td><code>{escape(str(e['entry_hash']))}</code></td></tr>"
            for e in report["audit_trail"]
        )

        html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Egyxos Security Assessment Report #{scan['id']}</title>
  <style>
    body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: #090d16; color: #e2e8f0; margin: 0; padding: 32px; line-height: 1.55; }}
    .container {{ max-width: 1080px; margin: 0 auto; }}
    header {{ border-bottom: 1px solid #1e293b; padding-bottom: 20px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; flex-wrap: wrap; }}
    .eyebrow {{ text-transform: uppercase; letter-spacing: 0.16em; font-size: 11px; color: #38bdf8; font-weight: 700; }}
    h1 {{ margin: 4px 0 6px; font-size: 26px; color: #f8fafc; }}
    h2 {{ margin-top: 32px; font-size: 18px; color: #f1f5f9; border-bottom: 1px solid #1e293b; padding-bottom: 8px; }}
    h3 {{ margin: 4px 0; font-size: 16px; color: #f8fafc; }}
    .summary-box {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 18px; margin-bottom: 20px; }}
    .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }}
    .kpi {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; padding: 14px; }}
    .kpi span {{ font-size: 12px; color: #94a3b8; display: block; }}
    .kpi strong {{ font-size: 22px; color: #f8fafc; }}
    table {{ width: 100%; border-collapse: collapse; background: #0f172a; border: 1px solid #1e293b; border-radius: 10px; overflow: hidden; font-size: 13px; }}
    th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; }}
    th {{ background: #1e293b; color: #cbd5e1; font-weight: 600; }}
    .finding-card {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 12px; padding: 18px; margin-bottom: 16px; }}
    .fp-card {{ opacity: 0.85; border-style: dashed; }}
    .finding-head {{ display: flex; justify-content: space-between; gap: 16px; flex-wrap: wrap; align-items: flex-start; }}
    .meta {{ color: #94a3b8; font-size: 12px; margin: 2px 0 8px; }}
    .check-tag {{ font-family: monospace; font-size: 11px; color: #38bdf8; background: #082f49; padding: 2px 7px; border-radius: 4px; }}
    .badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }}
    .decision-badge {{ display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; background: #1e293b; color: #cbd5e1; margin-left: 6px; }}
    .grid-two {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 14px; margin-top: 12px; }}
    .box {{ background: #090d16; border: 1px solid #1e293b; border-radius: 8px; padding: 12px; font-size: 13px; }}
    .box.advisory {{ border-color: #1d4ed8; }}
    pre {{ white-space: pre-wrap; word-break: break-word; font-size: 12px; color: #cbd5e1; margin: 8px 0 0; }}
    footer {{ margin-top: 36px; font-size: 12px; color: #64748b; text-align: center; border-top: 1px solid #1e293b; padding-top: 16px; }}
    @media print {{ body {{ background: #fff; color: #0f172a; padding: 0; }} .summary-box, .kpi, .finding-card, .box, table {{ background: #fff; border-color: #cbd5e1; color: #0f172a; }} th {{ background: #f1f5f9; color: #0f172a; }} h1, h2, h3, .kpi strong, pre {{ color: #0f172a; }} }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="eyebrow">Egyxos · Scope-Governed Security Assessment Report</div>
        <h1>Assessment #{scan['id']} — {escape(str(scan['target']))}</h1>
        <div class="meta">Project: <strong>{escape(str(scan['project_name']))}</strong> · Authorization Ref: <strong>{escape(str(scan['authorisation_ref']))}</strong> · Mode: <code>{escape(str(scan['mode']))}</code></div>
      </div>
      <div class="meta">
        <div>Status: <strong>{escape(str(scan['status']))}</strong></div>
        <div>Approval: <strong>{escape(str(scan['approval_status']))}</strong></div>
        <div>Duration: <strong>{scan['total_duration_ms']} ms</strong></div>
      </div>
    </header>
    <section class="summary-box">
      <strong>Executive Summary</strong>
      <p style="margin:8px 0 0">{escape(str(report['executive_summary']))}</p>
    </section>
    <section class="kpi-grid">
      <div class="kpi"><span>◆ Critical</span><strong>{sev.get('Critical', 0)}</strong></div>
      <div class="kpi"><span>▲ High</span><strong>{sev.get('High', 0)}</strong></div>
      <div class="kpi"><span>● Medium</span><strong>{sev.get('Medium', 0)}</strong></div>
      <div class="kpi"><span>▽ Low</span><strong>{sev.get('Low', 0)}</strong></div>
      <div class="kpi"><span>Flagged Likely FP</span><strong>{len(report['flagged_false_positives'])}</strong></div>
    </section>
    <h2>1. Authorized Scope &amp; Discovered Assets</h2>
    <p class="meta">Allow Rules: <code>{escape(', '.join(scan['scope']) or 'none')}</code> · Deny Rules: <code>{escape(', '.join(scan['denied_scope']) or 'none')}</code> · Blocked Out-of-Scope Candidates: <strong>{len(scan['blocked_hosts'])}</strong></p>
    <table>
      <thead><tr><th>Hostname</th><th>Service URL</th><th>State</th><th>Title</th><th>Fingerprinted Stack</th></tr></thead>
      <tbody>{asset_rows}</tbody>
    </table>
    <h2>2. Unified Findings &amp; Advisory AI Triage</h2>
    {finding_cards}
    <h2>3. Tamper-Evident Governance Audit Trail</h2>
    <table>
      <thead><tr><th>Timestamp (UTC)</th><th>Actor</th><th>Action</th><th>Target</th><th>SHA-256 Chain Prefix</th></tr></thead>
      <tbody>{audit_rows}</tbody>
    </table>
    <footer>Generated by Egyxos Platform v2.0 · Raw evidence, advisory AI triage, and human reviewer decisions are maintained separately.</footer>
  </div>
</body>
</html>"""
        return html, "text/html"

    # Markdown Export
    lines = [
        f"# Egyxos Security Assessment Report — Session #{scan['id']}",
        "",
        f"- **Project:** {scan['project_name']} (Owner: {scan['owner']})",
        f"- **Written Authorization Reference:** `{scan['authorisation_ref']}`",
        f"- **Target:** `{scan['target']}`",
        f"- **Assessment Mode:** `{scan['mode']}` · **Status:** `{scan['status']}` · **Approval Gate:** `{scan['approval_status']}`",
        f"- **Authorized Allowlist:** `{', '.join(scan['scope']) or 'none'}`",
        f"- **Explicit Denylist:** `{', '.join(scan['denied_scope']) or 'none'}`",
        f"- **Rate Limit Policy:** `{scan['rate_limit_rps']} req/s` · **Total Elapsed:** `{scan['total_duration_ms']} ms`",
        "",
        "## Executive Summary",
        "",
        report["executive_summary"],
        "",
        "## Discovered Asset Inventory",
        "",
    ]
    if report["assets"]:
        for a in report["assets"]:
            lines.append(
                f"- **{a['hostname']}** (`{a['url']}`) — {'Live HTTP ' + str(a['http_status']) if a['is_live'] else 'Passive Record'} · Stack: {', '.join(a['technologies']) or 'N/A'}"
            )
    else:
        lines.append("- No asset records captured.")

    lines.extend(["", "## Consolidated Findings & Advisory AI Triage", ""])
    if not report["findings"]:
        lines.append("_No observations recorded._")
    for item in report["findings"]:
        fp_tag = " [FLAGGED LIKELY FALSE POSITIVE]" if item["is_likely_false_positive"] else ""
        lines.extend(
            [
                f"### [{item['final_severity'].upper()}] {item['title']} (`{item['check_id']}`){fp_tag}",
                f"- **Affected Asset / Endpoint:** `{item['endpoint']}`",
                f"- **Egyxos Module:** {item['module_display_name']} (`{item['source_module']}`)",
                f"- **Category / Mapping:** {item['category']} · {item['cwe_id'] or 'N/A'} · {item['owasp_category'] or 'N/A'}",
                f"- **Raw Severity -> AI Severity -> Final Severity:** `{item['raw_severity']}` -> `{item['ai_severity']}` -> `{item['final_severity']}`",
                f"- **Advisory AI Classification ({item['ai_model_name']}):** `{item['ai_classification']}` — {item['ai_reasoning']}",
                f"- **Human Reviewer Decision:** `{item['tester_decision']}`" + (f" ({item['tester_notes']})" if item["tester_notes"] else ""),
                f"- **Recommended Remediation:** {item['remediation']}",
                f"- **Sanitized Evidence:** `{item['evidence']}`",
                "",
            ]
        )

    lines.extend(["## Tamper-Evident Audit Trail (Recent Events)", ""])
    for ev in report["audit_trail"][-15:]:
        lines.append(f"- `{ev['timestamp']}` · **{ev['action']}** (`{ev['actor']}`) on `{ev['target']}` · Hash `{ev['entry_hash']}`")

    return "\n".join(lines), "text/markdown"


def save_report(report: dict[str, Any], scan_id: int, output_format: str, directory: str) -> Path:
    content, _ = render_report(report, output_format)
    suffix = "md" if output_format == "markdown" else output_format
    path = Path(directory) / f"egyxos-assessment-{scan_id}.{suffix}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path
