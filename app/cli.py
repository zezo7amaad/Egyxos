import argparse
import json
import os
import sys
import time
from typing import Any

import uvicorn

from app.core.branding import (
    OutputMode,
    build_scanner_metadata,
    render_completion_summary,
    render_finding_panel,
    render_inventory_panel,
    render_module_status,
    render_session_panel,
    reset_banner_session,
    status_ansi,
    style_text,
    write_brand_header,
)
from app.core.database import SessionLocal, init_db
from app.core.governance import ACTIVE_MODULES, evaluate_scope, extract_host, normalize_module_list
from app.services.ai_analyzer import analyze_finding
from app.services.catalog import get_module_catalog, get_playbooks
from app.services.diagnostics import run_platform_diagnostics
from app.services.evaluator import run_benchmark_evaluation
from app.services.orchestrator import (
    RateLimitedHTTPTransport,
    configure_provider_key,
    deduplicate_findings,
    resolve_target_url,
    run_passive_discovery,
    run_single_module,
)

_SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _resolve_output_mode(requested: str) -> OutputMode:
    if requested == "json":
        return OutputMode.json
    if requested == "plain" or os.environ.get("NO_COLOR"):
        return OutputMode.plain
    return OutputMode.rich


def _write_utf8(text: str) -> None:
    buf = getattr(sys.stdout, "buffer", None)
    if buf is not None:
        buf.write((text + "\n").encode("utf-8"))
        buf.flush()
    else:
        print(text)


def _extract_module_details(mod_id: str, res: dict[str, Any]) -> list[str]:
    details: list[str] = []
    if mod_id == "egyxos-recon-passive":
        approved = res.get("approved_hosts") or []
        if approved:
            details.append(f"In-scope host(s): {', '.join(approved)}")
        blocked = res.get("blocked_hosts") or []
        if blocked:
            details.append(f"Scope-blocked out-of-scope candidate(s): {', '.join(blocked)}")
    elif mod_id == "egyxos-http-probe":
        for asset in (res.get("assets") or [])[:8]:
            host_lbl = asset.get("hostname") or ""
            techs = ", ".join(asset.get("technologies") or [])
            status_code = asset.get("http_status")
            if status_code is not None:
                prefix = f"{host_lbl}: " if len(res.get("assets") or []) > 1 and host_lbl else ""
                details.append(f"{prefix}HTTP {status_code} | Technologies: {techs or 'HTTP Web Service'}")
    elif mod_id in {"egyxos-web-crawler", "egyxos-header-auditor"}:
        for item in res.get("findings") or []:
            if item.get("title"):
                details.append(str(item["title"]))
    elif mod_id in {"egyxos-dns-inspector", "egyxos-port-inspector", "egyxos-tls-inspector"}:
        for item in res.get("findings") or []:
            if item.get("raw_evidence"):
                details.append(str(item["raw_evidence"]))
    return details


def _run_interactive_scan(args: argparse.Namespace, out_mode: OutputMode) -> int:
    allowed = [s.strip() for s in args.scope.split(",") if s.strip()]
    resolved_target = resolve_target_url(args.target)
    mod_source = getattr(args, "preset_modules", None) or getattr(args, "modules", "")
    raw_modules = [m.strip() for m in str(mod_source).split(",") if m.strip()]
    modules = normalize_module_list(raw_modules) or ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner"]
    if getattr(args, "allow", False):
        target_host = extract_host(resolved_target) or extract_host(args.target)
        if target_host:
            if target_host not in allowed:
                allowed.append(target_host)
            if "egyxos-recon-passive" in modules and target_host.startswith("www.") and target_host.count(".") >= 2:
                apex = target_host[4:]
                if apex not in allowed:
                    allowed.append(apex)
    in_scope, reason = evaluate_scope(resolved_target, allowed)
    scan_mode = "Active Assessment" if any(m in ACTIVE_MODULES for m in modules) else "Passive Reconnaissance"

    if not in_scope:
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({
                "scanner": build_scanner_metadata(),
                "status": "BLOCKED",
                "target": args.target,
                "reason": reason,
            }, indent=2))
        else:
            write_brand_header(mode=out_mode, once_per_session=True)
            _write_utf8("")
            _write_utf8(
                render_session_panel(
                    target=args.target,
                    resolved_url=resolved_target,
                    scan_mode=scan_mode,
                    modules=modules,
                    rate_limit_rps=args.rate_limit,
                    scope=allowed,
                    status="BLOCKED",
                    reason=f"{reason} (pass -a / --allow to authorize this target)",
                    mode=out_mode,
                )
            )
        return 1

    # Execution flow: START SCAN -> LOAD EXACT LOGO -> PRINT LOGO -> PRINT VERSION -> START SCAN SESSION UI
    if out_mode != OutputMode.json:
        write_brand_header(mode=out_mode, once_per_session=True)
        _write_utf8("")
        _write_utf8(
            render_session_panel(
                target=args.target,
                resolved_url=resolved_target,
                scan_mode=scan_mode,
                modules=modules,
                rate_limit_rps=args.rate_limit,
                scope=allowed,
                status="RUNNING",
                mode=out_mode,
            )
        )
        _write_utf8("")

    started_at = time.perf_counter()
    all_raw_findings: list[dict[str, Any]] = []
    module_timings: list[dict[str, Any]] = []
    chained_hosts: list[str] = []
    transport = RateLimitedHTTPTransport(rate_limit_rps=args.rate_limit)

    try:
        total_mods = len(modules)
        for idx, mod in enumerate(modules, start=1):
            if mod == "egyxos-recon-passive":
                res = run_passive_discovery(resolved_target, allowed, [])
                chained_hosts = [
                    a["hostname"] for a in (res.get("assets") or [])
                    if a.get("in_scope") and a.get("ip_address")
                ]
            else:
                res = run_single_module(mod, resolved_target, transport, discovered_hosts=chained_hosts)

            all_raw_findings.extend(res.get("findings") or [])
            timing = res.get("timing") or {
                "module_id": mod,
                "module_name": mod,
                "status": "completed",
                "duration_ms": 1,
                "summary": "completed",
            }
            module_timings.append(timing)

            if out_mode != OutputMode.json:
                _write_utf8(
                    render_module_status(
                        index=idx,
                        total=total_mods,
                        module_name=str(timing.get("module_name", mod)),
                        module_id=str(timing.get("module_id", mod)),
                        summary=str(timing.get("summary", "completed")),
                        duration_ms=int(timing.get("duration_ms", 1)),
                        status=str(timing.get("status", "completed")),
                        details=_extract_module_details(mod, res),
                        mode=out_mode,
                    )
                )
    finally:
        transport.close()

    total_duration_ms = max(1, int((time.perf_counter() - started_at) * 1000))
    deduped = deduplicate_findings(all_raw_findings)
    triaged: list[dict[str, Any]] = [{**f, **analyze_finding(f)} for f in deduped]

    actionable = sorted(
        [
            f for f in triaged
            if not f.get("is_likely_false_positive") and f.get("ai_classification") != "informational_asset"
        ],
        key=lambda item: _SEVERITY_ORDER.get(
            str(item.get("final_severity") or item.get("ai_severity") or item.get("raw_severity") or "Info").title(),
            9,
        ),
    )
    flagged_fp = [f for f in triaged if f.get("is_likely_false_positive")]
    inventory = [
        f for f in triaged
        if not f.get("is_likely_false_positive") and f.get("ai_classification") == "informational_asset"
    ]

    if out_mode == OutputMode.json:
        _write_utf8(json.dumps({
            "scanner": build_scanner_metadata(),
            "session": {
                "target": args.target,
                "resolved_url": resolved_target,
                "scan_mode": scan_mode,
                "rate_limit_rps": args.rate_limit,
                "scope": allowed,
                "modules": modules,
                "duration_ms": total_duration_ms,
                "status": "COMPLETED",
            },
            "statistics": {
                "total_observations": len(triaged),
                "actionable_findings": len(actionable),
                "inventory_observations": len(inventory),
                "flagged_false_positives": len(flagged_fp),
            },
            "modules": module_timings,
            "findings": triaged,
        }, indent=2))
        return 0

    _write_utf8("")
    if inventory:
        _write_utf8(render_inventory_panel(inventory, mode=out_mode))
        _write_utf8("")
    for item in actionable:
        _write_utf8(render_finding_panel(item, mode=out_mode))
        _write_utf8("")

    if flagged_fp:
        fp_header = style_text(
            f"  Advisory Noise Filter: {len(flagged_fp)} likely false-positive / informational item(s) flagged:",
            "\x1b[33m",
            out_mode,
        )
        _write_utf8(fp_header)
        for fp_item in flagged_fp:
            _write_utf8(f"    • [{fp_item.get('check_id', 'EGX-INFO')}] {fp_item.get('title', 'Observation')} [LIKELY FP]")
        _write_utf8("")

    _write_utf8(
        render_completion_summary(
            status="COMPLETED",
            duration_ms=total_duration_ms,
            total_observations=len(triaged),
            actionable_findings=actionable,
            flagged_fps=flagged_fp,
            inventory_count=len(inventory),
            mode=out_mode,
        )
    )
    return 0


def _add_common_scan_args(sp: argparse.ArgumentParser) -> None:
    sp.add_argument("target", help="Authorized target domain, URL, or lab profile (e.g., dvwa)")
    sp.add_argument(
        "-s",
        "--scope",
        default="local.egyxos.lab,*.local.egyxos.lab,localhost,127.0.0.1",
        help="Comma-separated allowlist",
    )
    sp.add_argument(
        "-a",
        "--allow",
        action="store_true",
        help="Authorize the target domain/IP outside the default lab scope for this session",
    )
    sp.add_argument("-r", "--rate-limit", type=float, default=10.0, help="Per-target requests per second")
    sp.add_argument("-o", "--output", choices=["rich", "plain", "json"], default=None, dest="sub_output")


def main(argv: list[str] | None = None) -> int:
    reset_banner_session()
    parser = argparse.ArgumentParser(prog="egx", description="Egyxos Security Assessment Platform CLI")
    parser.add_argument(
        "-o",
        "--output",
        choices=["rich", "plain", "json"],
        default="rich",
        help="Output rendering mode (rich, plain, or json)",
    )
    sub = parser.add_subparsers(dest="command")

    serve_p = sub.add_parser("serve", help="Start the Egyxos FastAPI platform and web dashboard")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8000)
    serve_p.add_argument("--reload", action="store_true")

    scan_p = sub.add_parser("scan", aliases=["all"], help="Run an interactive scope-controlled scan session")
    _add_common_scan_args(scan_p)
    scan_p.add_argument(
        "-m",
        "--modules",
        default="egyxos-recon-passive,egyxos-http-probe,egyxos-vuln-scanner",
        help="Comma-separated modules",
    )

    _standalone_presets: tuple[tuple[str, list[str], str, str], ...] = (
        (
            "sub",
            ["s", "subdomains"],
            "egyxos-recon-passive,egyxos-dns-inspector",
            "Passive subdomain enumeration and DNS ownership checks",
        ),
        (
            "recon",
            ["r", "full-recon"],
            "egyxos-recon-passive,egyxos-dns-inspector,egyxos-http-probe,egyxos-port-inspector,egyxos-tls-inspector,egyxos-header-auditor,egyxos-web-crawler",
            "Complete multi-stage reconnaissance pipeline (subdomains, DNS, live HTTP, ports, TLS, headers, crawl)",
        ),
        (
            "vuln",
            ["v", "vuln-scan"],
            "egyxos-vuln-scanner",
            "Vulnerability signature, exposure, and injection checks",
        ),
        (
            "http",
            ["h", "http-audit", "headers"],
            "egyxos-http-probe,egyxos-header-auditor,egyxos-tls-inspector",
            "HTTP service fingerprint, security header/cookie policy, and TLS audit",
        ),
        (
            "port",
            ["p", "ports", "port-scan"],
            "egyxos-port-inspector",
            "TCP service port inspection across 25 standard web and infrastructure ports",
        ),
    )
    standalone_commands: set[str] = {"scan", "all"}
    for cmd_name, cmd_aliases, preset_mods, cmd_help in _standalone_presets:
        standalone_commands.add(cmd_name)
        standalone_commands.update(cmd_aliases)
        sp_scan = sub.add_parser(cmd_name, aliases=cmd_aliases, help=cmd_help)
        _add_common_scan_args(sp_scan)
        sp_scan.set_defaults(preset_modules=preset_mods)

    for sub_name, help_txt in (
        ("doctor", "Run platform diagnostics and governance integrity checks"),
        ("modules", "List Core Academic and Advanced Integrated Egyxos modules"),
        ("playbooks", "List Advisory Security Playbooks"),
        ("benchmark", "Run quantitative DVWA & OWASP Juice Shop accuracy benchmark"),
    ):
        sp = sub.add_parser(sub_name, help=help_txt)
        sp.add_argument("-o", "--output", choices=["rich", "plain", "json"], default=None, dest="sub_output")

    key_p = sub.add_parser(
        "set-key",
        aliases=["key"],
        help="Store an API provider key locally (.env & provider-config.yaml) for enhanced recon",
    )
    key_p.add_argument("provider", choices=["shodan"], help="Provider name (shodan)")
    key_p.add_argument("api_key", help="API key value (stored locally, never committed)")
    key_p.add_argument("-o", "--output", choices=["rich", "plain", "json"], default=None, dest="sub_output")

    args = parser.parse_args(argv)
    raw_mode = getattr(args, "sub_output", None) or args.output
    out_mode = _resolve_output_mode(raw_mode)

    if args.command == "serve":
        if out_mode != OutputMode.json:
            write_brand_header(mode=out_mode, once_per_session=True)
        uvicorn.run("app.main:app", host=args.host, port=args.port, reload=args.reload)
        return 0

    if args.command in {"set-key", "key"}:
        try:
            res = configure_provider_key(args.provider, args.api_key)
        except ValueError as exc:
            if out_mode == OutputMode.json:
                _write_utf8(json.dumps({"scanner": build_scanner_metadata(), "status": "ERROR", "error": str(exc)}, indent=2))
            else:
                _write_utf8(style_text(f"Error: {exc}", "\x1b[31m", out_mode))
            return 1
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), "status": "CONFIGURED", **res}, indent=2))
        else:
            write_brand_header(mode=out_mode, once_per_session=True)
            _write_utf8("")
            mark = style_text("✓", "\x1b[32m", out_mode)
            _write_utf8(f"  [{mark}] Configured {res['provider']} API key ({res['masked_key']})")
            _write_utf8(f"      ↳ Local env : {res['env_path']}")
            _write_utf8(f"      ↳ Subfinder : {res['subfinder_config_path']}")
        return 0

    if args.command in standalone_commands:
        return _run_interactive_scan(args, out_mode)

    init_db()

    if args.command == "doctor":
        with SessionLocal() as db:
            res = run_platform_diagnostics(db)
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), **res}, indent=2))
        else:
            write_brand_header(mode=out_mode, once_per_session=True)
            _write_utf8("")
            for chk in res["checks"]:
                mark = style_text("✓", "\x1b[32m", out_mode) if chk["ok"] else style_text("!", "\x1b[31m", out_mode)
                _write_utf8(f"  [{mark}] {chk['name']} ({chk['category']}): {chk['details']}")
            overall = style_text(res["status"], status_ansi(res["status"]), out_mode)
            _write_utf8(f"\nOverall Status: {overall} ({res['passed_count']}/{res['total_count']} passed)")
        return 0 if res["status"] == "HEALTHY" else 1

    if args.command == "modules":
        mods = get_module_catalog()
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), "modules": mods}, indent=2))
        else:
            write_brand_header(mode=out_mode, once_per_session=True)
            _write_utf8("")
            for m in mods:
                gate = "Approval-Gated" if m["requires_approval"] else "Passive/Safe"
                layer_tag = style_text(f"[{m['layer'].upper():8}]", "\x1b[36m", out_mode)
                _write_utf8(f"  {layer_tag} {m['id']:24} :: {m['name']} ({gate})")
        return 0

    if args.command == "playbooks":
        pbs = get_playbooks()
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), "playbooks": pbs}, indent=2))
        else:
            write_brand_header(mode=out_mode, once_per_session=True)
            _write_utf8("")
            for p in pbs:
                _write_utf8(f"  {p['id']:28} :: {p['name']} [{p['permission']}]")
        return 0

    if args.command == "benchmark":
        with SessionLocal() as db:
            res = run_benchmark_evaluation(db)
        payload = {
            "scanner": build_scanner_metadata(),
            "total_duration_ms": res["total_duration_ms"],
            "scope_enforcement": res["scope_enforcement"]["block_rate_pct"],
            "aggregate_raw": res["aggregate_raw"],
            "aggregate_ai_triaged": res["aggregate_ai_triaged"],
        }
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps(payload, indent=2))
        else:
            write_brand_header(mode=out_mode, once_per_session=True)
            _write_utf8("\n" + json.dumps(payload, indent=2))
        return 0

    if out_mode == OutputMode.json:
        _write_utf8(json.dumps({"scanner": build_scanner_metadata()}, indent=2))
    else:
        write_brand_header(mode=out_mode, once_per_session=True)
        _write_utf8("")
        parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
