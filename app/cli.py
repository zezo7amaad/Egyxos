import argparse
import json
import os
import sys
from typing import Any

import uvicorn

from app.core.branding import OutputMode, build_scanner_metadata, write_brand_header
from app.core.database import SessionLocal, init_db
from app.core.governance import evaluate_scope
from app.services.ai_analyzer import analyze_finding
from app.services.catalog import get_module_catalog, get_playbooks
from app.services.diagnostics import run_platform_diagnostics
from app.services.evaluator import run_benchmark_evaluation
from app.services.orchestrator import execute_pipeline, resolve_target_url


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


def _run_interactive_scan(args: argparse.Namespace, out_mode: OutputMode) -> int:
    allowed = [s.strip() for s in args.scope.split(",") if s.strip()]
    resolved_target = resolve_target_url(args.target)
    in_scope, reason = evaluate_scope(resolved_target, allowed)
    modules = [m.strip() for m in args.modules.split(",") if m.strip()]

    if not in_scope:
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({
                "scanner": build_scanner_metadata(),
                "status": "BLOCKED",
                "target": args.target,
                "reason": reason,
            }, indent=2))
        else:
            write_brand_header(mode=out_mode)
            _write_utf8(f"\n  Target  : {args.target}\n  Status  : BLOCKED ({reason})")
        return 1

    # Execution flow: START SCAN -> LOAD EXACT LOGO -> PRINT LOGO -> PRINT VERSION -> START SCAN SESSION UI
    if out_mode != OutputMode.json:
        write_brand_header(mode=out_mode)
        _write_utf8(
            f"\n  Target  : {args.target}"
            f"\n  Scope   : {', '.join(allowed)}"
            f"\n  Modules : {', '.join(modules)}"
            f"\n  Status  : RUNNING"
            f"\n  ──────────────────────────────────────────────────────────────"
        )

    raw_findings = execute_pipeline(
        args.target,
        modules,
        allowed_patterns=allowed,
        rate_limit_rps=args.rate_limit,
    )
    triaged: list[dict[str, Any]] = [{**f, **analyze_finding(f)} for f in raw_findings]
    actionable = [
        f for f in triaged
        if not f.get("is_likely_false_positive") and f.get("ai_classification") != "informational_asset"
    ]
    flagged_fp = [f for f in triaged if f.get("is_likely_false_positive")]

    if out_mode == OutputMode.json:
        _write_utf8(json.dumps({
            "scanner": build_scanner_metadata(),
            "session": {
                "target": args.target,
                "resolved_url": resolved_target,
                "scope": allowed,
                "modules": modules,
                "status": "COMPLETED",
            },
            "statistics": {
                "total_observations": len(triaged),
                "actionable_findings": len(actionable),
                "flagged_false_positives": len(flagged_fp),
            },
            "findings": triaged,
        }, indent=2))
        return 0

    for item in triaged:
        sev = item.get("ai_severity", item.get("raw_severity", "Info"))
        fp_note = " [LIKELY FP]" if item.get("is_likely_false_positive") else ""
        _write_utf8(f"  [{sev.upper():8}] {item['check_id']:16} {item['title']}{fp_note}")

    _write_utf8(
        f"  ──────────────────────────────────────────────────────────────"
        f"\n  Summary : {len(triaged)} observation(s) | {len(actionable)} actionable | {len(flagged_fp)} flagged FP"
        f"\n  Status  : COMPLETED"
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="egyxos", description="Egyxos Security Assessment Platform CLI")
    parser.add_argument(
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

    scan_p = sub.add_parser("scan", help="Run an interactive scope-controlled scan session")
    scan_p.add_argument("target", help="Authorized target URL or lab profile (e.g., dvwa, juice-shop)")
    scan_p.add_argument("--scope", default="local.egyxos.lab,*.local.egyxos.lab,localhost,127.0.0.1", help="Comma-separated allowlist")
    scan_p.add_argument("--modules", default="egyxos-recon-passive,egyxos-http-probe,egyxos-vuln-scanner", help="Comma-separated modules")
    scan_p.add_argument("--rate-limit", type=float, default=10.0, help="Per-target requests per second")
    scan_p.add_argument("--output", choices=["rich", "plain", "json"], default=None, dest="sub_output")

    for sub_name, help_txt in (
        ("doctor", "Run platform diagnostics and governance integrity checks"),
        ("modules", "List Core Academic and Advanced Integrated Egyxos modules"),
        ("playbooks", "List Advisory Security Playbooks"),
        ("benchmark", "Run quantitative DVWA & OWASP Juice Shop accuracy benchmark"),
    ):
        sp = sub.add_parser(sub_name, help=help_txt)
        sp.add_argument("--output", choices=["rich", "plain", "json"], default=None, dest="sub_output")

    args = parser.parse_args(argv)
    raw_mode = getattr(args, "sub_output", None) or args.output
    out_mode = _resolve_output_mode(raw_mode)

    if args.command == "serve":
        if out_mode != OutputMode.json:
            write_brand_header(mode=out_mode)
        uvicorn.run("app.main:app", host=args.host, port=args.port, reload=args.reload)
        return 0

    if args.command == "scan":
        return _run_interactive_scan(args, out_mode)

    init_db()

    if args.command == "doctor":
        with SessionLocal() as db:
            res = run_platform_diagnostics(db)
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), **res}, indent=2))
        else:
            write_brand_header(mode=out_mode)
            _write_utf8("")
            for chk in res["checks"]:
                mark = "✓" if chk["ok"] else "!"
                _write_utf8(f"  [{mark}] {chk['name']} ({chk['category']}): {chk['details']}")
            _write_utf8(f"\nOverall Status: {res['status']} ({res['passed_count']}/{res['total_count']} passed)")
        return 0 if res["status"] == "HEALTHY" else 1

    if args.command == "modules":
        mods = get_module_catalog()
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), "modules": mods}, indent=2))
        else:
            write_brand_header(mode=out_mode)
            _write_utf8("")
            for m in mods:
                gate = "Approval-Gated" if m["requires_approval"] else "Passive/Safe"
                _write_utf8(f"  [{m['layer'].upper():8}] {m['id']:24} :: {m['name']} ({gate})")
        return 0

    if args.command == "playbooks":
        pbs = get_playbooks()
        if out_mode == OutputMode.json:
            _write_utf8(json.dumps({"scanner": build_scanner_metadata(), "playbooks": pbs}, indent=2))
        else:
            write_brand_header(mode=out_mode)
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
            write_brand_header(mode=out_mode)
            _write_utf8("\n" + json.dumps(payload, indent=2))
        return 0

    if out_mode == OutputMode.json:
        _write_utf8(json.dumps({"scanner": build_scanner_metadata()}, indent=2))
    else:
        write_brand_header(mode=out_mode)
        _write_utf8("")
        parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
