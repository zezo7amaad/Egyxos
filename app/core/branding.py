import re
import sys
import textwrap
from enum import Enum
from pathlib import Path
from typing import Any, BinaryIO, TextIO
from urllib.parse import parse_qsl, urlsplit

from app.core.config import get_settings

BRAND_ASSET_PATH = Path(__file__).resolve().parent.parent.parent / "assets" / "brand_header.txt"
PANEL_WIDTH = 73

_ANSI_RESET = "\x1b[0m"
_ANSI_BOLD_CYAN = "\x1b[1;36m"
_ANSI_CYAN = "\x1b[36m"
_ANSI_BOLD_WHITE = "\x1b[1;37m"
_ANSI_GREEN = "\x1b[32m"
_ANSI_YELLOW = "\x1b[33m"
_ANSI_RED = "\x1b[31m"
_ANSI_BOLD_RED = "\x1b[1;31m"
_ANSI_DIM = "\x1b[2m"

_HTTP_REQ_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)", re.IGNORECASE)

_banner_emitted_in_session: bool = False


class OutputMode(str, Enum):
    rich = "rich"
    plain = "plain"
    json = "json"


def _resolve_mode(mode: OutputMode | str) -> OutputMode:
    return mode if isinstance(mode, OutputMode) else OutputMode(mode)


def reset_banner_session() -> None:
    """Reset the single-emission session guard at the start of a CLI invocation."""
    global _banner_emitted_in_session
    _banner_emitted_in_session = False


def has_emitted_banner() -> bool:
    """Return whether the brand header has already been emitted in the active session."""
    return _banner_emitted_in_session


def load_exact_brand_logo() -> str:
    """Load the static ASCII/Unicode brand asset byte-for-byte as UTF-8 without any trimming or normalization."""
    raw_bytes = BRAND_ASSET_PATH.read_bytes()
    if b"\r\n" in raw_bytes:
        raw_bytes = raw_bytes.replace(b"\r\n", b"\n")
    return raw_bytes.decode("utf-8")


def get_runtime_version() -> str:
    return get_settings().app_version


def format_version_banner(version: str | None = None) -> str:
    ver = version or get_runtime_version()
    return f"▸ EGYXOS ADVANCED WEB SECURITY SCANNER v{ver}"


def style_text(text: str, ansi_code: str, mode: OutputMode | str = OutputMode.rich) -> str:
    """Apply ANSI styling only in rich mode; plain and json modes remain strictly unstyled."""
    if _resolve_mode(mode) != OutputMode.rich or not ansi_code:
        return text
    return f"{ansi_code}{text}{_ANSI_RESET}"


def severity_ansi(severity: str) -> str:
    sev = (severity or "").strip().lower()
    if sev == "critical":
        return _ANSI_BOLD_RED
    if sev == "high":
        return _ANSI_RED
    if sev == "medium":
        return _ANSI_YELLOW
    if sev == "low":
        return _ANSI_CYAN
    return _ANSI_DIM


def status_ansi(status: str) -> str:
    st = (status or "").strip().upper()
    if st in {"COMPLETED", "HEALTHY", "ALLOW", "OK", "PASS"}:
        return _ANSI_GREEN
    if st in {"RUNNING", "WARN", "WARNING", "PENDING", "SKIPPED"}:
        return _ANSI_YELLOW
    if st in {"BLOCKED", "FAILED", "ERROR", "DENY", "CRITICAL"}:
        return _ANSI_RED
    return _ANSI_CYAN


def build_session_brand_header(
    mode: OutputMode | str = OutputMode.rich,
    version: str | None = None,
) -> str:
    """
    Build the exact brand header string for rich or plain terminal/session modes.
    Returns an empty string for JSON mode (JSON mode returns structured metadata instead).
    Never trims, wraps, dedents, or alters the static logo asset.
    """
    resolved_mode = _resolve_mode(mode)
    if resolved_mode == OutputMode.json:
        return ""

    logo = load_exact_brand_logo()
    ver_line = format_version_banner(version)

    if resolved_mode == OutputMode.plain:
        return f"{logo}\n\n{ver_line}\n"

    return f"{_ANSI_BOLD_CYAN}{logo}{_ANSI_RESET}\n\n{_ANSI_BOLD_WHITE}{ver_line}{_ANSI_RESET}\n"


def build_scanner_metadata(version: str | None = None) -> dict[str, Any]:
    """Structured metadata returned in JSON mode where ASCII art must not be emitted."""
    return {
        "application": "Egyxos Advanced Web Security Scanner",
        "version": version or get_runtime_version(),
    }


def write_brand_header(
    mode: OutputMode | str = OutputMode.rich,
    stream: TextIO | None = None,
    version: str | None = None,
    *,
    once_per_session: bool = False,
) -> bool:
    """Write the brand header directly using UTF-8 without line wrapping or trimming."""
    global _banner_emitted_in_session
    if once_per_session and _banner_emitted_in_session:
        return False

    rendered = build_session_brand_header(mode=mode, version=version)
    if not rendered:
        return False

    target = stream or sys.stdout
    buf: BinaryIO | None = getattr(target, "buffer", None)
    if buf is not None:
        buf.write(rendered.encode("utf-8"))
        buf.flush()
    else:
        target.write(rendered)
        target.flush()

    if once_per_session:
        _banner_emitted_in_session = True
    return True


def _wrap_text(text: str, width: int) -> list[str]:
    cleaned = " ".join(str(text).splitlines()).strip()
    if not cleaned:
        return [""]
    return textwrap.wrap(
        cleaned,
        width=max(1, width),
        break_long_words=True,
        break_on_hyphens=False,
    )


def _box_top(left_label: str, right_label: str | None, width: int, mode: OutputMode) -> str:
    left = f"╭─ {left_label} "
    if right_label:
        right = f" {right_label} ─╮"
        dash_count = max(2, width - len(left) - len(right))
        raw = f"{left}{'─' * dash_count}{right}"
    else:
        dash_count = max(2, width - len(left) - 2)
        raw = f"{left}{'─' * dash_count}─╮"
    return style_text(raw, _ANSI_CYAN, mode)


def _box_divider(width: int, mode: OutputMode) -> str:
    return style_text(f"├{'─' * (width - 2)}┤", _ANSI_CYAN, mode)


def _box_bottom(width: int, mode: OutputMode) -> str:
    return style_text(f"╰{'─' * (width - 2)}╯", _ANSI_CYAN, mode)


def _box_line(
    visible_text: str,
    width: int,
    mode: OutputMode,
    styled_text: str | None = None,
    border_ansi: str = _ANSI_CYAN,
) -> str:
    inner_width = width - 4
    pad = max(0, inner_width - len(visible_text))
    content = styled_text if styled_text is not None else visible_text
    left_b = style_text("│ ", border_ansi, mode)
    right_b = style_text(" │", border_ansi, mode)
    return f"{left_b}{content}{' ' * pad}{right_b}"


def _append_kv_rows(
    lines: list[str],
    label: str,
    value: str,
    width: int,
    mode: OutputMode,
    *,
    label_width: int = 12,
    value_ansi: str = "",
) -> None:
    inner_width = width - 4
    val_width = max(10, inner_width - label_width)
    wrapped = _wrap_text(value, val_width)
    for idx, chunk in enumerate(wrapped):
        prefix = f"{label:<{label_width}}" if idx == 0 else " " * label_width
        visible = f"{prefix}{chunk}"
        if mode == OutputMode.rich:
            styled_prefix = style_text(prefix, _ANSI_DIM, mode)
            styled_chunk = style_text(chunk, value_ansi, mode) if value_ansi else chunk
            styled = f"{styled_prefix}{styled_chunk}"
        else:
            styled = None
        lines.append(_box_line(visible, width, mode, styled_text=styled))


def render_session_panel(
    *,
    target: str,
    resolved_url: str,
    scan_mode: str,
    modules: list[str],
    rate_limit_rps: float,
    scope: list[str],
    status: str,
    reason: str | None = None,
    mode: OutputMode | str = OutputMode.rich,
    width: int = PANEL_WIDTH,
) -> str:
    """Render the scan session overview panel using only verified session parameters."""
    resolved_mode = _resolve_mode(mode)
    if resolved_mode == OutputMode.json:
        return ""

    lines: list[str] = [_box_top("SCAN SESSION", None, width, resolved_mode)]
    _append_kv_rows(lines, "Target", target, width, resolved_mode, value_ansi=_ANSI_BOLD_WHITE)
    if resolved_url and resolved_url != target:
        _append_kv_rows(lines, "Endpoint", resolved_url, width, resolved_mode)
    _append_kv_rows(lines, "Scan Mode", scan_mode, width, resolved_mode)
    _append_kv_rows(lines, "Rate Limit", f"{rate_limit_rps:g} req/s", width, resolved_mode)
    _append_kv_rows(lines, "Scope", ", ".join(scope) if scope else "none", width, resolved_mode)
    _append_kv_rows(lines, "Modules", ", ".join(modules) if modules else "none", width, resolved_mode)
    _append_kv_rows(lines, "Status", status, width, resolved_mode, value_ansi=status_ansi(status))
    if reason:
        _append_kv_rows(lines, "Detail", reason, width, resolved_mode, value_ansi=_ANSI_RED if status.upper() == "BLOCKED" else "")
    lines.append(_box_bottom(width, resolved_mode))
    return "\n".join(lines)


def render_module_status(
    *,
    index: int,
    total: int,
    module_name: str,
    module_id: str,
    summary: str,
    duration_ms: int,
    status: str = "completed",
    details: list[str] | None = None,
    mode: OutputMode | str = OutputMode.rich,
) -> str:
    """Render a single module execution status line and optional real telemetry sub-lines."""
    resolved_mode = _resolve_mode(mode)
    if resolved_mode == OutputMode.json:
        return ""

    ok = status.lower() == "completed"
    mark = "✓" if ok else "!"
    mark_styled = style_text(mark, _ANSI_GREEN if ok else _ANSI_RED, resolved_mode)
    idx_tag = style_text(f"[{index}/{total}]", _ANSI_CYAN, resolved_mode)
    name_str = style_text(module_name, _ANSI_BOLD_WHITE, resolved_mode)
    id_str = style_text(f"({module_id})", _ANSI_DIM, resolved_mode)
    time_str = style_text(f"{duration_ms} ms", _ANSI_DIM, resolved_mode)

    lines = [f"  {idx_tag} {mark_styled} {name_str} {id_str} — {summary} ({time_str})"]
    for detail in details or []:
        if detail.strip():
            lines.append(f"      {style_text('↳', _ANSI_DIM, resolved_mode)} {detail}")
    return "\n".join(lines)


def _extract_request_and_param(finding: dict[str, Any]) -> tuple[str, str]:
    raw_evidence = str(finding.get("raw_evidence") or "").strip()
    endpoint = str(finding.get("endpoint") or "").strip()

    req_display = ""
    req_url = endpoint
    match = _HTTP_REQ_RE.match(raw_evidence)
    if match:
        method = match.group(1).upper()
        matched_url = match.group(2).rstrip(".,;|")
        req_display = f"{method} {matched_url}"
        req_url = matched_url
    elif endpoint:
        req_display = endpoint

    explicit_param = str(finding.get("parameter") or "").strip()
    if explicit_param:
        return req_display, explicit_param

    if req_url and "?" in req_url:
        try:
            query = urlsplit(req_url).query
            names: list[str] = []
            for key, _ in parse_qsl(query, keep_blank_values=True):
                if key and key not in names:
                    names.append(key)
            if names:
                return req_display, ", ".join(names)
        except ValueError:
            pass

    return req_display, ""


def render_finding_panel(
    finding: dict[str, Any],
    mode: OutputMode | str = OutputMode.rich,
    width: int = PANEL_WIDTH,
) -> str:
    """
    Render a normalized security finding panel with dynamically populated fields.
    Long URLs, titles, and evidence strings wrap cleanly inside the box borders.
    """
    resolved_mode = _resolve_mode(mode)
    if resolved_mode == OutputMode.json:
        return ""

    confidence_raw = str(finding.get("confidence") or "").strip()
    right_hdr = f"CONFIDENCE - {confidence_raw.upper()}" if confidence_raw else None

    sev_raw = str(
        finding.get("final_severity")
        or finding.get("ai_severity")
        or finding.get("raw_severity")
        or "Info"
    ).strip()
    sev_upper = sev_raw.upper()
    title = str(finding.get("title") or "Security Observation").strip()
    if finding.get("is_likely_false_positive"):
        title = f"{title} [LIKELY FP]"

    lines: list[str] = [_box_top("SECURITY FINDING", right_hdr, width, resolved_mode)]

    # Header row: │ • {SEVERITY}    {FINDING_TITLE} │
    inner_width = width - 4
    sev_prefix = f"• {sev_upper:<8}  "
    title_width = max(12, inner_width - len(sev_prefix))
    wrapped_title = _wrap_text(title, title_width)
    sev_color = severity_ansi(sev_raw)

    for idx, chunk in enumerate(wrapped_title):
        prefix = sev_prefix if idx == 0 else " " * len(sev_prefix)
        visible = f"{prefix}{chunk}"
        if resolved_mode == OutputMode.rich:
            styled_prefix = style_text(prefix, sev_color, resolved_mode) if idx == 0 else prefix
            styled_title = style_text(chunk, _ANSI_BOLD_WHITE, resolved_mode)
            styled = f"{styled_prefix}{styled_title}"
        else:
            styled = None
        lines.append(_box_line(visible, width, resolved_mode, styled_text=styled))

    lines.append(_box_divider(width, resolved_mode))

    category = str(finding.get("category") or "").strip()
    cwe_id = str(finding.get("cwe_id") or "").strip()
    class_display = f"{category} ({cwe_id})" if (category and cwe_id) else (category or cwe_id)
    if class_display:
        _append_kv_rows(lines, "Class", class_display, width, resolved_mode)

    req_display, param_display = _extract_request_and_param(finding)
    if req_display:
        _append_kv_rows(lines, "Request", req_display, width, resolved_mode)

    evidence = str(finding.get("raw_evidence") or "").strip()
    if evidence:
        _append_kv_rows(lines, "Evidence", evidence, width, resolved_mode)

    if param_display:
        _append_kv_rows(lines, "Parameter", param_display, width, resolved_mode)

    lines.append(_box_bottom(width, resolved_mode))
    return "\n".join(lines)


def render_completion_summary(
    *,
    status: str,
    duration_ms: int,
    total_observations: int,
    actionable_findings: list[dict[str, Any]],
    flagged_fps: list[dict[str, Any]],
    inventory_count: int,
    mode: OutputMode | str = OutputMode.rich,
    width: int = PANEL_WIDTH,
) -> str:
    """Render the scan completion summary panel using verified session totals."""
    resolved_mode = _resolve_mode(mode)
    if resolved_mode == OutputMode.json:
        return ""

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for item in actionable_findings:
        sev = str(
            item.get("final_severity")
            or item.get("ai_severity")
            or item.get("raw_severity")
            or "Info"
        ).strip().title()
        if sev in counts:
            counts[sev] += 1
        else:
            counts["Info"] += 1

    breakdown = (
        f"Critical: {counts['Critical']} | High: {counts['High']} | "
        f"Medium: {counts['Medium']} | Low: {counts['Low']} | Info: {counts['Info']}"
    )
    obs_summary = (
        f"{total_observations} total | {len(actionable_findings)} actionable | "
        f"{inventory_count} inventory | {len(flagged_fps)} likely FP"
    )

    lines: list[str] = [_box_top("SCAN SUMMARY", None, width, resolved_mode)]
    _append_kv_rows(lines, "Status", status, width, resolved_mode, label_width=14, value_ansi=status_ansi(status))
    _append_kv_rows(lines, "Duration", f"{duration_ms} ms", width, resolved_mode, label_width=14)
    _append_kv_rows(lines, "Observations", obs_summary, width, resolved_mode, label_width=14)
    _append_kv_rows(lines, "Severity", breakdown, width, resolved_mode, label_width=14)
    lines.append(_box_bottom(width, resolved_mode))
    return "\n".join(lines)


def render_inventory_panel(
    items: list[dict[str, Any]],
    mode: OutputMode | str = OutputMode.rich,
    width: int = PANEL_WIDTH,
) -> str:
    """Render informational surface inventory items (subdomains, DNS, live hosts, open ports)."""
    resolved_mode = _resolve_mode(mode)
    if resolved_mode == OutputMode.json or not items:
        return ""

    inner_width = width - 4
    lines: list[str] = [_box_top("SURFACE INVENTORY", f"{len(items)} ITEM(S)", width, resolved_mode)]
    for idx, item in enumerate(items):
        if idx > 0:
            lines.append(_box_divider(width, resolved_mode))
        check_id = str(item.get("check_id") or "EGX-INV").strip()
        title = str(item.get("title") or "Inventory Observation").strip()
        prefix = f"• [{check_id}] "
        title_width = max(12, inner_width - len(prefix))
        wrapped_title = _wrap_text(title, title_width)
        for t_idx, chunk in enumerate(wrapped_title):
            p = prefix if t_idx == 0 else " " * len(prefix)
            visible = f"{p}{chunk}"
            if resolved_mode == OutputMode.rich:
                styled = f"{style_text(p, _ANSI_CYAN, resolved_mode)}{style_text(chunk, _ANSI_BOLD_WHITE, resolved_mode)}"
            else:
                styled = None
            lines.append(_box_line(visible, width, resolved_mode, styled_text=styled))

        evidence = str(item.get("raw_evidence") or "").strip()
        if evidence:
            _append_kv_rows(lines, "Evidence", evidence, width, resolved_mode)

    lines.append(_box_bottom(width, resolved_mode))
    return "\n".join(lines)
