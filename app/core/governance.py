import hashlib
import re
import threading
from fnmatch import fnmatch
from ipaddress import ip_address, ip_network
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.assessment import AuditLog, utcnow

# Secrets & PII redaction patterns (NFR4 Data Minimisation)
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic|token)\s+)[^\s\"',;]+"), r"\1[REDACTED_TOKEN]"),
    (re.compile(r"(?i)((?:cookie|set-cookie)\s*[:=]\s*)[^\r\n\"'|]+"), r"\1[REDACTED_COOKIE]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|password|passwd|access[_-]?token|session[_-]?id|phpsessid)\s*[:=]\s*)[^\s\"'&;,]+"), r"\1[REDACTED_SECRET]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"\b(?:ghp|github_pat|AIza|sk-|xox[baprs]-)[A-Za-z0-9_-]{14,}\b"), "[REDACTED_API_KEY]"),
]

# Prompt-injection neutralization patterns (Section 2.6 Untrusted Input to AI Models)
PROMPT_INJECTION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"(?i)ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions"),
    re.compile(r"(?i)system\s*prompt\s*:"),
    re.compile(r"(?i)you\s+are\s+now\s+(?:in\s+)?developer\s+mode"),
    re.compile(r"(?i)disregard\s+(?:safety|scope|rules)"),
]

# Third-party banner / name stripping for unified Egyxos branding (Requirement 5)
ANSI_ESCAPE_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])")
EXTERNAL_TOOL_NAME_MAP: dict[str, str] = {
    "subfinder": "egyxos-recon-passive",
    "httpx": "egyxos-http-probe",
    "nuclei": "egyxos-vuln-scanner",
    "katana": "egyxos-web-crawler",
    "dig": "egyxos-dns-inspector",
    "whois": "egyxos-tls-inspector",
    "curl": "egyxos-header-auditor",
    "ffuf": "egyxos-path-discoverer",
    "nmap": "egyxos-port-inspector",
    "sqlmap": "egyxos-api-analyzer",
}

ACTIVE_MODULES: set[str] = {
    "egyxos-http-probe",
    "egyxos-vuln-scanner",
    "egyxos-web-crawler",
    "egyxos-header-auditor",
    "egyxos-path-discoverer",
    "egyxos-port-inspector",
    "egyxos-api-analyzer",
}

HIGH_IMPACT_MODULES: set[str] = {
    "egyxos-vuln-scanner",
    "egyxos-path-discoverer",
    "egyxos-port-inspector",
    "egyxos-api-analyzer",
}


def normalize_module_id(name: str) -> str:
    cleaned = name.strip().lower()
    return EXTERNAL_TOOL_NAME_MAP.get(cleaned, cleaned)


def normalize_module_list(modules: list[str]) -> list[str]:
    seen: list[str] = []
    for item in modules:
        norm = normalize_module_id(item)
        if norm and norm not in seen:
            seen.append(norm)
    return seen


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, cookies, tokens, and JWTs before storage or AI submission (NFR4)."""
    if not text:
        return ""
    sanitized = ANSI_ESCAPE_RE.sub("", text)
    for pattern, replacement in SECRET_PATTERNS:
        sanitized = pattern.sub(replacement, sanitized)
    return sanitized


def sanitize_for_ai_prompt(text: str, max_length: int = 2000) -> str:
    """Redact secrets and neutralize prompt-injection directives in untrusted target data (Section 2.6)."""
    redacted = redact_sensitive_text(text)
    for inj in PROMPT_INJECTION_PATTERNS:
        redacted = inj.sub("[UNTRUSTED_DIRECTIVE_NEUTRALIZED]", redacted)
    return redacted[:max_length]


def sanitize_branded_output(text: str) -> str:
    """Strip ANSI codes, promotional banners, and external utility names from user-facing output."""
    cleaned = redact_sensitive_text(text)
    lines: list[str] = []
    for line in cleaned.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        lower = stripped.lower()
        if any(banner in lower for banner in ("projectdiscovery.io", "current version", "__", "____")):
            continue
        for ext_name, egx_name in EXTERNAL_TOOL_NAME_MAP.items():
            stripped = re.sub(rf"(?i)\b{re.escape(ext_name)}\b", egx_name, stripped)
        stripped = re.sub(r"(?i)\bprojectdiscovery\b", "Egyxos Engine", stripped)
        lines.append(stripped)
    return "\n".join(lines)


def extract_host(target: str) -> str | None:
    raw = (target or "").strip()
    if not raw:
        return None
    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urlparse(candidate)
    host = parsed.hostname
    if not host:
        return None
    try:
        return str(ip_address(host))
    except ValueError:
        return host.rstrip(".").lower()


def _matches_pattern(host: str, raw_pattern: str) -> bool:
    pattern = (raw_pattern or "").strip().lower().rstrip(".")
    if not pattern:
        return False
    # If pattern includes scheme or path/port, extract its host unless it's CIDR
    if "://" in pattern or (":" in pattern and "/" not in pattern):
        extracted = extract_host(pattern)
        if extracted:
            pattern = extracted

    # Check CIDR network match
    if "/" in pattern:
        try:
            net = ip_network(pattern, strict=False)
            return ip_address(host) in net
        except ValueError:
            pass

    if host == pattern:
        return True
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith(f".{base}")
    if "*" in pattern or "?" in pattern:
        return fnmatch(host, pattern)
    # Bare domain matches exact domain and its subdomains (consistent with standard program scopes)
    try:
        ip_address(pattern)
        return host == pattern
    except ValueError:
        return host == pattern or host.endswith(f".{pattern}")


def evaluate_scope(
    target: str,
    allowed_patterns: list[str],
    denied_patterns: list[str] | None = None,
) -> tuple[bool, str]:
    """Validate target against explicit allow and deny rules. Deny always overrides allow (FR1, FR3, NFR1)."""
    host = extract_host(target)
    if not host:
        return False, "Target hostname or IP address is malformed."
    if not allowed_patterns:
        return False, "Project has no authorized allowlist rules configured."

    for deny in denied_patterns or []:
        if _matches_pattern(host, deny):
            return False, f"Host '{host}' matches explicit deny rule '{deny}'."

    for allow in allowed_patterns:
        if _matches_pattern(host, allow):
            return True, f"Host '{host}' matches authorized allow rule '{allow}'."

    return False, f"Host '{host}' is outside authorized allowlist ({', '.join(allowed_patterns)})."


_AUDIT_CHAIN_LOCK = threading.Lock()


def record_audit_event(
    db: Session,
    action: str,
    target: str = "",
    details: str = "",
    actor: str = "operator",
    role: str = "tester",
    project_id: int | None = None,
) -> AuditLog:
    """Append a tamper-evident SHA-256 hash-chained audit record (FR14, NFR2)."""
    with _AUDIT_CHAIN_LOCK:
        last_entry = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).first()
        prev_hash = last_entry.entry_hash if (last_entry and last_entry.entry_hash) else "GENESIS"
        ts = utcnow()
        safe_details = redact_sensitive_text(details)
        payload = f"{prev_hash}|{actor}|{role}|{action}|{target}|{safe_details}|{ts.isoformat()}"
        entry_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()
        record = AuditLog(
            project_id=project_id,
            actor=actor,
            role=role,
            action=action,
            target=target,
            details=safe_details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            timestamp=ts,
        )
        db.add(record)
        db.commit()
        db.refresh(record)
        return record


def verify_audit_chain(db: Session) -> dict[str, object]:
    """Verify cryptographic integrity of the entire audit log chain (NFR2)."""
    entries = list(db.scalars(select(AuditLog).order_by(AuditLog.id.asc())))
    expected_prev = "GENESIS"
    for entry in entries:
        ts_iso = entry.timestamp.isoformat() if entry.timestamp.tzinfo else f"{entry.timestamp.isoformat()}+00:00"
        # Check against stored timestamp isoformat variations (SQLite naive vs aware roundtrip)
        candidates = [
            entry.timestamp.isoformat(),
            ts_iso,
        ]
        matched = False
        for cand_ts in candidates:
            payload = f"{expected_prev}|{entry.actor}|{entry.role}|{entry.action}|{entry.target}|{entry.details}|{cand_ts}"
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
            if digest == entry.entry_hash and entry.prev_hash == expected_prev:
                matched = True
                break
        if not matched:
            return {
                "valid": False,
                "checked_entries": len(entries),
                "broken_at_id": entry.id,
                "message": f"Audit hash mismatch detected at record #{entry.id}.",
            }
        expected_prev = entry.entry_hash
    return {
        "valid": True,
        "checked_entries": len(entries),
        "head_hash": expected_prev,
        "message": "All tamper-evident audit records verified intact.",
    }


def is_target_in_scope(
    target: str,
    allowed_patterns: list[str],
    db: Session | None = None,
    actor: str = "system",
    denied_patterns: list[str] | None = None,
    project_id: int | None = None,
) -> bool:
    allowed, reason = evaluate_scope(target, allowed_patterns, denied_patterns)
    if not allowed and db is not None:
        record_audit_event(
            db,
            action="SCOPE_VIOLATION_BLOCKED",
            target=target,
            details=reason,
            actor=actor,
            role="system",
            project_id=project_id,
        )
    return allowed


def requires_approval_gate(
    selected_modules: list[str],
    scan_mode: str,
    require_active_approval: bool = True,
) -> bool:
    """Determine whether human approval is required before active execution (FR8)."""
    if not require_active_approval:
        return False
    normalized = set(normalize_module_list(selected_modules))
    if normalized & HIGH_IMPACT_MODULES:
        return True
    if scan_mode in {"active_vuln", "full_reconnaissance", "advanced_assessment"} and (normalized & ACTIVE_MODULES):
        # Note: if scan_mode is passive_recon with only http-probe (legacy backward-compat test),
        # keep immediate execution when only probe is selected in passive_recon mode, while gating
        # full_reconnaissance, active_vuln, and all high-impact modules.
        return True
    return False
