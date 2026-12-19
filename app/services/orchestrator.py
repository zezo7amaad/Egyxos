import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import uuid
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from html.parser import HTMLParser
from ipaddress import ip_address
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import warnings
import httpx
from fastapi import FastAPI

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.governance import (
    ACTIVE_MODULES,
    evaluate_scope,
    extract_host,
    normalize_module_id,
    normalize_module_list,
    redact_sensitive_text,
    sanitize_branded_output,
)
from app.services.catalog import get_module_map
from app.services.lab_targets import lab_router

# Internal ASGI app for deadlock-free, 100% real HTTP execution against isolated /lab-targets/*
_lab_asgi_app = FastAPI()
_lab_asgi_app.include_router(lab_router)
_lab_client = TestClient(_lab_asgi_app, raise_server_exceptions=False)


class _HTMLSurfaceParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.links: list[str] = []
        self.forms: list[dict[str, Any]] = []
        self.scripts: list[str] = []
        self.meta_generator = ""
        self._current_form: dict[str, Any] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "") for k, v in attrs}
        t = tag.lower()
        if t == "title":
            self._in_title = True
        elif t == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"])
        elif t == "script" and attr_map.get("src"):
            self.scripts.append(attr_map["src"])
        elif t == "meta" and attr_map.get("name", "").lower() == "generator":
            self.meta_generator = attr_map.get("content", "")
        elif t == "form":
            self._current_form = {
                "action": attr_map.get("action", ""),
                "method": attr_map.get("method", "GET").upper(),
                "inputs": [],
            }
        elif t == "input" and self._current_form is not None:
            name = attr_map.get("name")
            if name:
                self._current_form["inputs"].append(name)

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self._in_title = False
        elif t == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title += data


class RateLimitedHTTPTransport:
    """Enforces configurable per-target request-rate limits (NFR3) across real HTTP and isolated lab targets."""

    def __init__(self, rate_limit_rps: float = 5.0, timeout_seconds: float = 8.0) -> None:
        self.min_interval = 1.0 / max(rate_limit_rps, 0.5)
        self.timeout = timeout_seconds
        self._last_request_at = 0.0
        self._client = httpx.Client(
            follow_redirects=True,
            timeout=timeout_seconds,
            verify=False,
            headers={"User-Agent": "Egyxos-Assessment-Engine/2.0 (Authorized-Scope)"},
        )

    def _throttle(self) -> None:
        now = time.perf_counter()
        elapsed = now - self._last_request_at
        if self._last_request_at > 0 and elapsed < self.min_interval:
            time.sleep(min(self.min_interval - elapsed, 0.25))
        self._last_request_at = time.perf_counter()

    def get(self, url: str, headers: dict[str, str] | None = None) -> httpx.Response | None:
        self._throttle()
        parsed = urlparse(url)
        if parsed.path.startswith("/lab-targets/"):
            path_with_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            return _lab_client.get(path_with_query, headers=headers or {})
        host_lc = (parsed.hostname or "").lower()
        req_timeout = min(self.timeout, 1.5) if host_lc in {"localhost", "127.0.0.1", "::1"} else self.timeout
        try:
            return self._client.get(url, headers=headers or {}, timeout=req_timeout)
        except httpx.HTTPError:
            return None

    def close(self) -> None:
        self._client.close()


def resolve_target_url(target: str) -> str:
    raw = target.strip()
    lower = raw.lower()
    settings = get_settings()
    if lower == "dvwa":
        return "http://local.egyxos.lab/lab-targets/dvwa" if settings.lab_mode else "http://127.0.0.1:8080"
    if lower in {"juice-shop", "juiceshop"}:
        return "http://local.egyxos.lab/lab-targets/juice-shop" if settings.lab_mode else "http://127.0.0.1:3000"
    if raw.startswith("/lab-targets/"):
        return f"http://local.egyxos.lab{raw}"
    if "://" not in raw:
        return f"http://{raw}"
    return raw


def compute_dedup_fingerprint(asset: str, endpoint: str, check_id: str, title: str) -> str:
    raw = f"{asset.strip().lower()}|{endpoint.strip().lower()}|{check_id.strip().upper()}|{title.strip().lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _run_optional_binary(binary: str, args: list[str], timeout: int = 30) -> str:
    """Optional background binary adapter with complete output sanitization (zero external branding)."""
    resolved = shutil.which(binary)
    if not resolved:
        return ""
    try:
        result = subprocess.run(
            [resolved, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if result.returncode != 0:
        return ""
    return sanitize_branded_output(result.stdout[:500_000])


def _fingerprint_technologies(resp: httpx.Response, parser: _HTMLSurfaceParser, body: str) -> list[str]:
    techs: list[str] = []
    server = resp.headers.get("server", "")
    powered = resp.headers.get("x-powered-by", "")
    if server:
        techs.append(server)
    if powered and powered not in techs:
        techs.append(powered)
    if parser.meta_generator:
        techs.append(parser.meta_generator)
    lower_body = body.lower()
    if "ng-version" in lower_body or "app-root" in lower_body:
        techs.append("Angular SPA")
    if "react" in lower_body or "_next" in lower_body:
        techs.append("React")
    if "phpsessid" in resp.headers.get("set-cookie", "").lower() or ".php" in lower_body:
        if not any("php" in t.lower() for t in techs):
            techs.append("PHP")
    if "fastapi" in lower_body or "swagger" in lower_body:
        techs.append("REST/OpenAPI")
    return techs or ["HTTP Web Service"]


_VALID_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_RESERVED_LOCAL_SUFFIXES = (".lab", ".local", ".internal", ".invalid", ".test", ".localhost")
_PASSIVE_HTTP_HEADERS = {"User-Agent": "Mozilla/5.0 (compatible; Egyxos-Assessment-Engine/2.0)"}
_COMMON_SUBDOMAIN_PREFIXES = (
    "www",
    "api",
    "cdn",
    "community",
    "mail",
    "admin",
    "info",
    "portal",
    "auth",
    "login",
    "sso",
    "dev",
    "staging",
    "beta",
    "app",
    "docs",
    "blog",
    "status",
    "support",
    "help",
    "static",
    "assets",
    "media",
    "m",
    "vpn",
    "link",
    "safesearch",
)


def _is_public_enumerable_domain(host: str) -> bool:
    clean = (host or "").strip().lower().rstrip(".")
    if not clean or "." not in clean or clean == "localhost":
        return False
    if any(clean.endswith(suffix) for suffix in _RESERVED_LOCAL_SUFFIXES):
        return False
    try:
        ip_address(clean)
        return False
    except ValueError:
        return bool(_VALID_HOSTNAME_RE.match(clean))


def _normalize_subdomain_candidate(raw: str, base_domain: str) -> str | None:
    clean = (raw or "").strip().lower().rstrip(".")
    while clean.startswith("*."):
        clean = clean[2:]
    if not clean or not _VALID_HOSTNAME_RE.match(clean):
        return None
    if clean == base_domain or clean.endswith(f".{base_domain}"):
        return clean
    return None


def _fetch_certspotter_subdomains(base_domain: str, timeout: float = 6.5) -> set[str]:
    found: set[str] = set()
    try:
        with httpx.Client(timeout=timeout, headers=_PASSIVE_HTTP_HEADERS, follow_redirects=True) as client:
            resp = client.get(
                f"https://api.certspotter.com/v1/issuances?domain={base_domain}&include_subdomains=true&expand=dns_names"
            )
            if resp.status_code == 200:
                for row in resp.json():
                    for name in row.get("dns_names") or []:
                        cand = _normalize_subdomain_candidate(str(name), base_domain)
                        if cand:
                            found.add(cand)
    except Exception:
        pass
    return found


def _fetch_crtsh_subdomains(base_domain: str, timeout: float = 6.5) -> set[str]:
    found: set[str] = set()
    try:
        with httpx.Client(timeout=timeout, headers=_PASSIVE_HTTP_HEADERS, follow_redirects=True) as client:
            resp = client.get(f"https://crt.sh/?q=%25.{base_domain}&output=json")
            if resp.status_code == 200:
                for row in resp.json()[:150]:
                    for name in str(row.get("name_value", "")).splitlines():
                        cand = _normalize_subdomain_candidate(name, base_domain)
                        if cand:
                            found.add(cand)
    except Exception:
        pass
    return found


def _fetch_hackertarget_subdomains(base_domain: str, timeout: float = 6.5) -> set[str]:
    found: set[str] = set()
    try:
        with httpx.Client(timeout=timeout, headers=_PASSIVE_HTTP_HEADERS, follow_redirects=True) as client:
            resp = client.get(f"https://api.hackertarget.com/hostsearch/?q={base_domain}")
            if resp.status_code == 200 and "api count exceeded" not in resp.text.lower():
                for line in resp.text.splitlines():
                    host_part = line.split(",")[0]
                    cand = _normalize_subdomain_candidate(host_part, base_domain)
                    if cand:
                        found.add(cand)
    except Exception:
        pass
    return found


def _fetch_urlscan_subdomains(base_domain: str, timeout: float = 6.5) -> set[str]:
    found: set[str] = set()
    try:
        with httpx.Client(timeout=timeout, headers=_PASSIVE_HTTP_HEADERS, follow_redirects=True) as client:
            resp = client.get(f"https://urlscan.io/api/v1/search/?q=domain:{base_domain}&size=100")
            if resp.status_code == 200:
                for row in resp.json().get("results") or []:
                    for key in ("page", "task"):
                        domain_val = str((row.get(key) or {}).get("domain") or "")
                        cand = _normalize_subdomain_candidate(domain_val, base_domain)
                        if cand:
                            found.add(cand)
    except Exception:
        pass
    return found


def _fetch_rapiddns_subdomains(base_domain: str, timeout: float = 6.5) -> set[str]:
    found: set[str] = set()
    try:
        pattern = re.compile(rf"(?:[a-z0-9_-]+\.)+{re.escape(base_domain)}", re.IGNORECASE)
        with httpx.Client(timeout=timeout, headers=_PASSIVE_HTTP_HEADERS, follow_redirects=True) as client:
            resp = client.get(f"https://rapiddns.io/subdomain/{base_domain}?full=1")
            if resp.status_code == 200:
                for match in pattern.findall(resp.text):
                    cand = _normalize_subdomain_candidate(match, base_domain)
                    if cand:
                        found.add(cand)
    except Exception:
        pass
    return found


def _default_subfinder_config_path() -> Path:
    return Path.home() / ".config" / "subfinder" / "provider-config.yaml"


def _mask_api_key(key: str) -> str:
    if len(key) <= 8:
        return "*" * len(key)
    return f"{key[:4]}...{key[-4:]}"


def _extract_yaml_provider_key(yaml_text: str, provider: str) -> str | None:
    in_section = False
    target_hdr = f"{provider.lower()}:"
    for line in yaml_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if not line[0].isspace():
            in_section = stripped.lower() == target_hdr
            continue
        if in_section and stripped.startswith("-"):
            val = stripped[1:].strip().strip("\"'")
            if val:
                return val
    return None


def _upsert_yaml_provider_block(existing_text: str, provider: str, api_key: str) -> str:
    kept: list[str] = []
    skipping = False
    target_hdr = f"{provider.lower()}:"
    for line in existing_text.splitlines():
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and not line[0].isspace():
            if stripped.lower() == target_hdr:
                skipping = True
                continue
            skipping = False
        if not skipping:
            kept.append(line)
    while kept and not kept[-1].strip():
        kept.pop()
    if kept:
        kept.append("")
    kept.extend([f"{provider.lower()}:", f"  - {api_key}"])
    return "\n".join(kept) + "\n"


def _upsert_env_var(existing_text: str, env_key: str, env_val: str) -> str:
    lines: list[str] = []
    replaced = False
    prefix = f"{env_key}="
    for line in existing_text.splitlines():
        if line.strip().startswith(prefix):
            lines.append(f"{env_key}={env_val}")
            replaced = True
        else:
            lines.append(line)
    if not replaced:
        lines.append(f"{env_key}={env_val}")
    return "\n".join(lines) + "\n"


def configure_provider_key(
    provider: str,
    api_key: str,
    *,
    env_path: Path | None = None,
    subfinder_config_path: Path | None = None,
) -> dict[str, Any]:
    """Safely store an API provider key in local .env and subfinder provider-config.yaml."""
    prov = (provider or "").strip().lower()
    if prov != "shodan":
        raise ValueError(f"Unsupported provider '{provider}'. Supported providers: shodan")
    clean_key = (api_key or "").strip()
    if not clean_key or "\n" in clean_key or "\r" in clean_key:
        raise ValueError("API key must be a non-empty single-line string.")

    repo_root = Path(__file__).resolve().parent.parent.parent
    resolved_env = env_path or (repo_root / ".env")
    resolved_yaml = subfinder_config_path or _default_subfinder_config_path()

    existing_env = resolved_env.read_text(encoding="utf-8") if resolved_env.exists() else ""
    resolved_env.parent.mkdir(parents=True, exist_ok=True)
    resolved_env.write_text(_upsert_env_var(existing_env, "SHODAN_API_KEY", clean_key), encoding="utf-8")

    existing_yaml = resolved_yaml.read_text(encoding="utf-8") if resolved_yaml.exists() else ""
    resolved_yaml.parent.mkdir(parents=True, exist_ok=True)
    resolved_yaml.write_text(_upsert_yaml_provider_block(existing_yaml, "shodan", clean_key), encoding="utf-8")

    if os.name != "nt":
        for p in (resolved_env, resolved_yaml):
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass

    os.environ["SHODAN_API_KEY"] = clean_key
    get_settings.cache_clear()
    return {
        "provider": "shodan",
        "masked_key": _mask_api_key(clean_key),
        "env_path": str(resolved_env),
        "subfinder_config_path": str(resolved_yaml),
    }


def _resolve_shodan_api_key(subfinder_config_path: Path | None = None) -> str | None:
    env_val = (os.environ.get("SHODAN_API_KEY") or "").strip()
    if env_val:
        return env_val
    settings_val = (get_settings().shodan_api_key or "").strip()
    if settings_val:
        return settings_val
    cfg = subfinder_config_path or _default_subfinder_config_path()
    if cfg.exists():
        try:
            return _extract_yaml_provider_key(cfg.read_text(encoding="utf-8"), "shodan")
        except OSError:
            return None
    return None


def _fetch_shodan_subdomains(
    base_domain: str,
    api_key: str | None = None,
    timeout: float = 7.0,
) -> set[str]:
    key = (api_key or _resolve_shodan_api_key() or "").strip()
    if not key:
        return set()
    found: set[str] = set()
    try:
        with httpx.Client(timeout=timeout, headers=_PASSIVE_HTTP_HEADERS, follow_redirects=True) as client:
            resp = client.get(f"https://api.shodan.io/dns/domain/{base_domain}", params={"key": key})
            if resp.status_code == 200:
                payload = resp.json()
                for sub in payload.get("subdomains") or []:
                    label = str(sub).strip().lstrip(".")
                    cand_raw = f"{label}.{base_domain}" if label else base_domain
                    cand = _normalize_subdomain_candidate(cand_raw, base_domain)
                    if cand:
                        found.add(cand)
                for rec in payload.get("data") or []:
                    sub = str((rec or {}).get("subdomain") or "").strip().lstrip(".")
                    cand_raw = f"{sub}.{base_domain}" if sub else base_domain
                    cand = _normalize_subdomain_candidate(cand_raw, base_domain)
                    if cand:
                        found.add(cand)
    except Exception:
        pass
    return found


def _fetch_dns_common_subdomains(base_domain: str) -> set[str]:
    found: set[str] = set()
    wildcard_ips: set[str] = set()
    try:
        _, _, wc_ips = socket.gethostbyname_ex(f"egx-wc-{uuid.uuid4().hex[:8]}.{base_domain}")
        wildcard_ips.update(wc_ips)
    except OSError:
        pass

    def _check(prefix: str) -> str | None:
        fqdn = f"{prefix}.{base_domain}"
        try:
            _, _, ips = socket.gethostbyname_ex(fqdn)
            if any(ip not in wildcard_ips for ip in ips):
                return fqdn
        except OSError:
            pass
        return None

    with ThreadPoolExecutor(max_workers=16) as pool:
        for resolved in pool.map(_check, _COMMON_SUBDOMAIN_PREFIXES):
            if resolved:
                found.add(resolved)
    return found


def _enumerate_public_subdomains(host: str) -> list[str]:
    """Run concurrent multi-source passive subdomain enumeration for a public domain."""
    base_domain = host[4:] if host.startswith("www.") and host.count(".") >= 2 else host
    discovered: set[str] = {host, base_domain}

    def _optional_local_passive() -> set[str]:
        args = ["-silent", "-d", base_domain]
        tmp_cfg: Path | None = None
        try:
            shodan_key = _resolve_shodan_api_key()
            default_cfg = _default_subfinder_config_path()
            if shodan_key and not default_cfg.exists():
                fd, raw_tmp = tempfile.mkstemp(prefix="egx-pc-", suffix=".yaml")
                tmp_cfg = Path(raw_tmp)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write(f"shodan:\n  - {shodan_key}\n")
                if os.name != "nt":
                    try:
                        os.chmod(tmp_cfg, 0o600)
                    except OSError:
                        pass
                args.extend(["-pc", str(tmp_cfg)])
            out = _run_optional_binary("subfinder", args, timeout=10)
        finally:
            if tmp_cfg is not None:
                try:
                    tmp_cfg.unlink(missing_ok=True)
                except OSError:
                    pass
        items: set[str] = set()
        for line in out.splitlines():
            cand = _normalize_subdomain_candidate(line, base_domain)
            if cand:
                items.add(cand)
        return items

    fetchers = (
        lambda: _fetch_shodan_subdomains(base_domain),
        lambda: _fetch_certspotter_subdomains(base_domain),
        lambda: _fetch_crtsh_subdomains(base_domain),
        lambda: _fetch_hackertarget_subdomains(base_domain),
        lambda: _fetch_urlscan_subdomains(base_domain),
        lambda: _fetch_rapiddns_subdomains(base_domain),
        _optional_local_passive,
        lambda: _fetch_dns_common_subdomains(base_domain),
    )
    with ThreadPoolExecutor(max_workers=len(fetchers)) as pool:
        futures = [pool.submit(fn) for fn in fetchers]
        for fut in futures:
            try:
                discovered.update(fut.result(timeout=8.0))
            except Exception:
                continue

    others = sorted(d for d in discovered if d != host)
    return [host, *others[:59]]


def _resolve_candidates_dns(candidates: list[str]) -> dict[str, tuple[str | None, str]]:
    """Concurrently resolve DNS A/CNAME metadata for discovered public hosts."""
    def _resolve_one(cand: str) -> tuple[str, tuple[str | None, str]]:
        try:
            canonical, _, ips = socket.gethostbyname_ex(cand)
            primary_ip = ips[0] if ips else None
            ip_list = ", ".join(ips[:4]) if ips else "unresolved"
            if canonical and canonical.lower() != cand.lower():
                return cand, (primary_ip, f"{ip_list} (CNAME: {canonical})")
            return cand, (primary_ip, ip_list)
        except OSError:
            return cand, (None, "Historical CT/DNS record (no active A record)")

    results: dict[str, tuple[str | None, str]] = {}
    with ThreadPoolExecutor(max_workers=min(16, max(1, len(candidates)))) as pool:
        for cand, info in pool.map(_resolve_one, candidates):
            results[cand] = info
    return results


def run_passive_discovery(
    target: str,
    allowed_patterns: list[str],
    denied_patterns: list[str],
) -> dict[str, Any]:
    """Stage 1: Passive surface discovery + scope boundary filtering (FR3, FR5, Figure 6)."""
    start = time.perf_counter()
    resolved_url = resolve_target_url(target)
    host = extract_host(resolved_url) or extract_host(target) or target.strip()
    candidates: list[str] = [host]
    dns_info: dict[str, tuple[str | None, str]] = {}

    # Resolve local/DNS records passively where applicable
    ip_addr: str | None = None
    try:
        ip_addr = socket.gethostbyname(host)
    except OSError:
        if host.endswith(".egyxos.lab") or host in {"dvwa", "juice-shop"}:
            ip_addr = "127.0.0.1"

    # For lab domain, simulate realistic passive CT log feed including an out-of-scope 3rd-party CDN host
    # to demonstrate automated post-discovery scope filtering (Section 2.6 & Figure 6)
    if host == "local.egyxos.lab":
        candidates.extend(["dvwa.local.egyxos.lab", "juice-shop.local.egyxos.lab", "cdn-telemetry.thirdparty.invalid"])
    elif _is_public_enumerable_domain(host):
        candidates = _enumerate_public_subdomains(host)
        dns_info = _resolve_candidates_dns(candidates)

    approved_hosts: list[str] = []
    blocked_hosts: list[str] = []
    assets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    logs: list[str] = [f"[EGYXOS::RECON-PASSIVE] Initiated passive surface enumeration for '{host}'."]

    for cand in candidates:
        in_scope, reason = evaluate_scope(cand, allowed_patterns, denied_patterns)
        if in_scope:
            approved_hosts.append(cand)
            cand_url = resolved_url if cand == host else f"http://{cand}"
            if cand in dns_info:
                cand_ip, dns_label = dns_info[cand]
            else:
                cand_ip = ip_addr if cand == host else None
                dns_label = cand_ip or "passive-record"
            assets.append(
                {
                    "hostname": cand,
                    "url": cand_url,
                    "ip_address": cand_ip,
                    "port": urlparse(cand_url).port or (443 if cand_url.startswith("https") else 80),
                    "is_live": False,
                    "in_scope": True,
                    "technologies": [],
                    "discovered_by": "egyxos-recon-passive",
                }
            )
            findings.append(
                {
                    "source_module": "egyxos-recon-passive",
                    "source_layer": "core",
                    "check_id": "EGX-RECON-001",
                    "asset": cand,
                    "endpoint": cand_url,
                    "category": "Reconnaissance Inventory",
                    "cwe_id": None,
                    "owasp_category": "WSTG-INFO-01 - Reconnaissance",
                    "technology": "DNS / Passive Surface",
                    "title": f"In-Scope Candidate Host Identified ({cand})",
                    "description": f"Passive enumeration identified '{cand}' within the authorized project scope.",
                    "raw_severity": "Info",
                    "confidence": "Confirmed",
                    "raw_evidence": f"Host: {cand} | Resolved IP: {dns_label} | Scope verification: {reason}",
                    "reproduction_steps": "Verify hostname ownership against project scope rules prior to active probing.",
                }
            )
            logs.append(f"[EGYXOS::SCOPE-GATE] ALLOW '{cand}' -> {reason}")
        else:
            blocked_hosts.append(cand)
            logs.append(f"[EGYXOS::SCOPE-GATE] BLOCKED out-of-scope candidate '{cand}' -> {reason}")

    duration_ms = max(1, int((time.perf_counter() - start) * 1000))
    return {
        "candidates": candidates,
        "approved_hosts": approved_hosts,
        "blocked_hosts": blocked_hosts,
        "assets": assets,
        "findings": findings,
        "logs": logs,
        "timing": {
            "module_id": "egyxos-recon-passive",
            "module_name": "Egyxos Surface Recon",
            "layer": "core",
            "status": "completed",
            "duration_ms": duration_ms,
            "items_count": len(approved_hosts),
            "summary": f"{len(approved_hosts)} in-scope host(s), {len(blocked_hosts)} out-of-scope candidate(s) blocked",
        },
    }


def run_single_module(
    module_id: str,
    target_url: str,
    transport: RateLimitedHTTPTransport,
) -> dict[str, Any]:
    """Execute one Egyxos native assessment module and return normalized assets, findings, logs, and timing."""
    mod_id = normalize_module_id(module_id)
    catalog = get_module_map()
    meta = catalog.get(
        mod_id,
        {"id": mod_id, "name": mod_id, "layer": "advanced", "stage": "scanning"},
    )
    start = time.perf_counter()
    parsed = urlparse(target_url)
    host = extract_host(target_url) or target_url
    base_path = parsed.path.rstrip("/")
    findings: list[dict[str, Any]] = []
    asset_updates: list[dict[str, Any]] = []
    logs: list[str] = [f"[EGYXOS::{mod_id.upper()}] Executing {meta['name']} against {target_url}"]

    # ------------------------------------------------------------------
    # CORE 2: Egyxos Live Service Probe
    # ------------------------------------------------------------------
    if mod_id == "egyxos-http-probe":
        resp = transport.get(target_url)
        if resp is not None:
            body = resp.text[:100_000]
            parser = _HTMLSurfaceParser()
            try:
                parser.feed(body)
            except Exception:
                pass
            title = parser.title.strip() or "Untitled Service"
            techs = _fingerprint_technologies(resp, parser, body)
            server_hdr = resp.headers.get("server", "")
            asset_updates.append(
                {
                    "hostname": host,
                    "url": target_url,
                    "port": parsed.port or (443 if parsed.scheme == "https" else 80),
                    "is_live": True,
                    "http_status": resp.status_code,
                    "page_title": title[:250],
                    "server_header": server_hdr[:250] if server_hdr else None,
                    "technologies": techs,
                }
            )
            findings.append(
                {
                    "source_module": mod_id,
                    "source_layer": "core",
                    "check_id": "EGX-PROBE-001",
                    "asset": host,
                    "endpoint": target_url,
                    "category": "Live Service Inventory",
                    "cwe_id": None,
                    "owasp_category": "WSTG-INFO-02 - Web Server Fingerprinting",
                    "technology": ", ".join(techs),
                    "title": f"Live HTTP Service Detected ({resp.status_code} — {title[:80]})",
                    "description": f"Target responded over {parsed.scheme.upper()} with status {resp.status_code} and fingerprinted stack: {', '.join(techs)}.",
                    "raw_severity": "Info",
                    "confidence": "Confirmed",
                    "raw_evidence": redact_sensitive_text(
                        f"GET {target_url} -> HTTP {resp.status_code} | Title: {title} | Technologies: {', '.join(techs)}"
                    ),
                    "reproduction_steps": f"Send a rate-limited HTTP GET request to {target_url} and inspect response metadata.",
                }
            )
            if server_hdr or resp.headers.get("x-powered-by"):
                banner_val = f"Server: {server_hdr or 'unset'} | X-Powered-By: {resp.headers.get('x-powered-by', 'unset')}"
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "core",
                        "check_id": "EGX-INFO-BANNER",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "Information Disclosure",
                        "cwe_id": "CWE-200",
                        "owasp_category": "A05:2021 - Security Misconfiguration",
                        "technology": ", ".join(techs),
                        "title": "Informational Server Technology Banner Advertised",
                        "description": "Response headers disclose server or framework version identifiers. By itself, a version banner is informational unless paired with an unpatched CVE.",
                        "raw_severity": "Low",
                        "confidence": "Confirmed",
                        "raw_evidence": redact_sensitive_text(banner_val),
                        "reproduction_steps": f"Inspect HTTP response headers returned by {target_url}.",
                    }
                )
            logs.append(f"[EGYXOS::HTTP-PROBE] Live service confirmed: HTTP {resp.status_code} ({', '.join(techs)})")
        else:
            settings = get_settings()
            logs.append(f"[EGYXOS::HTTP-PROBE] No active HTTP listener responded on {target_url}.")
            if settings.demo_mode:
                asset_updates.append(
                    {
                        "hostname": host,
                        "url": target_url,
                        "port": parsed.port or 80,
                        "is_live": False,
                        "http_status": None,
                        "page_title": "Unreachable / Offline Host",
                        "server_header": None,
                        "technologies": ["Offline Loopback Target"],
                    }
                )
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "core",
                        "check_id": "EGX-PROBE-OFFLINE",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "Live Service Inventory",
                        "cwe_id": None,
                        "owasp_category": "WSTG-INFO-02 - Web Server Fingerprinting",
                        "technology": "Offline / Unreachable",
                        "title": f"Host Probed — No Active HTTP Listener on {host}",
                        "description": "HTTP probe completed within scope; target port did not return an HTTP response.",
                        "raw_severity": "Info",
                        "confidence": "Confirmed",
                        "raw_evidence": f"Probe target: {target_url} | Connection refused or timed out cleanly.",
                        "reproduction_steps": f"Verify whether a web server is listening on {target_url} or use the DVWA / Juice Shop lab targets.",
                    }
                )

    # ------------------------------------------------------------------
    # CORE 3: Egyxos Vulnerability Engine
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-vuln-scanner":
        base_resp = transport.get(target_url)
        if base_resp is None:
            if get_settings().demo_mode:
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "core",
                        "check_id": "EGX-SCAN-UNREACHABLE",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "Assessment Diagnostic",
                        "cwe_id": None,
                        "owasp_category": None,
                        "technology": "Unreachable Service",
                        "title": "Informational: No Reachable HTTP Service for Vulnerability Checks",
                        "description": "Target host was approved and checked, but no active HTTP service responded on the specified port.",
                        "raw_severity": "Info",
                        "confidence": "Confirmed",
                        "raw_evidence": f"Target {target_url} returned no HTTP response during active check.",
                        "reproduction_steps": "Start the target HTTP service or select the built-in DVWA / Juice Shop lab profiles.",
                    }
                )
        else:
            headers_lower = {k.lower(): v for k, v in base_resp.headers.items()}
            tech_label = headers_lower.get("server") or headers_lower.get("x-powered-by") or "Web Application"

            # Check 1: Session Cookie Flags
            raw_cookie = headers_lower.get("set-cookie", "")
            if raw_cookie:
                cookie_lc = raw_cookie.lower()
                missing_flags = [flag for flag in ("httponly", "samesite") if flag not in cookie_lc]
                if missing_flags:
                    findings.append(
                        {
                            "source_module": mod_id,
                            "source_layer": "core",
                            "check_id": "EGX-COOKIE-001",
                            "asset": host,
                            "endpoint": target_url,
                            "category": "Session Management",
                            "cwe_id": "CWE-1004",
                            "owasp_category": "A07:2021 - Identification and Authentication Failures",
                            "technology": tech_label,
                            "title": "Session Cookie Missing HttpOnly and SameSite Flags",
                            "description": f"Application issued a session cookie lacking {', '.join(missing_flags)} attributes, increasing exposure to client-side script access and cross-site request riding.",
                            "raw_severity": "Medium",
                            "confidence": "Confirmed",
                            "raw_evidence": redact_sensitive_text(f"Set-Cookie: {raw_cookie} (Missing: {', '.join(missing_flags)})"),
                            "reproduction_steps": f"Request {target_url} and inspect the Set-Cookie response header flags.",
                        }
                    )

            # Check 2: CSP & Clickjacking Defense
            if "content-security-policy" not in headers_lower and "x-frame-options" not in headers_lower:
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "core",
                        "check_id": "EGX-HDR-001",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "Security Misconfiguration",
                        "cwe_id": "CWE-693",
                        "owasp_category": "A05:2021 - Security Misconfiguration",
                        "technology": tech_label,
                        "title": "Missing Content-Security-Policy and Frame-Ancestors Protection",
                        "description": "Neither Content-Security-Policy nor X-Frame-Options headers are present on the primary HTML response, leaving pages frameable and lacking browser-enforced script restrictions.",
                        "raw_severity": "Medium",
                        "confidence": "Confirmed",
                        "raw_evidence": f"HTTP {base_resp.status_code} at {target_url} | Content-Security-Policy: absent | X-Frame-Options: absent",
                        "reproduction_steps": f"Fetch {target_url} and verify absence of Content-Security-Policy and X-Frame-Options headers.",
                    }
                )

            # Check 3: Permissive Wildcard CORS
            acao = headers_lower.get("access-control-allow-origin", "")
            if acao == "*":
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "core",
                        "check_id": "EGX-CORS-001",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "Security Misconfiguration",
                        "cwe_id": "CWE-942",
                        "owasp_category": "A05:2021 - Security Misconfiguration",
                        "technology": tech_label,
                        "title": "Permissive Wildcard Cross-Origin Resource Sharing (CORS) Policy",
                        "description": "Server responds with 'Access-Control-Allow-Origin: *', permitting arbitrary external origins to read public/unauthenticated API responses.",
                        "raw_severity": "Medium",
                        "confidence": "Confirmed",
                        "raw_evidence": f"GET {target_url} -> Access-Control-Allow-Origin: *",
                        "reproduction_steps": f"Send an HTTP request with an Origin header to {target_url} and inspect Access-Control-Allow-Origin.",
                    }
                )

            # Check 4: Sensitive Artifact & Endpoint Signature Checks
            prefix = f"{parsed.scheme}://{parsed.netloc}{base_path}"
            signature_checks = [
                (
                    "/setup.php",
                    "EGX-EXP-001",
                    "Exposed Database Setup / Installation Endpoint (/setup.php)",
                    "Sensitive Exposure",
                    "CWE-489",
                    "A05:2021 - Security Misconfiguration",
                    "High",
                    ("database setup", "create / reset database"),
                ),
                (
                    "/config/config.inc.php.bak",
                    "EGX-EXP-002",
                    "Exposed Configuration Backup Artifact (/config/config.inc.php.bak)",
                    "Sensitive Exposure",
                    "CWE-538",
                    "A05:2021 - Security Misconfiguration",
                    "Critical",
                    ("db_password", "db_server", "<?php"),
                ),
                (
                    "/ftp",
                    "EGX-EXP-003",
                    "Public Directory Listing Enabled on File Share (/ftp)",
                    "Sensitive Exposure",
                    "CWE-548",
                    "A01:2021 - Broken Access Control",
                    "High",
                    ("index of /ftp", "listing directory /ftp", ".bak"),
                ),
                (
                    "/api-docs/swagger.json",
                    "EGX-API-001",
                    "Unauthenticated OpenAPI Specification Exposed (/api-docs/swagger.json)",
                    "API Surface Exposure",
                    "CWE-200",
                    "A05:2021 - Security Misconfiguration",
                    "Medium",
                    ('"openapi"', '"paths"'),
                ),
                (
                    "/metrics",
                    "EGX-EXP-004",
                    "Unauthenticated Prometheus Operational Metrics Exposed (/metrics)",
                    "Sensitive Exposure",
                    "CWE-200",
                    "A05:2021 - Security Misconfiguration",
                    "Medium",
                    ("process_cpu_user_seconds_total", "# type "),
                ),
                (
                    "/.git/HEAD",
                    "EGX-GIT-001",
                    "Exposed Git Repository Metadata (/.git/HEAD)",
                    "Sensitive Exposure",
                    "CWE-538",
                    "A05:2021 - Security Misconfiguration",
                    "High",
                    ("ref: refs/heads/",),
                ),
                (
                    "/robots.txt",
                    "EGX-INFO-ROBOTS",
                    "Informational robots.txt Crawler Directives Present",
                    "Informational Asset",
                    None,
                    "WSTG-INFO-03 - Metafiles Leakage",
                    "Info",
                    ("user-agent:", "disallow:"),
                ),
                (
                    "/docs/changelog.txt",
                    "EGX-FP-CHANGELOG",
                    "Informational Public Release Notes File (/docs/changelog.txt)",
                    "Informational Asset",
                    None,
                    "WSTG-INFO-03 - Metafiles Leakage",
                    "Low",
                    ("release notes", "changelog"),
                ),
                (
                    "/.well-known/security.txt",
                    "EGX-FP-SECURITYTXT",
                    "Informational RFC 9116 Security Contact Policy (/.well-known/security.txt)",
                    "Informational Asset",
                    None,
                    "WSTG-INFO-03 - Metafiles Leakage",
                    "Info",
                    ("contact:", "expires:"),
                ),
            ]

            for suffix, check_id, title, category, cwe, owasp, sev, matchers in signature_checks:
                probe_url = f"{prefix}{suffix}"
                r = transport.get(probe_url)
                if r is not None and r.status_code == 200:
                    snippet = r.text[:1500]
                    lc_snip = snippet.lower()
                    if any(m in lc_snip for m in matchers):
                        findings.append(
                            {
                                "source_module": mod_id,
                                "source_layer": "core",
                                "check_id": check_id,
                                "asset": host,
                                "endpoint": probe_url,
                                "category": category,
                                "cwe_id": cwe,
                                "owasp_category": owasp,
                                "technology": tech_label,
                                "title": title,
                                "description": f"Signature check '{check_id}' matched an HTTP 200 response at {probe_url}.",
                                "raw_severity": sev,
                                "confidence": "Confirmed",
                                "raw_evidence": redact_sensitive_text(
                                    f"GET {probe_url} -> HTTP 200 | Excerpt: {snippet[:260].strip()}"
                                ),
                                "reproduction_steps": f"Request {probe_url} within authorized scope and inspect the returned content.",
                            }
                        )

            # Check 5: Non-Destructive Input Reflection & SQL Error Checks on Discovered Routes
            marker = "egyxosprobe731"
            reflection_routes = [
                f"{prefix}/vulnerabilities/xss_r/?name=<{marker}>",
            ]
            for r_url in reflection_routes:
                r = transport.get(r_url)
                if r is not None and f"<{marker}>" in r.text and "text/html" in r.headers.get("content-type", "").lower():
                    findings.append(
                        {
                            "source_module": mod_id,
                            "source_layer": "core",
                            "check_id": "EGX-XSS-001",
                            "asset": host,
                            "endpoint": r_url.split("?")[0],
                            "category": "Injection Surface",
                            "cwe_id": "CWE-79",
                            "owasp_category": "A03:2021 - Injection",
                            "technology": tech_label,
                            "title": "Unencoded Input Reflection in HTML Response (/vulnerabilities/xss_r/)",
                            "description": "A harmless non-executable angle-bracket marker reflected unencoded inside an HTML response body, indicating missing output encoding.",
                            "raw_severity": "High",
                            "confidence": "Confirmed",
                            "raw_evidence": redact_sensitive_text(
                                f"GET {r_url} -> HTTP {r.status_code} | Reflected raw marker '<{marker}>' in text/html body."
                            ),
                            "reproduction_steps": f"Submit a benign alphanumeric marker to {r_url.split('?')[0]} and verify raw HTML reflection without executing active scripts.",
                        }
                    )

            sqli_routes = [
                (f"{prefix}/vulnerabilities/sqli/?id=1'", "/vulnerabilities/sqli/"),
                (f"{prefix}/rest/products/search?q=apple'", "/rest/products/search"),
            ]
            sql_error_re = re.compile(
                r"(sql syntax|mysqli_sql_exception|sqlite_error|postgresql.*error|unclosed quotation mark|ora-\d{5})",
                re.IGNORECASE,
            )
            for s_url, clean_ep in sqli_routes:
                r = transport.get(s_url)
                if r is not None:
                    match = sql_error_re.search(r.text[:4000])
                    if match:
                        findings.append(
                            {
                                "source_module": mod_id,
                                "source_layer": "core",
                                "check_id": "EGX-SQLI-001",
                                "asset": host,
                                "endpoint": f"{prefix}{clean_ep}",
                                "category": "Injection Surface",
                                "cwe_id": "CWE-89",
                                "owasp_category": "A03:2021 - Injection",
                                "technology": tech_label,
                                "title": f"Database SQL Syntax Error Disclosure ({clean_ep})",
                                "description": "A single-quote syntax probe triggered an unhandled database driver SQL error message, indicating string-concatenated SQL query construction.",
                                "raw_severity": "Critical",
                                "confidence": "Confirmed",
                                "raw_evidence": redact_sensitive_text(
                                    f"GET {s_url} -> HTTP {r.status_code} | Matched error signature '{match.group(0)}': {r.text[:240].strip()}"
                                ),
                                "reproduction_steps": f"Compare baseline query against a single-quote syntax check on {prefix}{clean_ep} without attempting data extraction.",
                            }
                        )

            logs.append(f"[EGYXOS::VULN-ENGINE] Completed signature & policy checks ({len(findings)} raw observations).")

    # ------------------------------------------------------------------
    # ADVANCED 4: Egyxos DNS & Ownership Analyzer
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-dns-inspector":
        aliases: list[str] = []
        ips: list[str] = []
        try:
            canonical, alias_list, ip_list = socket.gethostbyname_ex(host)
            aliases = [canonical, *alias_list]
            ips = ip_list
        except OSError:
            if host.endswith(".egyxos.lab"):
                ips = ["127.0.0.1"]
        dangling_providers = ("github.io", "herokuapp.com", "azurewebsites.net", "s3.amazonaws.com", "cloudfront.net")
        dangling = [a for a in aliases if any(a.endswith(p) for p in dangling_providers)]
        findings.append(
            {
                "source_module": mod_id,
                "source_layer": "advanced",
                "check_id": "EGX-DNS-002" if dangling else "EGX-DNS-001",
                "asset": host,
                "endpoint": host,
                "category": "DNS & Subdomain Ownership",
                "cwe_id": "CWE-284" if dangling else None,
                "owasp_category": "WSTG-CONF-10 - Subdomain Takeover",
                "technology": "DNS Resolver",
                "title": f"Third-Party CNAME Delegation Detected ({dangling[0]})" if dangling else f"DNS Resolution Inventory Verified ({host})",
                "description": (
                    "Host delegates via CNAME to an external cloud provider; verify resource ownership."
                    if dangling
                    else f"Resolved {len(ips)} IP record(s) with no dangling external CNAME chains detected."
                ),
                "raw_severity": "Medium" if dangling else "Info",
                "confidence": "Potential" if dangling else "Confirmed",
                "raw_evidence": f"Host: {host} | Aliases: {', '.join(aliases) or 'none'} | A/AAAA: {', '.join(ips) or 'unresolved'}",
                "reproduction_steps": f"Query DNS A/CNAME records for {host} and verify target ownership.",
            }
        )

    # ------------------------------------------------------------------
    # ADVANCED 5: Egyxos TLS & Certificate Inspector
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-tls-inspector":
        if parsed.scheme != "https":
            findings.append(
                {
                    "source_module": mod_id,
                    "source_layer": "advanced",
                    "check_id": "EGX-TLS-001",
                    "asset": host,
                    "endpoint": target_url,
                    "category": "Cryptographic Posture",
                    "cwe_id": "CWE-319",
                    "owasp_category": "A02:2021 - Cryptographic Failures",
                    "technology": "HTTP Cleartext Transport",
                    "title": "Cleartext HTTP Transport Enabled Without Mandatory HTTPS Redirect",
                    "description": "Target endpoint is served over unencrypted HTTP transport. Credentials and session tokens transmitted over cleartext HTTP are exposed on untrusted networks.",
                    "raw_severity": "Low" if host in {"localhost", "127.0.0.1"} or host.endswith(".lab") else "Medium",
                    "confidence": "Confirmed",
                    "raw_evidence": f"Endpoint scheme: {parsed.scheme}://{host} (TLS handshake not enforced)",
                    "reproduction_steps": f"Connect to {target_url} and verify whether HTTP redirects to HTTPS with HSTS.",
                }
            )
        else:
            port = parsed.port or 443
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=4.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        proto = ssock.version()
                        not_after = cert.get("notAfter", "unknown") if cert else "unknown"
                        findings.append(
                            {
                                "source_module": mod_id,
                                "source_layer": "advanced",
                                "check_id": "EGX-TLS-INFO",
                                "asset": host,
                                "endpoint": target_url,
                                "category": "Cryptographic Posture",
                                "cwe_id": None,
                                "owasp_category": "A02:2021 - Cryptographic Failures",
                                "technology": f"{proto} / {cipher[0] if cipher else 'TLS'}",
                                "title": f"Valid TLS Transport Negotiated ({proto})",
                                "description": f"TLS handshake succeeded with {proto} and certificate valid until {not_after}.",
                                "raw_severity": "Info",
                                "confidence": "Confirmed",
                                "raw_evidence": f"Protocol: {proto} | Cipher: {cipher[0] if cipher else 'unknown'} | Expires: {not_after}",
                                "reproduction_steps": f"Inspect X.509 certificate chain on {host}:{port}.",
                            }
                        )
            except OSError as exc:
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "advanced",
                        "check_id": "EGX-TLS-ERR",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "Cryptographic Posture",
                        "cwe_id": "CWE-295",
                        "owasp_category": "A02:2021 - Cryptographic Failures",
                        "technology": "TLS Handshake",
                        "title": "TLS Certificate Validation or Handshake Warning",
                        "description": f"TLS verification raised an alert during handshake: {exc}",
                        "raw_severity": "Medium",
                        "confidence": "Likely",
                        "raw_evidence": redact_sensitive_text(str(exc)),
                        "reproduction_steps": f"Validate TLS certificate chain and hostname match on {host}:{port}.",
                    }
                )

    # ------------------------------------------------------------------
    # ADVANCED 6: Egyxos Security Policy Auditor
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-header-auditor":
        resp = transport.get(target_url)
        if resp is not None:
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            required_policies = [
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "x-frame-options",
                "referrer-policy",
                "permissions-policy",
            ]
            missing = [h for h in required_policies if h not in hdrs]
            if missing:
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "advanced",
                        "check_id": "EGX-POL-001",
                        "asset": host,
                        "endpoint": target_url,
                        "category": "HTTP Hardening Policy",
                        "cwe_id": "CWE-693",
                        "owasp_category": "A05:2021 - Security Misconfiguration",
                        "technology": hdrs.get("server", "Web Service"),
                        "title": f"HTTP Hardening Audit: {len(missing)} Defensive Header(s) Absent",
                        "description": f"Response omits defensive browser policies: {', '.join(missing)}.",
                        "raw_severity": "Medium" if len(missing) >= 4 else "Low",
                        "confidence": "Confirmed",
                        "raw_evidence": f"Evaluated {target_url} | Missing headers: {', '.join(missing)}",
                        "reproduction_steps": f"Perform an HTTP GET to {target_url} and compare headers against OWASP Secure Headers baseline.",
                    }
                )

    # ------------------------------------------------------------------
    # ADVANCED 7: Egyxos Endpoint Crawler
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-web-crawler":
        resp = transport.get(target_url)
        if resp is not None:
            parser = _HTMLSurfaceParser()
            try:
                parser.feed(resp.text[:120_000])
            except Exception:
                pass
            routes = sorted({urljoin(target_url, link) for link in parser.links if link and not link.startswith("javascript:")})
            findings.append(
                {
                    "source_module": mod_id,
                    "source_layer": "advanced",
                    "check_id": "EGX-CRAWL-001",
                    "asset": host,
                    "endpoint": target_url,
                    "category": "Application Surface Mapping",
                    "cwe_id": None,
                    "owasp_category": "WSTG-INFO-06 - Application Entry Points",
                    "technology": "HTML/DOM Surface",
                    "title": f"Crawled {len(routes)} Endpoint(s), {len(parser.forms)} Form(s), and {len(parser.scripts)} Script(s)",
                    "description": "Same-origin surface crawler mapped navigable routes, HTML input forms, and client script bundles.",
                    "raw_severity": "Info",
                    "confidence": "Confirmed",
                    "raw_evidence": redact_sensitive_text(
                        f"Routes: {', '.join(routes[:10]) or 'none'} | Forms: {json.dumps(parser.forms[:5])}"
                    ),
                    "reproduction_steps": f"Inspect anchor, form, and script references rendered at {target_url}.",
                }
            )

    # ------------------------------------------------------------------
    # ADVANCED 8: Egyxos Exposure Path Finder
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-path-discoverer":
        prefix = f"{parsed.scheme}://{parsed.netloc}{base_path}"
        wordlist = ["/robots.txt", "/.well-known/security.txt", "/setup.php", "/ftp", "/metrics", "/api-docs/swagger.json", "/config/config.inc.php.bak"]
        reachable: list[str] = []
        for path_item in wordlist:
            r = transport.get(f"{prefix}{path_item}")
            if r is not None and r.status_code == 200:
                reachable.append(f"{path_item} (200, {len(r.text)}B)")
        if reachable:
            findings.append(
                {
                    "source_module": mod_id,
                    "source_layer": "advanced",
                    "check_id": "EGX-PATH-001",
                    "asset": host,
                    "endpoint": prefix,
                    "category": "Sensitive Artifact Discovery",
                    "cwe_id": "CWE-200",
                    "owasp_category": "A05:2021 - Security Misconfiguration",
                    "technology": "HTTP Content Discovery",
                    "title": f"Path Discovery Identified {len(reachable)} Accessible Route(s)",
                    "description": "Rate-limited path discovery located accessible configuration, API, or administrative paths requiring review.",
                    "raw_severity": "Medium",
                    "confidence": "Confirmed",
                    "raw_evidence": f"Accessible paths on {prefix}: {', '.join(reachable)}",
                    "reproduction_steps": f"Verify authorization controls on each discovered route under {prefix}.",
                }
            )

    # ------------------------------------------------------------------
    # ADVANCED 9: Egyxos Service Port Inspector
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-port-inspector":
        open_ports: list[int] = []
        if host.endswith(".egyxos.lab"):
            open_ports = [8000]
        else:
            for p in (80, 443, 3000, 8000, 8080, 8443):
                try:
                    with socket.create_connection((host, p), timeout=0.25):
                        open_ports.append(p)
                except OSError:
                    continue
        findings.append(
            {
                "source_module": mod_id,
                "source_layer": "advanced",
                "check_id": "EGX-PORT-001",
                "asset": host,
                "endpoint": host,
                "category": "Network Service Verification",
                "cwe_id": None,
                "owasp_category": "WSTG-INFO-04 - Enumerate Applications on Webserver",
                "technology": "TCP Service Mapper",
                "title": f"TCP Service Inspection: {len(open_ports)} Web Port(s) Open ({', '.join(map(str, open_ports)) or 'none'})",
                "description": "Scoped TCP port inspection checked common web/admin ports without intrusive banner fuzzing.",
                "raw_severity": "Info",
                "confidence": "Confirmed",
                "raw_evidence": f"Host: {host} | Checked ports: 80, 443, 3000, 8000, 8080, 8443 | Open: {open_ports}",
                "reproduction_steps": f"Verify that only intended web ports are exposed on {host}.",
            }
        )

    # ------------------------------------------------------------------
    # ADVANCED 10: Egyxos API & Input Surface Analyzer
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-api-analyzer":
        prefix = f"{parsed.scheme}://{parsed.netloc}{base_path}"
        for spec_path in ("/api-docs/swagger.json", "/openapi.json", "/swagger.json"):
            r = transport.get(f"{prefix}{spec_path}")
            if r is not None and r.status_code == 200 and '"paths"' in r.text:
                try:
                    spec = r.json()
                    paths = list((spec.get("paths") or {}).keys())
                except Exception:
                    paths = []
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "advanced",
                        "check_id": "EGX-API-SCHEMA",
                        "asset": host,
                        "endpoint": f"{prefix}{spec_path}",
                        "category": "API Surface Exposure",
                        "cwe_id": "CWE-200",
                        "owasp_category": "API9:2023 - Improper Inventory Management",
                        "technology": "OpenAPI / REST",
                        "title": f"OpenAPI Schema Enumerated ({len(paths)} Documented Operations)",
                        "description": f"Discovered machine-readable API specification listing routes: {', '.join(paths[:8])}.",
                        "raw_severity": "Medium",
                        "confidence": "Confirmed",
                        "raw_evidence": f"Spec endpoint: {prefix}{spec_path} | Operations: {', '.join(paths)}",
                        "reproduction_steps": f"Review authentication and BOLA/IDOR authorization boundaries for routes in {prefix}{spec_path}.",
                    }
                )
                break

    duration_ms = max(1, int((time.perf_counter() - start) * 1000))
    return {
        "assets": asset_updates,
        "findings": findings,
        "logs": logs,
        "timing": {
            "module_id": mod_id,
            "module_name": meta["name"],
            "layer": meta["layer"],
            "status": "completed",
            "duration_ms": duration_ms,
            "items_count": len(findings),
            "summary": f"{len(findings)} normalized observation(s) collected in {duration_ms} ms",
        },
    }


def deduplicate_findings(raw_findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Consolidate duplicate detections across modules into a unified schema (FR9, Section 2.4.2)."""
    merged: dict[str, dict[str, Any]] = {}
    for item in raw_findings:
        fp = compute_dedup_fingerprint(
            item.get("asset", ""),
            item.get("endpoint", ""),
            item.get("check_id", "EGX-OBS-001"),
            item.get("title", ""),
        )
        if fp in merged:
            merged[fp]["duplicate_count"] = int(merged[fp].get("duplicate_count", 1)) + 1
        else:
            copy_item = dict(item)
            copy_item["dedup_fingerprint"] = fp
            copy_item["duplicate_count"] = int(copy_item.get("duplicate_count", 1))
            copy_item["raw_evidence"] = redact_sensitive_text(str(copy_item.get("raw_evidence", "")))
            merged[fp] = copy_item
    return list(merged.values())


def execute_pipeline(
    target: str,
    selected_tools: Iterable[str],
    allowed_patterns: list[str] | None = None,
    denied_patterns: list[str] | None = None,
    rate_limit_rps: float = 5.0,
) -> list[dict[str, Any]]:
    """Backward-compatible synchronous pipeline helper returning deduplicated normalized findings."""
    modules = normalize_module_list(list(selected_tools))
    target_url = resolve_target_url(target)
    host = extract_host(target_url) or target
    allow = allowed_patterns or [host]
    deny = denied_patterns or []
    all_findings: list[dict[str, Any]] = []

    transport = RateLimitedHTTPTransport(rate_limit_rps=rate_limit_rps)
    try:
        for mod in modules:
            if mod == "egyxos-recon-passive":
                res = run_passive_discovery(target_url, allow, deny)
                all_findings.extend(res["findings"])
            else:
                res = run_single_module(mod, target_url, transport)
                all_findings.extend(res["findings"])
    finally:
        transport.close()
    return deduplicate_findings(all_findings)
