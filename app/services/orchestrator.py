import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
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


_STANDARD_SERVICE_PORTS: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    53: "domain",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "microsoft-ds",
    1433: "ms-sql-s",
    3000: "http-alt",
    3306: "mysql",
    3389: "ms-wbt-server",
    5000: "http-alt",
    5432: "postgresql",
    5601: "kibana",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9090: "web-admin",
    9200: "elasticsearch",
    27017: "mongodb",
}
_SENSITIVE_INFRA_PORTS: set[int] = {21, 445, 1433, 3306, 3389, 5432, 6379, 9200, 27017}


def _is_python_script_wrapper(binary_path: str) -> bool:
    """Detect Python console-script wrappers (e.g., .venv/bin/httpx from python-httpx) to avoid tool collisions."""
    try:
        p = Path(binary_path).resolve()
        venv_bin = Path(sys.executable).resolve().parent
        if p.parent == venv_bin:
            return True
        if sys.prefix != sys.base_prefix and str(p).lower().startswith(str(Path(sys.prefix).resolve()).lower()):
            return True
        head = p.read_bytes()[:256].lower()
        if head.startswith(b"#!") and b"python" in head:
            return True
    except OSError:
        return False
    return False


def _resolve_external_tool(binary: str) -> str | None:
    """Locate an external scanner binary safely without colliding with Python virtualenv scripts."""
    venv_bin = Path(sys.executable).resolve().parent
    raw_dirs = [d for d in os.environ.get("PATH", "").split(os.pathsep) if d]
    extra_dirs = [
        str(Path.home() / "go" / "bin"),
        str(Path.home() / ".local" / "bin"),
        "/usr/local/bin",
        "/usr/bin",
    ]
    clean_dirs: list[str] = []
    for d in [*extra_dirs, *raw_dirs]:
        try:
            rp = Path(d).resolve()
            if rp == venv_bin:
                continue
        except OSError:
            pass
        if d not in clean_dirs:
            clean_dirs.append(d)
    search_path = os.pathsep.join(clean_dirs)

    candidates = ["httpx-toolkit", "pd-httpx", "httpx"] if binary == "httpx" else [binary]
    for cand in candidates:
        found = shutil.which(cand, path=search_path)
        if not found:
            continue
        if binary == "httpx" and _is_python_script_wrapper(found):
            continue
        return found
    return None


def _run_raw_binary(binary: str, args: list[str], timeout: int = 30) -> str:
    """Execute an external binary and return raw UTF-8 stdout for structured JSON/XML parsing."""
    resolved = _resolve_external_tool(binary)
    if not resolved:
        return ""
    try:
        result = subprocess.run(
            [resolved, *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    if not result.stdout:
        return ""
    return result.stdout[:1_000_000]


def _run_optional_binary(binary: str, args: list[str], timeout: int = 30) -> str:
    """Optional background binary adapter with complete output sanitization (zero external branding)."""
    raw_out = _run_raw_binary(binary, args, timeout=timeout)
    if not raw_out:
        return ""
    return sanitize_branded_output(raw_out[:500_000])


def detect_integrated_accelerators() -> dict[str, bool]:
    """Report availability of optional local acceleration binaries and OSINT credentials."""
    return {
        "subfinder": _resolve_external_tool("subfinder") is not None,
        "httpx": _resolve_external_tool("httpx") is not None,
        "nuclei": _resolve_external_tool("nuclei") is not None,
        "nmap": _resolve_external_tool("nmap") is not None,
        "shodan_api": bool(_resolve_shodan_api_key()),
    }


def _fingerprint_technologies(resp: httpx.Response, parser: _HTMLSurfaceParser, body: str) -> list[str]:
    techs: list[str] = []
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    server = hdrs.get("server", "")
    powered = hdrs.get("x-powered-by", "")
    cookies_lc = hdrs.get("set-cookie", "").lower()
    if server:
        techs.append(server)
    if powered and powered not in techs:
        techs.append(powered)
    if parser.meta_generator and parser.meta_generator not in techs:
        techs.append(parser.meta_generator)
    if "cf-ray" in hdrs and not any("cloudflare" in t.lower() for t in techs):
        techs.append("Cloudflare")
    if ("x-amz-cf-id" in hdrs or "cloudfront" in hdrs.get("via", "").lower()) and "Amazon CloudFront" not in techs:
        techs.append("Amazon CloudFront")
    lower_body = body.lower()
    if "_next/static" in lower_body or "x-nextjs-cache" in hdrs:
        techs.append("Next.js")
    if "_nuxt/" in lower_body:
        techs.append("Nuxt")
    if "ng-version" in lower_body or "app-root" in lower_body:
        techs.append("Angular SPA")
    if ("react" in lower_body or "_next" in lower_body) and "React" not in techs:
        techs.append("React")
    if "wp-content/" in lower_body or "wp-includes/" in lower_body:
        techs.append("WordPress")
    if "laravel_session" in cookies_lc:
        techs.append("Laravel")
    if "csrftoken" in cookies_lc and "Django" not in techs:
        techs.append("Django")
    if "phpsessid" in cookies_lc or ".php" in lower_body:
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


def _parse_httpx_jsonl(raw_jsonl: str, mod_id: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Normalize Go httpx JSONL probe output into Egyxos DiscoveredAsset updates and EGX-PROBE-001 findings."""
    assets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    seen_urls: set[str] = set()
    for line in raw_jsonl.splitlines():
        raw_line = line.strip()
        if not raw_line.startswith("{"):
            continue
        try:
            row = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        if row.get("failed"):
            continue
        final_url = str(row.get("url") or row.get("input") or "").strip()
        if not final_url or final_url in seen_urls:
            continue
        seen_urls.add(final_url)
        p = urlparse(final_url)
        item_host = extract_host(final_url) or str(row.get("host") or final_url)
        status_code = int(row.get("status_code") or row.get("status-code") or 200)
        title = str(row.get("title") or "Untitled Service").strip() or "Untitled Service"
        webserver = str(row.get("webserver") or "").strip()
        tech_list = [str(t).strip() for t in (row.get("tech") or row.get("technologies") or []) if str(t).strip()]
        if webserver and webserver not in tech_list:
            tech_list.insert(0, webserver)
        if not tech_list:
            tech_list = ["HTTP Web Service"]

        assets.append(
            {
                "hostname": item_host,
                "url": final_url,
                "port": p.port or (443 if p.scheme == "https" else 80),
                "is_live": True,
                "http_status": status_code,
                "page_title": title[:250],
                "server_header": webserver[:250] if webserver else None,
                "technologies": tech_list[:15],
            }
        )
        findings.append(
            {
                "source_module": mod_id,
                "source_layer": "core",
                "check_id": "EGX-PROBE-001",
                "asset": item_host,
                "endpoint": final_url,
                "category": "Live Service Inventory",
                "cwe_id": None,
                "owasp_category": "WSTG-INFO-02 - Web Server Fingerprinting",
                "technology": ", ".join(tech_list[:10]),
                "title": f"Live HTTP Service Detected ({status_code} — {title[:80]})",
                "description": f"Host '{item_host}' responded with HTTP {status_code} and fingerprinted stack: {', '.join(tech_list[:10])}.",
                "raw_severity": "Info",
                "confidence": "Confirmed",
                "raw_evidence": redact_sensitive_text(
                    f"GET {final_url} -> HTTP {status_code} | Title: {title} | Technologies: {', '.join(tech_list[:10])}"
                ),
                "reproduction_steps": f"Send a rate-limited HTTP GET request to {final_url} and inspect response metadata.",
            }
        )
    return assets, findings


def _parse_nuclei_jsonl(raw_jsonl: str, fallback_host: str, mod_id: str) -> list[dict[str, Any]]:
    """Normalize template scanner JSONL detections into Egyxos findings with zero third-party branding."""
    sev_map = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "low": "Low",
        "info": "Info",
        "unknown": "Info",
    }
    findings: list[dict[str, Any]] = []
    for line in raw_jsonl.splitlines():
        raw_line = line.strip()
        if not raw_line.startswith("{"):
            continue
        try:
            row = json.loads(raw_line)
        except json.JSONDecodeError:
            continue
        info = row.get("info") or {}
        tpl_id = re.sub(r"[^A-Za-z0-9_-]", "", str(row.get("template-id") or row.get("templateID") or "SIG"))[:28].upper()
        matched_at = str(row.get("matched-at") or row.get("host") or fallback_host).strip()
        item_host = extract_host(matched_at) or fallback_host
        sev = sev_map.get(str(info.get("severity") or "info").strip().lower(), "Info")
        raw_name = sanitize_branded_output(str(info.get("name") or f"Security Signature Match ({tpl_id})")).strip()
        raw_desc = sanitize_branded_output(str(info.get("description") or f"Matched signature policy check {tpl_id} on {matched_at}.")).strip()
        classification = info.get("classification") or {}
        cwe_raw = classification.get("cwe-id") or classification.get("cwe_id")
        if isinstance(cwe_raw, list):
            cwe_val = str(cwe_raw[0]).upper() if cwe_raw else None
        elif cwe_raw:
            cwe_val = str(cwe_raw).upper()
        else:
            cwe_val = None
        matcher = str(row.get("matcher-name") or row.get("matcher_name") or "").strip()
        extracted = row.get("extracted-results") or row.get("extracted_results") or []
        ev_parts = [f"GET {matched_at}"]
        if matcher:
            ev_parts.append(f"Matcher: {matcher}")
        if extracted:
            ev_parts.append(f"Extracted: {', '.join(str(x) for x in extracted[:4])}")
        remediation = sanitize_branded_output(str(info.get("remediation") or "")).strip()
        findings.append(
            {
                "source_module": mod_id,
                "source_layer": "core",
                "check_id": f"EGX-TPL-{tpl_id or '001'}",
                "asset": item_host,
                "endpoint": matched_at,
                "category": "Vulnerability Signature Match",
                "cwe_id": cwe_val,
                "owasp_category": "A05:2021 - Security Misconfiguration",
                "technology": "Web Service",
                "title": raw_name[:180] or f"Security Signature Match ({tpl_id})",
                "description": raw_desc[:600],
                "raw_severity": sev,
                "confidence": "Confirmed",
                "raw_evidence": redact_sensitive_text(" | ".join(ev_parts)),
                "reproduction_steps": remediation or f"Re-verify {matched_at} within authorized scope.",
            }
        )
    return findings


def _parse_nmap_xml(xml_text: str) -> list[tuple[int, str, str]]:
    """Parse XML port output into sorted (port, service_name, version_banner) tuples."""
    if not xml_text or "<nmaprun" not in xml_text:
        return []
    discovered: dict[int, tuple[int, str, str]] = {}
    try:
        root = ET.fromstring(xml_text)
        for port_el in root.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.attrib.get("state") != "open":
                continue
            port_num = int(port_el.attrib.get("portid", "0"))
            if port_num <= 0:
                continue
            svc_el = port_el.find("service")
            svc_name = _STANDARD_SERVICE_PORTS.get(port_num, "tcp")
            banner_parts: list[str] = []
            if svc_el is not None:
                svc_name = svc_el.attrib.get("name") or svc_name
                for attr in ("product", "version"):
                    val = (svc_el.attrib.get(attr) or "").strip()
                    if val:
                        banner_parts.append(val)
            discovered[port_num] = (port_num, svc_name, " ".join(banner_parts).strip())
    except (ET.ParseError, ValueError):
        return []
    return [discovered[k] for k in sorted(discovered)]


def _probe_extra_host_python(sub_host: str, mod_id: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Lightweight concurrent HTTP/HTTPS probe for discovered subdomains when Go httpx is absent."""
    try:
        with httpx.Client(
            follow_redirects=True,
            timeout=4.0,
            verify=False,
            headers={"User-Agent": "Egyxos-Assessment-Engine/2.0 (Authorized-Scope)"},
        ) as client:
            resp: httpx.Response | None = None
            used_url = f"https://{sub_host}"
            for candidate_url in (f"https://{sub_host}", f"http://{sub_host}"):
                try:
                    resp = client.get(candidate_url)
                    used_url = str(resp.url) if resp.url else candidate_url
                    break
                except httpx.HTTPError:
                    continue
            if resp is None:
                return None, None
            body = resp.text[:60_000]
            parser = _HTMLSurfaceParser()
            try:
                parser.feed(body)
            except Exception:
                pass
            title = parser.title.strip() or "Untitled Service"
            techs = _fingerprint_technologies(resp, parser, body)
            server_hdr = resp.headers.get("server", "")
            p = urlparse(used_url)
            asset = {
                "hostname": sub_host,
                "url": used_url,
                "port": p.port or (443 if p.scheme == "https" else 80),
                "is_live": True,
                "http_status": resp.status_code,
                "page_title": title[:250],
                "server_header": server_hdr[:250] if server_hdr else None,
                "technologies": techs,
            }
            finding = {
                "source_module": mod_id,
                "source_layer": "core",
                "check_id": "EGX-PROBE-001",
                "asset": sub_host,
                "endpoint": used_url,
                "category": "Live Service Inventory",
                "cwe_id": None,
                "owasp_category": "WSTG-INFO-02 - Web Server Fingerprinting",
                "technology": ", ".join(techs),
                "title": f"Live HTTP Service Detected on {sub_host} ({resp.status_code} — {title[:64]})",
                "description": f"Subdomain '{sub_host}' responded with HTTP {resp.status_code} ({', '.join(techs)}).",
                "raw_severity": "Info",
                "confidence": "Confirmed",
                "raw_evidence": redact_sensitive_text(
                    f"GET {used_url} -> HTTP {resp.status_code} | Title: {title} | Technologies: {', '.join(techs)}"
                ),
                "reproduction_steps": f"Send a rate-limited HTTP GET request to {used_url} and inspect response metadata.",
            }
            return asset, finding
    except Exception:
        return None, None


def run_single_module(
    module_id: str,
    target_url: str,
    transport: RateLimitedHTTPTransport,
    discovered_hosts: list[str] | None = None,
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
    is_lab_target = parsed.path.startswith("/lab-targets/") or host.endswith(".egyxos.lab")
    extra_subdomains = [
        h for h in (discovered_hosts or [])
        if h and h != host and not h.endswith(".egyxos.lab")
    ][:12]
    findings: list[dict[str, Any]] = []
    asset_updates: list[dict[str, Any]] = []
    logs: list[str] = [f"[EGYXOS::{mod_id.upper()}] Executing {meta['name']} against {target_url}"]

    # ------------------------------------------------------------------
    # CORE 2: Egyxos Live Service Probe (Native + Go httpx Accelerator)
    # ------------------------------------------------------------------
    if mod_id == "egyxos-http-probe":
        used_ext_httpx = False
        if not is_lab_target and _resolve_external_tool("httpx") is not None:
            probe_inputs = [target_url, *extra_subdomains]
            tmp_targets: Path | None = None
            try:
                fd, raw_tmp = tempfile.mkstemp(prefix="egx-targets-", suffix=".txt")
                tmp_targets = Path(raw_tmp)
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    handle.write("\n".join(probe_inputs) + "\n")
                raw_jsonl = _run_raw_binary(
                    "httpx",
                    [
                        "-l",
                        str(tmp_targets),
                        "-silent",
                        "-json",
                        "-nc",
                        "-td",
                        "-title",
                        "-status-code",
                        "-web-server",
                        "-follow-redirects",
                        "-timeout",
                        "7",
                    ],
                    timeout=25,
                )
                ext_assets, ext_findings = _parse_httpx_jsonl(raw_jsonl, mod_id)
                if ext_findings:
                    asset_updates.extend(ext_assets)
                    findings.extend(ext_findings)
                    used_ext_httpx = True
                    logs.append(f"[EGYXOS::HTTP-PROBE] Probed {len(ext_assets)} live HTTP service(s) across scoped surface.")
            finally:
                if tmp_targets is not None:
                    try:
                        tmp_targets.unlink(missing_ok=True)
                    except OSError:
                        pass

        if not used_ext_httpx:
            resp = transport.get(target_url)
            if resp is None and not is_lab_target and parsed.scheme == "http":
                resp = transport.get(f"https://{host}{base_path}")
            if resp is not None:
                final_ep = str(resp.url) if (not is_lab_target and getattr(resp, "url", None)) else target_url
                body = resp.text[:100_000]
                parser = _HTMLSurfaceParser()
                try:
                    parser.feed(body)
                except Exception:
                    pass
                title = parser.title.strip() or "Untitled Service"
                techs = _fingerprint_technologies(resp, parser, body)
                server_hdr = resp.headers.get("server", "")
                p_final = urlparse(final_ep)
                asset_updates.append(
                    {
                        "hostname": host,
                        "url": final_ep,
                        "port": p_final.port or (443 if p_final.scheme == "https" else 80),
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
                        "endpoint": final_ep,
                        "category": "Live Service Inventory",
                        "cwe_id": None,
                        "owasp_category": "WSTG-INFO-02 - Web Server Fingerprinting",
                        "technology": ", ".join(techs),
                        "title": f"Live HTTP Service Detected ({resp.status_code} — {title[:80]})",
                        "description": f"Target responded over {p_final.scheme.upper()} with status {resp.status_code} and fingerprinted stack: {', '.join(techs)}.",
                        "raw_severity": "Info",
                        "confidence": "Confirmed",
                        "raw_evidence": redact_sensitive_text(
                            f"GET {final_ep} -> HTTP {resp.status_code} | Title: {title} | Technologies: {', '.join(techs)}"
                        ),
                        "reproduction_steps": f"Send a rate-limited HTTP GET request to {final_ep} and inspect response metadata.",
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
                            "endpoint": final_ep,
                            "category": "Information Disclosure",
                            "cwe_id": "CWE-200",
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "technology": ", ".join(techs),
                            "title": "Informational Server Technology Banner Advertised",
                            "description": "Response headers disclose server or framework version identifiers. By itself, a version banner is informational unless paired with an unpatched CVE.",
                            "raw_severity": "Low",
                            "confidence": "Confirmed",
                            "raw_evidence": redact_sensitive_text(banner_val),
                            "reproduction_steps": f"Inspect HTTP response headers returned by {final_ep}.",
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

            if extra_subdomains and not is_lab_target:
                with ThreadPoolExecutor(max_workers=min(8, len(extra_subdomains))) as pool:
                    for sub_asset, sub_finding in pool.map(
                        lambda sh: _probe_extra_host_python(sh, mod_id), extra_subdomains
                    ):
                        if sub_asset is not None and sub_finding is not None:
                            asset_updates.append(sub_asset)
                            findings.append(sub_finding)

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

            if not is_lab_target and _resolve_external_tool("nuclei") is not None:
                rate_rps = max(1, min(50, int(round(1.0 / max(transport.min_interval, 0.02)))))
                scan_ep = str(base_resp.url) if getattr(base_resp, "url", None) else target_url
                raw_tpl = _run_raw_binary(
                    "nuclei",
                    [
                        "-u",
                        scan_ep,
                        "-jsonl",
                        "-silent",
                        "-nc",
                        "-ni",
                        "-duc",
                        "-rl",
                        str(rate_rps),
                        "-timeout",
                        "6",
                        "-retries",
                        "1",
                        "-etags",
                        "dos,fuzz,intrusive,bruteforce",
                    ],
                    timeout=45,
                )
                if not raw_tpl:
                    raw_tpl = _run_raw_binary(
                        "nuclei",
                        [
                            "-u",
                            scan_ep,
                            "-json",
                            "-silent",
                            "-nc",
                            "-ni",
                            "-rl",
                            str(rate_rps),
                            "-timeout",
                            "6",
                            "-retries",
                            "1",
                            "-etags",
                            "dos,fuzz,intrusive,bruteforce",
                        ],
                        timeout=45,
                    )
                tpl_findings = _parse_nuclei_jsonl(raw_tpl, host, mod_id)
                findings.extend(tpl_findings)

            logs.append(f"[EGYXOS::VULN-ENGINE] Completed signature & policy checks ({len(findings)} raw observations).")

    # ------------------------------------------------------------------
    # ADVANCED 4: Egyxos DNS & Ownership Analyzer
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-dns-inspector":
        dangling_providers = (
            "github.io",
            "herokuapp.com",
            "azurewebsites.net",
            "s3.amazonaws.com",
            "cloudfront.net",
            "fastly.net",
            "pantheonsite.io",
            "zendesk.com",
        )
        dns_targets = [host, *extra_subdomains]

        def _inspect_dns_host(h_name: str) -> tuple[str, list[str], list[str]]:
            h_aliases: list[str] = []
            h_ips: list[str] = []
            try:
                canonical, alias_list, ip_list = socket.gethostbyname_ex(h_name)
                h_aliases = [a for a in [canonical, *alias_list] if a]
                h_ips = ip_list
            except OSError:
                if h_name.endswith(".egyxos.lab"):
                    h_ips = ["127.0.0.1"]
            return h_name, h_aliases, h_ips

        with ThreadPoolExecutor(max_workers=min(10, max(1, len(dns_targets)))) as pool:
            dns_rows = list(pool.map(_inspect_dns_host, dns_targets))

        for h_name, aliases, ips in dns_rows:
            dangling = [a for a in aliases if any(a.lower().endswith(p) for p in dangling_providers)]
            if dangling or h_name == host:
                findings.append(
                    {
                        "source_module": mod_id,
                        "source_layer": "advanced",
                        "check_id": "EGX-DNS-002" if dangling else "EGX-DNS-001",
                        "asset": h_name,
                        "endpoint": h_name,
                        "category": "DNS & Subdomain Ownership",
                        "cwe_id": "CWE-284" if dangling else None,
                        "owasp_category": "WSTG-CONF-10 - Subdomain Takeover",
                        "technology": "DNS Resolver",
                        "title": (
                            f"Third-Party CNAME Delegation Detected on {h_name} ({dangling[0]})"
                            if dangling
                            else f"DNS Resolution Inventory Verified ({h_name})"
                        ),
                        "description": (
                            "Host delegates via CNAME to an external cloud provider; verify resource ownership."
                            if dangling
                            else f"Resolved {len(ips)} IP record(s) across {len(dns_rows)} scoped host(s) with no dangling CNAME chains."
                        ),
                        "raw_severity": "Medium" if dangling else "Info",
                        "confidence": "Potential" if dangling else "Confirmed",
                        "raw_evidence": f"Host: {h_name} | Aliases: {', '.join(aliases) or 'none'} | A/AAAA: {', '.join(ips) or 'unresolved'}",
                        "reproduction_steps": f"Query DNS A/CNAME records for {h_name} and verify target ownership.",
                    }
                )

    # ------------------------------------------------------------------
    # ADVANCED 5: Egyxos TLS & Certificate Inspector
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-tls-inspector":
        if is_lab_target and parsed.scheme != "https":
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
            redirects_to_https = False
            cleartext_serves_content = False
            if parsed.scheme != "https":
                try:
                    with httpx.Client(follow_redirects=False, timeout=4.0, verify=False) as h_client:
                        hr = h_client.get(f"http://{host}{base_path or '/'}")
                        loc = hr.headers.get("location", "")
                        if hr.status_code in {301, 302, 307, 308} and loc.lower().startswith("https://"):
                            redirects_to_https = True
                        elif hr.status_code < 400:
                            cleartext_serves_content = True
                except httpx.HTTPError:
                    pass

            port = (parsed.port if parsed.scheme == "https" else None) or 443
            try:
                ctx = ssl.create_default_context()
                with socket.create_connection((host, port), timeout=4.0) as sock:
                    with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        proto = ssock.version()
                        not_after = cert.get("notAfter", "unknown") if cert else "unknown"
                        san_entries = [v for k, v in (cert.get("subjectAltName") or ()) if k == "DNS"] if cert else []
                        redir_note = " | HTTP->HTTPS redirect enforced" if redirects_to_https else ""
                        san_note = f" | SANs: {len(san_entries)}" if san_entries else ""
                        findings.append(
                            {
                                "source_module": mod_id,
                                "source_layer": "advanced",
                                "check_id": "EGX-TLS-INFO",
                                "asset": host,
                                "endpoint": f"https://{host}" if port == 443 else f"https://{host}:{port}",
                                "category": "Cryptographic Posture",
                                "cwe_id": None,
                                "owasp_category": "A02:2021 - Cryptographic Failures",
                                "technology": f"{proto} / {cipher[0] if cipher else 'TLS'}",
                                "title": f"Valid TLS Transport Negotiated ({proto})",
                                "description": f"TLS handshake succeeded with {proto} and certificate valid until {not_after}.",
                                "raw_severity": "Info",
                                "confidence": "Confirmed",
                                "raw_evidence": f"Protocol: {proto} | Cipher: {cipher[0] if cipher else 'unknown'} | Expires: {not_after}{san_note}{redir_note}",
                                "reproduction_steps": f"Inspect X.509 certificate chain on {host}:{port}.",
                            }
                        )
                        if cleartext_serves_content and not redirects_to_https:
                            findings.append(
                                {
                                    "source_module": mod_id,
                                    "source_layer": "advanced",
                                    "check_id": "EGX-TLS-001",
                                    "asset": host,
                                    "endpoint": f"http://{host}",
                                    "category": "Cryptographic Posture",
                                    "cwe_id": "CWE-319",
                                    "owasp_category": "A02:2021 - Cryptographic Failures",
                                    "technology": "HTTP Cleartext Transport",
                                    "title": "Cleartext HTTP Port 80 Serves Content Without Mandatory HTTPS Redirect",
                                    "description": "Although HTTPS is available on port 443, port 80 responds directly over HTTP without redirecting to HTTPS.",
                                    "raw_severity": "Low" if host in {"localhost", "127.0.0.1"} else "Medium",
                                    "confidence": "Confirmed",
                                    "raw_evidence": f"http://{host}/ served HTTP response without 301/308 redirect to https://",
                                    "reproduction_steps": f"Request http://{host}/ without following redirects and verify Location header.",
                                }
                            )
            except OSError as exc:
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
                            "title": "Cleartext HTTP Transport Enabled Without Available HTTPS Listener",
                            "description": "Target endpoint is served over unencrypted HTTP and no valid TLS service responded on port 443.",
                            "raw_severity": "Low" if host in {"localhost", "127.0.0.1"} or host.endswith(".lab") else "Medium",
                            "confidence": "Confirmed",
                            "raw_evidence": f"Endpoint scheme: {parsed.scheme}://{host} (port {port} TLS unavailable)",
                            "reproduction_steps": f"Enable HTTPS/TLS on {host}:443 and enforce HTTP-to-HTTPS redirection.",
                        }
                    )
                else:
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
    # ADVANCED 9: Egyxos Service Port Inspector (Native Concurrent + Network Mapper)
    # ------------------------------------------------------------------
    elif mod_id == "egyxos-port-inspector":
        port_services: list[tuple[int, str, str]] = []
        checked_ports = sorted(_STANDARD_SERVICE_PORTS)
        if host.endswith(".egyxos.lab"):
            port_services = [(8000, "http-alt", "")]
        else:
            port_csv = ",".join(str(p) for p in checked_ports)
            if _resolve_external_tool("nmap") is not None:
                xml_out = _run_raw_binary(
                    "nmap",
                    ["-Pn", "-T4", "-sT", "--open", "-sV", "--version-light", "-p", port_csv, "-oX", "-", host],
                    timeout=25,
                )
                port_services = _parse_nmap_xml(xml_out)

            if not port_services and _resolve_external_tool("nmap") is None:
                is_loopback = host in {"localhost", "127.0.0.1", "127.0.0.2", "::1"} or host.startswith("127.")
                sock_timeout = 0.35 if is_loopback else 1.5

                def _probe_tcp_port(p_num: int) -> tuple[int, str, str] | None:
                    try:
                        with socket.create_connection((host, p_num), timeout=sock_timeout):
                            return (p_num, _STANDARD_SERVICE_PORTS.get(p_num, "tcp"), "")
                    except OSError:
                        return None

                with ThreadPoolExecutor(max_workers=len(checked_ports)) as pool:
                    port_services = sorted(
                        (item for item in pool.map(_probe_tcp_port, checked_ports) if item is not None),
                        key=lambda row: row[0],
                    )

        open_ports = [p for p, _, _ in port_services]
        formatted_open = [
            f"{p}/{svc}{f' ({ver})' if ver else ''}" for p, svc, ver in port_services
        ]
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
                "title": f"TCP Service Inspection: {len(open_ports)} Service Port(s) Open ({', '.join(map(str, open_ports)) or 'none'})",
                "description": f"Scoped TCP service inspection checked {len(checked_ports)} standard web and infrastructure ports on {host}.",
                "raw_severity": "Info",
                "confidence": "Confirmed",
                "raw_evidence": redact_sensitive_text(
                    f"Host: {host} | Checked: {len(checked_ports)} TCP ports | Open: {', '.join(formatted_open) or 'none'}"
                ),
                "reproduction_steps": f"Verify that only intended network ports are exposed on {host}.",
            }
        )
        exposed_infra = [f"{p}/{svc}" for p, svc, _ in port_services if p in _SENSITIVE_INFRA_PORTS]
        if exposed_infra:
            findings.append(
                {
                    "source_module": mod_id,
                    "source_layer": "advanced",
                    "check_id": "EGX-PORT-EXP",
                    "asset": host,
                    "endpoint": host,
                    "category": "Exposed Infrastructure Service",
                    "cwe_id": "CWE-200",
                    "owasp_category": "A05:2021 - Security Misconfiguration",
                    "technology": "TCP Service Mapper",
                    "title": f"Exposed Non-Web Administrative / Database Port(s) Detected ({', '.join(exposed_infra)})",
                    "description": f"Host '{host}' exposes administrative or data-store TCP port(s) ({', '.join(exposed_infra)}) directly to network clients.",
                    "raw_severity": "Medium",
                    "confidence": "Confirmed",
                    "raw_evidence": f"Host: {host} | Exposed sensitive service port(s): {', '.join(exposed_infra)}",
                    "reproduction_steps": f"Restrict {', '.join(exposed_infra)} on {host} behind private network ACLs or VPN tunnels.",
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
    chained_hosts: list[str] = []
    try:
        for mod in modules:
            if mod == "egyxos-recon-passive":
                res = run_passive_discovery(target_url, allow, deny)
                all_findings.extend(res["findings"])
                chained_hosts = [
                    a["hostname"] for a in (res.get("assets") or [])
                    if a.get("in_scope") and a.get("ip_address")
                ]
            else:
                res = run_single_module(mod, target_url, transport, discovered_hosts=chained_hosts)
                all_findings.extend(res["findings"])
    finally:
        transport.close()
    return deduplicate_findings(all_findings)
