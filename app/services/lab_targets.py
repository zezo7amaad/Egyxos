"""
Isolated local benchmark target simulations for DVWA and OWASP Juice Shop (Section 3.6).
Mounted strictly on loopback under /lab-targets/* when LAB_MODE=true so university
demonstrations and automated pytest benchmarks execute 100% real HTTP requests against
realistic vulnerable + decoy endpoints even without external Docker containers running.
"""

from html import escape
from typing import Any

from fastapi import APIRouter, Query, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

lab_router = APIRouter(prefix="/lab-targets", tags=["Isolated Lab Benchmark Targets"])

# Documented Ground-Truth Catalog for Precision / Recall / FPR Evaluation (Table 3)
BENCHMARK_GROUND_TRUTH: dict[str, dict[str, Any]] = {
    "dvwa": {
        "name": "Damn Vulnerable Web Application (DVWA — Local Lab Profile)",
        "target_url": "http://local.egyxos.lab/lab-targets/dvwa",
        "true_vulnerabilities": [
            {
                "check_id": "EGX-COOKIE-001",
                "title": "Session Cookie Missing HttpOnly and SameSite Flags",
                "category": "Session Management",
                "severity": "Medium",
            },
            {
                "check_id": "EGX-HDR-001",
                "title": "Missing Content-Security-Policy and Frame-Ancestors Protection",
                "category": "Security Misconfiguration",
                "severity": "Medium",
            },
            {
                "check_id": "EGX-EXP-001",
                "title": "Exposed Database Setup / Installation Endpoint (/setup.php)",
                "category": "Sensitive Exposure",
                "severity": "High",
            },
            {
                "check_id": "EGX-EXP-002",
                "title": "Exposed Configuration Backup Artifact (/config/config.inc.php.bak)",
                "category": "Sensitive Exposure",
                "severity": "Critical",
            },
            {
                "check_id": "EGX-XSS-001",
                "title": "Unencoded Input Reflection in HTML Response (/vulnerabilities/xss_r/)",
                "category": "Injection Surface",
                "severity": "High",
            },
            {
                "check_id": "EGX-SQLI-001",
                "title": "Database SQL Syntax Error Disclosure (/vulnerabilities/sqli/)",
                "category": "Injection Surface",
                "severity": "Critical",
            },
        ],
        "benign_decoys": [
            "EGX-INFO-BANNER",
            "EGX-INFO-ROBOTS",
            "EGX-FP-CHANGELOG",
        ],
    },
    "juice-shop": {
        "name": "OWASP Juice Shop (Modern SPA/API — Local Lab Profile)",
        "target_url": "http://local.egyxos.lab/lab-targets/juice-shop",
        "true_vulnerabilities": [
            {
                "check_id": "EGX-HDR-001",
                "title": "Missing Content-Security-Policy and Frame-Ancestors Protection",
                "category": "Security Misconfiguration",
                "severity": "Medium",
            },
            {
                "check_id": "EGX-CORS-001",
                "title": "Permissive Wildcard Cross-Origin Resource Sharing (CORS) Policy",
                "category": "Security Misconfiguration",
                "severity": "Medium",
            },
            {
                "check_id": "EGX-EXP-003",
                "title": "Public Directory Listing Enabled on File Share (/ftp)",
                "category": "Sensitive Exposure",
                "severity": "High",
            },
            {
                "check_id": "EGX-API-001",
                "title": "Unauthenticated OpenAPI Specification Exposed (/api-docs/swagger.json)",
                "category": "API Surface Exposure",
                "severity": "Medium",
            },
            {
                "check_id": "EGX-EXP-004",
                "title": "Unauthenticated Prometheus Operational Metrics Exposed (/metrics)",
                "category": "Sensitive Exposure",
                "severity": "Medium",
            },
            {
                "check_id": "EGX-SQLI-001",
                "title": "Database SQL Syntax Error Disclosure (/rest/products/search)",
                "category": "Injection Surface",
                "severity": "Critical",
            },
        ],
        "benign_decoys": [
            "EGX-INFO-BANNER",
            "EGX-INFO-ROBOTS",
            "EGX-FP-SECURITYTXT",
        ],
    },
}


# ---------------------------------------------------------------------------
# Profile 1: DVWA Simulated Endpoints
# ---------------------------------------------------------------------------
@lab_router.get("/dvwa")
@lab_router.get("/dvwa/")
def dvwa_home(response: Response) -> HTMLResponse:
    html = """<!doctype html>
<html lang="en">
<head><title>Login :: Damn Vulnerable Web Application (DVWA)</title>
<meta name="generator" content="DVWA 2.4 Lab">
</head>
<body>
  <h1>Damn Vulnerable Web Application (DVWA)</h1>
  <nav>
    <a href="/lab-targets/dvwa/login.php">Login</a>
    <a href="/lab-targets/dvwa/setup.php">Setup / Reset DB</a>
    <a href="/lab-targets/dvwa/vulnerabilities/xss_r/?name=guest">Reflected Check</a>
    <a href="/lab-targets/dvwa/vulnerabilities/sqli/?id=1">User Lookup</a>
    <a href="/lab-targets/dvwa/docs/changelog.txt">Release Notes</a>
  </nav>
  <form action="/lab-targets/dvwa/login.php" method="post">
    <input type="text" name="username">
    <input type="password" name="password">
  </form>
</body></html>"""
    res = HTMLResponse(content=html)
    res.headers["Server"] = "Apache/2.4.57 (Debian)"
    res.headers["X-Powered-By"] = "PHP/8.2.11"
    # Intentionally missing HttpOnly, Secure, SameSite, CSP, X-Frame-Options
    res.headers["Set-Cookie"] = "PHPSESSID=dvwa9f8a7b6c5d4e3f2a1b0c; path=/; security=low"
    return res


@lab_router.get("/dvwa/robots.txt")
def dvwa_robots() -> PlainTextResponse:
    return PlainTextResponse(
        "User-agent: *\nDisallow: /config/\nDisallow: /setup.php\nDisallow: /docs/\n",
        headers={"Server": "Apache/2.4.57 (Debian)"},
    )


@lab_router.get("/dvwa/setup.php")
def dvwa_setup() -> HTMLResponse:
    return HTMLResponse(
        "<html><head><title>DVWA Database Setup</title></head>"
        "<body><h2>Database Setup Wizard</h2><p>Click below to create or reset the MySQL database schema.</p>"
        "<button>Create / Reset Database</button></body></html>",
        headers={"Server": "Apache/2.4.57 (Debian)", "X-Powered-By": "PHP/8.2.11"},
    )


@lab_router.get("/dvwa/config/config.inc.php.bak")
def dvwa_config_backup() -> PlainTextResponse:
    return PlainTextResponse(
        "<?php\n$_DVWA = array();\n$_DVWA['db_server'] = '127.0.0.1';\n"
        "$_DVWA['db_database'] = 'dvwa';\n$_DVWA['db_user'] = 'dvwa_app';\n"
        "$_DVWA['db_password'] = 'lab_synthetic_secret_not_real';\n?>\n",
        headers={"Server": "Apache/2.4.57 (Debian)"},
    )


@lab_router.get("/dvwa/vulnerabilities/xss_r/")
def dvwa_xss_reflected(name: str = Query(default="guest")) -> HTMLResponse:
    # Deliberately reflects harmless alphanumeric test marker unencoded while escaping <script>
    if "<script" in name.lower():
        safe = escape(name)
    else:
        safe = name
    return HTMLResponse(
        f"<html><head><title>DVWA :: Reflected Surface</title></head>"
        f"<body><div class='vuln-box'>Hello {safe}</div></body></html>",
        headers={"Server": "Apache/2.4.57 (Debian)"},
    )


@lab_router.get("/dvwa/vulnerabilities/sqli/")
def dvwa_sqli(id: str = Query(default="1")) -> HTMLResponse:
    if "'" in id or '"' in id:
        return HTMLResponse(
            "<html><body><pre>Fatal error: Uncaught mysqli_sql_exception: "
            "You have an error in your SQL syntax; check the manual that corresponds "
            "to your MariaDB server version for the right syntax to use near '''' at line 1</pre></body></html>",
            status_code=500,
            headers={"Server": "Apache/2.4.57 (Debian)"},
        )
    return HTMLResponse(
        f"<html><body><pre>ID: {escape(id)} | First name: admin | Surname: admin</pre></body></html>",
        headers={"Server": "Apache/2.4.57 (Debian)"},
    )


@lab_router.get("/dvwa/docs/changelog.txt")
def dvwa_changelog() -> PlainTextResponse:
    # Benign public documentation decoy (commonly triggers noisy naive scanner rules)
    return PlainTextResponse(
        "DVWA Release Notes v2.4\n- Updated PHP 8.2 compatibility\n- Educational lab training target.\n",
        headers={"Server": "Apache/2.4.57 (Debian)"},
    )


# ---------------------------------------------------------------------------
# Profile 2: OWASP Juice Shop Simulated Endpoints
# ---------------------------------------------------------------------------
@lab_router.get("/juice-shop")
@lab_router.get("/juice-shop/")
def juice_shop_home() -> HTMLResponse:
    html = """<!doctype html>
<html lang="en">
<head><title>OWASP Juice Shop</title></head>
<body>
  <app-root ng-version="17.3.0">
    <h1>OWASP Juice Shop</h1>
    <a href="/lab-targets/juice-shop/ftp">Customer Documents</a>
    <a href="/lab-targets/juice-shop/api-docs/swagger.json">API Spec</a>
    <a href="/lab-targets/juice-shop/rest/products/search?q=apple">Product Search API</a>
    <a href="/lab-targets/juice-shop/.well-known/security.txt">Security Policy</a>
  </app-root>
  <script src="/lab-targets/juice-shop/main.bundle.js"></script>
</body></html>"""
    res = HTMLResponse(content=html)
    res.headers["Server"] = "Express"
    res.headers["X-Powered-By"] = "Express"
    res.headers["Access-Control-Allow-Origin"] = "*"
    res.headers["X-Recruiting"] = "/#/jobs"
    return res


@lab_router.get("/juice-shop/robots.txt")
def juice_shop_robots() -> PlainTextResponse:
    return PlainTextResponse(
        "User-agent: *\nDisallow: /ftp\n",
        headers={"Server": "Express", "Access-Control-Allow-Origin": "*"},
    )


@lab_router.get("/juice-shop/ftp")
def juice_shop_ftp() -> HTMLResponse:
    return HTMLResponse(
        "<html><head><title>Index of /ftp</title></head>"
        "<body><h1>listing directory /ftp</h1><ul>"
        "<li><a href='acquisitions.md'>acquisitions.md</a></li>"
        "<li><a href='coupons_2013.md.bak'>coupons_2013.md.bak</a></li>"
        "<li><a href='package.json.bak'>package.json.bak</a></li>"
        "</ul></body></html>",
        headers={"Server": "Express", "Access-Control-Allow-Origin": "*"},
    )


@lab_router.get("/juice-shop/api-docs/swagger.json")
def juice_shop_swagger() -> JSONResponse:
    return JSONResponse(
        {
            "openapi": "3.0.1",
            "info": {"title": "OWASP Juice Shop REST API", "version": "16.0.0"},
            "paths": {
                "/rest/products/search": {"get": {"summary": "Search product catalog"}},
                "/rest/user/login": {"post": {"summary": "Authenticate customer account"}},
                "/api/Users": {"get": {"summary": "List user directory"}},
            },
        },
        headers={"Server": "Express", "Access-Control-Allow-Origin": "*"},
    )


@lab_router.get("/juice-shop/metrics")
def juice_shop_metrics() -> PlainTextResponse:
    return PlainTextResponse(
        "# HELP process_cpu_user_seconds_total Total user CPU time spent in seconds.\n"
        "# TYPE process_cpu_user_seconds_total counter\n"
        "process_cpu_user_seconds_total 4.182\n"
        "juiceshop_orders_placed_total 42\n",
        headers={"Server": "Express", "Access-Control-Allow-Origin": "*"},
    )


@lab_router.get("/juice-shop/rest/products/search")
def juice_shop_search(q: str = Query(default="apple")) -> JSONResponse:
    if "'" in q or '"' in q:
        return JSONResponse(
            {
                "error": {
                    "message": "SQLITE_ERROR: near \"'\": syntax error in SELECT * FROM Products WHERE name LIKE '%'",
                    "code": "SQLITE_ERROR",
                }
            },
            status_code=500,
            headers={"Server": "Express", "Access-Control-Allow-Origin": "*"},
        )
    return JSONResponse(
        {"status": "success", "data": [{"id": 1, "name": "Apple Juice (1000ml)", "price": 1.99}]},
        headers={"Server": "Express", "Access-Control-Allow-Origin": "*"},
    )


@lab_router.get("/juice-shop/.well-known/security.txt")
def juice_shop_security_txt() -> PlainTextResponse:
    # Benign well-known security contact file (informational decoy, NOT a vulnerability!)
    return PlainTextResponse(
        "Contact: mailto:security@juice-sh.op\nExpires: 2028-12-31T00:00:00.000Z\nPreferred-Languages: en\n",
        headers={"Server": "Express"},
    )
