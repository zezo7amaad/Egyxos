from typing import Any

EGYXOS_MODULES: list[dict[str, Any]] = [
    # =========================================================================
    # LAYER 1: CORE ACADEMIC WORKFLOW MODULES (TM471A Report Objectives 1–4)
    # =========================================================================
    {
        "id": "egyxos-recon-passive",
        "name": "Egyxos Surface Recon",
        "layer": "core",
        "stage": "discovery",
        "category": "Passive Discovery",
        "requires_approval": False,
        "passive": True,
        "description": "Enumerates subdomains and hostnames passively using Certificate Transparency records, DNS metadata, and scoped target inventories without sending intrusive traffic.",
        "inputs": "Root domain, hostname, or authorized evaluation target URL",
        "outputs": "Candidate subdomain inventory filtered against project allow/deny scope rules",
    },
    {
        "id": "egyxos-http-probe",
        "name": "Egyxos Live Service Probe",
        "layer": "core",
        "stage": "probing",
        "category": "Live-Host Probing & Fingerprinting",
        "requires_approval": True,
        "passive": False,
        "description": "Probes scope-approved hosts over HTTP/HTTPS under configurable rate limits to identify live web services, status codes, page titles, server headers, and application technologies.",
        "inputs": "Scope-validated host list",
        "outputs": "Normalized live asset records and technology stack fingerprints",
    },
    {
        "id": "egyxos-vuln-scanner",
        "name": "Egyxos Vulnerability Engine",
        "layer": "core",
        "stage": "scanning",
        "category": "Signature & Policy Vulnerability Checks",
        "requires_approval": True,
        "passive": False,
        "description": "Executes rate-limited, non-destructive signature checks across approved live web services to detect exposed artifacts, misconfigurations, insecure session handling, and injection indicators.",
        "inputs": "Approved live web assets and severity/rate policy",
        "outputs": "Unified, deduplicated security findings with CWE/OWASP mappings and sanitized evidence",
    },
    # =========================================================================
    # LAYER 2: ADVANCED INTEGRATED MODULES (Optional Extended Capabilities)
    # =========================================================================
    {
        "id": "egyxos-dns-inspector",
        "name": "Egyxos DNS & Ownership Analyzer",
        "layer": "advanced",
        "stage": "discovery",
        "category": "DNS & Subdomain Ownership",
        "requires_approval": False,
        "passive": True,
        "description": "Inspects DNS resolution records, CNAME delegation chains, and third-party cloud service fingerprints to flag potential dangling-DNS subdomain takeover risks safely.",
        "inputs": "In-scope domain or subdomain",
        "outputs": "DNS resolution records and dangling service ownership advisories",
    },
    {
        "id": "egyxos-tls-inspector",
        "name": "Egyxos TLS & Certificate Inspector",
        "layer": "advanced",
        "stage": "discovery",
        "category": "Cryptographic & Domain Posture",
        "requires_approval": False,
        "passive": True,
        "description": "Evaluates TLS transport availability, X.509 certificate validity windows, Subject Alternative Names (SANs), and weak protocol/cleartext transport exposure.",
        "inputs": "In-scope hostname or HTTPS endpoint",
        "outputs": "Certificate posture metadata, SAN assets, and transport security findings",
    },
    {
        "id": "egyxos-header-auditor",
        "name": "Egyxos Security Policy Auditor",
        "layer": "advanced",
        "stage": "probing",
        "category": "HTTP Hardening & CORS Governance",
        "requires_approval": False,
        "passive": False,
        "description": "Performs a deep defensive audit of Content-Security-Policy, HSTS, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORS origin reflection, and cookie security flags.",
        "inputs": "In-scope web endpoint",
        "outputs": "Detailed browser-security and session-cookie hardening recommendations",
    },
    {
        "id": "egyxos-web-crawler",
        "name": "Egyxos Endpoint Crawler",
        "layer": "advanced",
        "stage": "probing",
        "category": "Application Surface Mapping",
        "requires_approval": True,
        "passive": False,
        "description": "Crawls same-origin HTML links, forms, script bundles, robots.txt directives, and embedded API routes within strict scope boundaries.",
        "inputs": "Approved live web application URL",
        "outputs": "Discovered application routes, input forms, and API endpoints",
    },
    {
        "id": "egyxos-path-discoverer",
        "name": "Egyxos Exposure Path Finder",
        "layer": "advanced",
        "stage": "scanning",
        "category": "Sensitive Artifact Discovery",
        "requires_approval": True,
        "passive": False,
        "description": "Performs rate-limited probing for exposed version-control metadata, backup configurations, debug consoles, metrics endpoints, and directory listings.",
        "inputs": "Approved live web application URL",
        "outputs": "Verified exposed file, directory, and administrative interface findings",
    },
    {
        "id": "egyxos-port-inspector",
        "name": "Egyxos Service Port Inspector",
        "layer": "advanced",
        "stage": "probing",
        "category": "Network Service Verification",
        "requires_approval": True,
        "passive": False,
        "description": "Checks common web and administrative TCP ports (80, 443, 3000, 8000, 8080, 8443) on approved hosts to map reachable web services.",
        "inputs": "Approved host or IP address",
        "outputs": "Reachable TCP service ports and banner observations",
    },
    {
        "id": "egyxos-api-analyzer",
        "name": "Egyxos API & Input Surface Analyzer",
        "layer": "advanced",
        "stage": "scanning",
        "category": "API Schema & Safe Input Validation",
        "requires_approval": True,
        "passive": False,
        "description": "Discovers OpenAPI/Swagger schemas and evaluates query endpoints using harmless, non-executable markers to identify unencoded reflection and unhandled database syntax errors.",
        "inputs": "Approved web/API target URL",
        "outputs": "API schema exposures, reflection observations, and error-handling findings",
    },
]

SECURITY_PLAYBOOKS: list[dict[str, Any]] = [
    {
        "id": "bug-bounty-triage",
        "name": "Evidence-Driven Finding Triage",
        "category": "AI Triage & Prioritization",
        "permission": "passive",
        "recommended_modules": ["egyxos-recon-passive", "egyxos-http-probe"],
        "summary": "Separates raw observations, hypotheses, false positives, and actionable vulnerabilities using sanitized evidence.",
        "rules": [
            "Analyze only assets inside the project's validated scope rules.",
            "Distinguish informational banners from exploitable security weaknesses.",
            "Never delete flagged false positives—preserve reasoning for human review.",
            "Recommend concrete server-side remediation controls mapped to OWASP/CWE.",
        ],
    },
    {
        "id": "passive-asset-discovery",
        "name": "Scoped Surface Inventory Playbook",
        "category": "Reconnaissance",
        "permission": "passive",
        "recommended_modules": ["egyxos-recon-passive", "egyxos-dns-inspector", "egyxos-tls-inspector"],
        "summary": "Maps candidate subdomains and certificates passively while blocking third-party or out-of-scope assets.",
        "rules": [
            "Enumerate only root domains backed by a written authorization reference.",
            "Filter every discovered hostname against explicit allow and deny rules.",
            "Require human approval before transitioning from passive inventory to active probing.",
        ],
    },
    {
        "id": "web-exposure-review",
        "name": "Web Hardening & Artifact Exposure Review",
        "category": "Web Security",
        "permission": "approval_required",
        "recommended_modules": ["egyxos-http-probe", "egyxos-header-auditor", "egyxos-path-discoverer", "egyxos-vuln-scanner"],
        "summary": "Evaluates security headers, session cookies, exposed backups, and administrative setup endpoints.",
        "rules": [
            "Use rate-limited read-only requests by default.",
            "Verify response bodies to avoid false positives on custom 200-OK soft-404 pages.",
            "Redact all Set-Cookie values and session identifiers from stored evidence.",
        ],
    },
    {
        "id": "api-authorization-review",
        "name": "API Schema & Access Boundary Review",
        "category": "API Security",
        "permission": "approval_required",
        "recommended_modules": ["egyxos-web-crawler", "egyxos-api-analyzer"],
        "summary": "Inspects exposed OpenAPI/Swagger specifications, CORS policies, and unauthenticated API endpoints.",
        "rules": [
            "Map documented API routes and authentication requirements passively first.",
            "Never access or modify another real user's account or private records.",
            "Validate object-level authorization only with two dedicated test accounts.",
        ],
    },
    {
        "id": "xss-reflection-review",
        "name": "Non-Destructive Reflection & Encoding Review",
        "category": "Input Validation",
        "permission": "approval_required",
        "recommended_modules": ["egyxos-web-crawler", "egyxos-api-analyzer"],
        "summary": "Checks whether benign alphanumeric markers reflect unencoded in HTML responses without injecting executable scripts.",
        "rules": [
            "Use inert, non-executable markers only—never store active payloads.",
            "Inspect Content-Type and HTML encoding context before rating severity.",
            "Label unconfirmed reflections conservatively for manual analyst verification.",
        ],
    },
    {
        "id": "sqli-error-review",
        "name": "Database Error & Query Handling Review",
        "category": "Input Validation",
        "permission": "approval_required",
        "recommended_modules": ["egyxos-api-analyzer", "egyxos-vuln-scanner"],
        "summary": "Identifies verbose SQL syntax error disclosures under controlled, read-only comparisons without extracting data.",
        "rules": [
            "Never perform data extraction, authentication bypass, or schema modification.",
            "Compare baseline vs harmless syntax-probe responses under strict rate limits.",
            "Recommend parameterized queries / prepared statements and generic error handlers.",
        ],
    },
    {
        "id": "subdomain-ownership-review",
        "name": "Dangling DNS & Service Ownership Review",
        "category": "Reconnaissance",
        "permission": "passive",
        "recommended_modules": ["egyxos-recon-passive", "egyxos-dns-inspector"],
        "summary": "Reviews CNAME chains and unclaimed third-party hosting signatures without claiming external cloud resources.",
        "rules": [
            "Confirm both the subdomain and parent zone belong to the authorized scope.",
            "Treat missing DNS targets as hypotheses requiring manual ownership verification.",
            "Do not register third-party buckets or alter DNS records without written sign-off.",
        ],
    },
    {
        "id": "executive-report-synthesis",
        "name": "Academic & Stakeholder Report Synthesis",
        "category": "Reporting",
        "permission": "reporting",
        "recommended_modules": [],
        "summary": "Transforms verified findings and audit trails into structured executive summaries and remediation roadmaps.",
        "rules": [
            "Keep raw evidence, advisory AI triage, and human reviewer decisions clearly separated.",
            "Include reproducible metadata: scope snapshot, rate limit, module versions, and stage timings.",
            "Ensure all exported artifacts are redacted of secrets and session tokens.",
        ],
    },
]

SECURITY_ACADEMY_CURRICULUM: list[dict[str, Any]] = [
    {
        "id": "mod-1-governance",
        "title": "1. Authorization & Scope Governance (NIST SP 800-115)",
        "standard": "NIST SP 800-115 / ACM Code of Ethics",
        "objective": "Ensure every security test operates under explicit written permission and automated allow/deny boundaries.",
        "practices": [
            "Record a verifiable written authorization reference before scheduling any assessment.",
            "Define explicit allowlists and override denylists (e.g., excluding third-party CDNs or production payroll hosts).",
            "Re-validate all passively discovered subdomains against scope before any active HTTP probing begins.",
            "Maintain a tamper-evident SHA-256 hash-chained audit trail of every scope check, approval, and override.",
        ],
    },
    {
        "id": "mod-2-recon",
        "title": "2. Structured Passive-to-Active Reconnaissance",
        "standard": "OWASP WSTG-INFO",
        "objective": "Map the authorized web attack surface systematically with minimum operational impact.",
        "practices": [
            "Begin with passive discovery (Certificate Transparency, DNS metadata) that sends zero packets to the target.",
            "Pause at an explicit human approval gate before active HTTP probing or signature scanning.",
            "Enforce per-target request-rate limits (RPS) to prevent accidental service degradation.",
            "Normalize discovered services into a unified asset inventory with HTTP status, title, and technology tags.",
        ],
    },
    {
        "id": "mod-3-normalization",
        "title": "3. Output Normalization & Alert Fatigue Reduction",
        "standard": "Alert Triage Research (Alahmadi et al., 2022)",
        "objective": "Consolidate heterogeneous module outputs and group duplicate detections without hiding real bugs.",
        "practices": [
            "Map every module finding into a single unified schema with CWE, OWASP Top 10, severity, and confidence.",
            "Compute deterministic SHA-256 fingerprints across host, endpoint, and check ID to merge duplicates.",
            "Preserve full transparency: flag likely false positives with reasoning rather than silently deleting them.",
        ],
    },
    {
        "id": "mod-4-ai-safety",
        "title": "4. Safe Advisory AI Triage & Prompt-Injection Defense",
        "standard": "OWASP Top 10 for LLM Applications",
        "objective": "Use pre-trained language models solely for checkable triage while defending against untrusted target content.",
        "practices": [
            "Redact Authorization headers, Cookies, JWTs, API keys, and passwords prior to AI prompt construction.",
            "Neutralize prompt-injection directives embedded inside target HTML titles, headers, or response bodies.",
            "Validate model responses against strict schemas and fall back deterministically on malformed output.",
            "Never grant the AI model permission to launch scans, modify scope rules, or execute exploitation.",
        ],
    },
    {
        "id": "mod-5-web-api",
        "title": "5. Defensive Web & API Vulnerability Verification",
        "standard": "OWASP Top 10:2021 / OWASP API Security",
        "objective": "Identify misconfigurations, exposed artifacts, and input-handling flaws using non-destructive checks.",
        "practices": [
            "Audit transport security (HSTS, TLS certificates), browser isolation headers (CSP, X-Frame-Options), and CORS.",
            "Detect exposed configuration backups, setup wizards, directory listings, and unauthenticated OpenAPI/metrics routes.",
            "Use harmless markers to observe unencoded reflection or verbose SQL syntax errors without altering target data.",
        ],
    },
    {
        "id": "mod-6-evaluation",
        "title": "6. Measuring Scanner & AI Triage Accuracy",
        "standard": "Precision & Recall Framework (Powers, 2011)",
        "objective": "Benchmark platform performance quantitatively against labeled vulnerable applications (DVWA & OWASP Juice Shop).",
        "practices": [
            "Measure Precision (TP / [TP + FP]), Recall (TP / [TP + FN]), and False-Positive Rate before and after AI triage.",
            "Report stage-by-stage execution latency (ms), workflow automation coverage, and 100% out-of-scope block rate.",
            "Document benchmark limitations honestly: lab results validate pipeline accuracy but do not generalize to all production apps.",
        ],
    },
    {
        "id": "mod-7-reporting",
        "title": "7. Accessible Reporting & Human Oversight",
        "standard": "WCAG 2.2 Level AA / Professional Reporting",
        "objective": "Deliver clear, accessible, reproducible reports where human analyst judgement has final authority.",
        "practices": [
            "Allow testers and supervisors to accept, override severity, or dismiss AI-triaged findings with logged justification.",
            "Pair every color-coded severity badge with non-color icons and text labels for WCAG 2.2 AA accessibility.",
            "Export self-contained Markdown, HTML, and JSON reports containing scope snapshots, findings, and audit logs.",
        ],
    },
]


def get_module_catalog() -> list[dict[str, Any]]:
    return [dict(item) for item in EGYXOS_MODULES]


def get_module_map() -> dict[str, dict[str, Any]]:
    return {item["id"]: dict(item) for item in EGYXOS_MODULES}


def get_playbooks() -> list[dict[str, Any]]:
    return [dict(item) for item in SECURITY_PLAYBOOKS]


def get_curriculum() -> list[dict[str, Any]]:
    return [dict(item) for item in SECURITY_ACADEMY_CURRICULUM]
