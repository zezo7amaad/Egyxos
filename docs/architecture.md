# Egyxos System Architecture (v2.0)

## 1. Architectural Overview

**Egyxos** (*An AI-Assisted Web Reconnaissance and Vulnerability Assessment Platform*) implements a layered, scope-governed security assessment architecture in **Python 3.11+ / FastAPI / Pydantic / SQLAlchemy** accompanied by an offline-capable, WCAG 2.2 Level AA accessible multi-view web console and CLI (`python -m app.cli`).

The system separates **Core Academic Capabilities** (fulfilling 100% of the TM471A specification) from **Optional Advanced Integrated Modules** so that the core academic workflow remains simple, deterministic, and easy to demonstrate while advanced reconnaissance, crawling, policy auditing, and playbook advisory capabilities remain available on demand.

```mermaid
flowchart TD
  UI["Egyxos Accessible Web Console & CLI"] --> API["FastAPI REST API (/api/v1/*)"]
  API --> GOV["Scope & Approval Governance Engine (Allow/Deny + Auth Ref)"]
  API --> AUDIT["Tamper-Evident SHA-256 Hash-Chained Audit Log"]
  GOV -->|Validated Jobs| ORCH["Rate-Limited Assessment Orchestrator"]
  ORCH --> CORE["Layer 1: Core Academic Pipeline (Surface Recon -> Live Probe -> Vuln Engine)"]
  ORCH --> ADV["Layer 2: Optional Advanced Modules (DNS, TLS, Policy, Crawler, Path, Port, API)"]
  CORE --> NORM["Result Normaliser & SHA-256 Deduplicator"]
  ADV --> NORM
  NORM --> DB[("SQLAlchemy Relational DB (SQLite / PostgreSQL)")]
  DB --> AI["Redacted Advisory AI Triage (Gemini / Ollama / Deterministic Engine)"]
  AI --> DB
  API --> EVAL["Quantitative Benchmark Evaluator (DVWA & OWASP Juice Shop)"]
  API --> REP["Multi-Format Report Exporter (Markdown / HTML / JSON)"]
```

## 2. Two-Layer Module Architecture

### Layer 1 — Core Academic Pipeline
1. **`egyxos-recon-passive` (Egyxos Surface Recon):** Passive subdomain and hostname discovery followed by automatic allow/deny scope filtering before any active stage.
2. **`egyxos-http-probe` (Egyxos Live Service Probe):** Rate-limited HTTP/HTTPS probing, status verification, HTML title extraction, and technology stack fingerprinting.
3. **`egyxos-vuln-scanner` (Egyxos Vulnerability Engine):** Approval-gated, non-destructive signature and policy checks mapped to CWE and OWASP Top 10 categories.

### Layer 2 — Optional Advanced Integrated Capabilities
4. **`egyxos-dns-inspector` (Egyxos DNS & Ownership Analyzer):** DNS A/CNAME resolution and dangling cloud CNAME detection.
5. **`egyxos-tls-inspector` (Egyxos TLS & Certificate Inspector):** X.509 certificate chain, cipher, SAN, expiry, and cleartext transport auditing.
6. **`egyxos-header-auditor` (Egyxos Security Policy Auditor):** Deep inspection of HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORS, and cookies.
7. **`egyxos-web-crawler` (Egyxos Endpoint Crawler):** Scoped same-origin link, form, script, and route extraction.
8. **`egyxos-path-discoverer` (Egyxos Exposure Path Finder):** Approval-gated rate-limited discovery of exposed backups, configs, metrics, and setup routes.
9. **`egyxos-port-inspector` (Egyxos Service Port Inspector):** Approval-gated non-intrusive TCP web/admin service verification.
10. **`egyxos-api-analyzer` (Egyxos API & Input Surface Analyzer):** Approval-gated OpenAPI specification enumeration and harmless reflection/error checks.

## 3. Safety, Privacy & Governance Controls

- **100% Pre-Execution & Post-Discovery Scope Enforcement (`NFR1`):** Explicit `deny` rules always override `allow` rules across domains, wildcards, IPs, and CIDRs. Every passively discovered candidate hostname is re-validated before active probing.
- **Human-in-the-Loop Approval Gate (`FR8`):** Active stages pause at `PAUSED_AT_APPROVAL_GATE` until an authorized operator or supervisor records an explicit approval decision.
- **Tamper-Evident Cryptographic Audit Log (`FR14`, `NFR2`):** Every security event links to the previous entry via SHA-256 (`prev_hash -> entry_hash`) and is verifiable via `/api/v1/audit/verify`.
- **Secret Redaction & Prompt-Injection Defense (`NFR4`, `NFR5`):** Authorization tokens, Cookies, JWTs, API keys, and embedded prompt-injection directives are stripped before database storage and prior to LLM prompt construction.
- **Advisory AI + Human Override Authority (`FR10`, `FR11`):** AI triage never deletes findings or triggers scans; flagged false positives retain transparent reasoning, and human analysts hold final override authority.
