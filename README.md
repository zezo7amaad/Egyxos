<p align="center">
  <img src="assets/egyxos_pyramid_sword_transparent.png" alt="Egyxos Emblem" width="280">
</p>

<h1 align="center">Egyxos</h1>
<p align="center">
  <strong>AI-Assisted Web Reconnaissance and Vulnerability Assessment Platform</strong><br>
  Scope-Governed Orchestration · Redacted Advisory AI Triage · Quantitative DVWA &amp; OWASP Juice Shop Evaluation
</p>

---

## Overview

**Egyxos** is an AI-assisted web reconnaissance and vulnerability assessment platform built with **Python 3.11+, FastAPI, Pydantic, and SQLAlchemy**, paired with a self-contained, **WCAG 2.2 Level AA** accessible multi-view web console, a unified terminal CLI (`python -m app.cli`), and an automated quantitative benchmark suite.

Designed for the **Arab Open University — Faculty of Computer Studies (Cyber Security Department) TM471A Final Year Project**, Egyxos solves four recurring operational challenges in web security testing:
1. **Fragmented Tooling:** Automates data handoffs across passive surface discovery, live HTTP probing, technology fingerprinting, and vulnerability checks under one unified schema.
2. **Weak Scope Enforcement:** Requires a written authorization reference and enforces explicit `allow` and `deny` boundaries (`deny` always overrides `allow`) both **before** discovery and **after** passive discovery before any active packet is sent.
3. **Noisy Outputs & Alert Fatigue:** Deduplicates observations using deterministic SHA-256 fingerprints and applies advisory AI triage to flag likely false positives transparently with reasoning—never hiding or deleting raw observations.
4. **Human Oversight & Safety:** Pauses active probing and vulnerability scanning at an explicit **Human Approval Gate**, strips secrets and prompt-injection directives before AI prompts, gives human analysts final accept/override authority, and logs every action in a **SHA-256 hash-chained tamper-evident audit trail**.

---

## Architecture

```mermaid
flowchart LR
  Tester["Operator / Reviewer"] --> UI["Egyxos Web Console & CLI"]
  UI --> API["FastAPI REST API"]
  API --> Scope["Scope & Approval Engine (Allow/Deny + Auth Ref)"]
  API --> Audit["SHA-256 Tamper-Evident Audit Log"]
  Scope -->|Approved & Scoped| Orch["Rate-Limited Orchestrator"]
  Orch --> Core["Layer 1: Core Academic Pipeline"]
  Orch --> Adv["Layer 2: Optional Advanced Modules"]
  Core --> Norm["Normaliser & SHA-256 Deduplicator"]
  Adv --> Norm
  Norm --> DB[("SQLite / PostgreSQL via SQLAlchemy")]
  DB -->|Redacted & Sanitized| AI["Advisory AI Triage (Gemini / Ollama / Deterministic)"]
  AI --> DB
  DB --> Reports["Reports Exporter (Markdown / HTML / JSON)"]
```

---

## Two-Layer Functional Design

### Layer 1 — Core Academic Pipeline (Default Workflow)

| Module ID | Display Name | Stage | Approval Gate | Purpose |
| --- | --- | --- | --- | --- |
| `egyxos-recon-passive` | **Egyxos Surface Recon** | Discovery | Passive (Immediate) | Passive subdomain & Certificate Transparency discovery followed by automatic allow/deny host filtering |
| `egyxos-http-probe` | **Egyxos Live Service Probe** | Probing | Approval-Gated | Rate-limited HTTP/HTTPS probing, status & title capture, and technology stack fingerprinting |
| `egyxos-vuln-scanner` | **Egyxos Vulnerability Engine** | Scanning | Approval-Gated | Non-destructive policy & signature checks mapped to CWE and OWASP Top 10 categories |

### Layer 2 — Optional Advanced Integrated Capabilities

Available on demand via expandable wizard controls and the **Integrated Modules & Playbooks Workbench** without complicating the primary academic workflow:

| Module ID | Display Name | Stage | Approval Gate | Purpose |
| --- | --- | --- | --- | --- |
| `egyxos-dns-inspector` | **Egyxos DNS & Ownership Analyzer** | Discovery | Passive | DNS A/AAAA/CNAME resolution and dangling cloud CNAME ownership checks |
| `egyxos-tls-inspector` | **Egyxos TLS & Certificate Inspector** | Discovery | Passive | X.509 certificate chain, cipher suite, SANs, expiry, and cleartext transport audit |
| `egyxos-header-auditor` | **Egyxos Security Policy Auditor** | Probing | Safe Read-Only | Deep audit of HSTS, CSP, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORS, and cookies |
| `egyxos-web-crawler` | **Egyxos Endpoint Crawler** | Probing | Approval-Gated | Same-origin HTML link, input form, script bundle, and route extraction |
| `egyxos-path-discoverer` | **Egyxos Exposure Path Finder** | Scanning | Approval-Gated | Rate-limited discovery of exposed backups, setup scripts, VCS metadata, and metrics routes |
| `egyxos-port-inspector` | **Egyxos Service Port Inspector** | Probing | Approval-Gated | Non-intrusive TCP connectivity verification on standard web/admin ports |
| `egyxos-api-analyzer` | **Egyxos API & Input Surface Analyzer** | Scanning | Approval-Gated | OpenAPI/Swagger enumeration and harmless marker reflection & SQL syntax-error checks |

Plus **8 Advisory Security Playbooks**, a **7-Module Authorized Security Academy**, and the **Egyxos System & Safety Doctor**.

---

## Web Application Console

The self-contained web interface at `http://127.0.0.1:8000` provides 10 fully functional views:
1. **Dashboard Overview:** Live KPI metrics, 8-stage pipeline strip, 1-click **DVWA** & **OWASP Juice Shop** quick demos, pending approval gates, and WCAG non-color severity breakdown (`◆ Critical`, `▲ High`, `● Medium`, `▽ Low`, `○ Info`).
2. **Projects & Scope Rules:** Create authorized projects with written authorization references, manage dynamic `ALLOW` / `DENY` rules, test URLs in the **Live Scope Boundary Validator**, and purge project data post-assessment.
3. **New Assessment Wizard:** Clean Core Academic configuration with an expandable accordion for optional Advanced Integrated Modules and live console telemetry.
4. **Findings & Asset Inventory:** Searchable, filterable findings register + normalized live asset inventory + **Finding Inspector Drawer** comparing redacted raw evidence, advisory AI reasoning, and human accept/override decisions.
5. **Operations & Approval Gates:** Session history, per-stage millisecond execution timings, Reviewer Approve/Reject controls, and session console logs.
6. **Integrated Modules & Playbooks Workbench:** Run individual Egyxos modules within scope and consult the redacted AI Playbook Advisor.
7. **Benchmark Evaluation Lab:** One-click quantitative accuracy benchmark computing **Precision, Recall, F1-Score, False-Positive Reduction, Stage Latency, Workflow Coverage, and 100% Out-of-Scope Block Rate** across DVWA and OWASP Juice Shop.
8. **Reports & Tamper-Evident Audit Log:** Inline preview and download of **Markdown (`.md`)**, **Print-Ready HTML (`.html`)**, and **JSON (`.json`)** reports + live cryptographic **SHA-256 Audit Chain Verification**.
9. **Settings & System Doctor:** Per-target RPS rate limits, timeouts, AI provider selection, WCAG High-Contrast toggle, and 8-check System Doctor diagnostics.
10. **Academy & Documentation:** Demonstration walkthrough and 7-module authorized testing curriculum.

---

## Installation & Quick Start

### 1. Clone the Repository

```bash
git clone https://github.com/zezo7amaad/Egyxos.git
cd Egyxos
```

### 2. Create Virtual Environment & Install Dependencies

**Windows (PowerShell):**
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

**Linux / macOS:**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

### 3. Start the Web Application & API Server

```bash
python -m app.cli serve --host 127.0.0.1 --port 8000
```
*(Or directly with Uvicorn: `uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload`)*

Open **`http://127.0.0.1:8000`** in your browser.

---

## Command-Line Interface (`python -m app.cli`)

Egyxos includes an interactive terminal CLI supporting three output modes:
- `--output rich` *(default)*: Renders the exact static UTF-8 Egyxos brand header (`assets/brand_header.txt`), dynamic runtime version, and styled session telemetry.
- `--output plain` *(or `NO_COLOR=1`)*: Renders the exact static brand header and telemetry without ANSI sequences.
- `--output json`: Suppresses ASCII art and emits structured JSON metadata and results.

```bash
# Run an interactive scoped scan against the isolated DVWA or Juice Shop lab profiles
python -m app.cli scan dvwa
python -m app.cli scan juice-shop --output plain
python -m app.cli scan dvwa --output json

# Run System & Governance Doctor (8 health checks)
python -m app.cli doctor

# List all Core Academic and Advanced Integrated modules & playbooks
python -m app.cli modules
python -m app.cli playbooks

# Run full quantitative DVWA + OWASP Juice Shop accuracy benchmark
python -m app.cli benchmark
```

---

## Optional Docker Evaluation Lab

Every service in [docker-compose.yml](docker-compose.yml) binds strictly to `127.0.0.1` loopback:

```bash
docker compose up --build
```

- **Egyxos Web Console & API:** `http://127.0.0.1:8000`
- **OWASP Juice Shop:** `http://127.0.0.1:3000`
- **DVWA:** `http://127.0.0.1:8080`

---

## Configuration (`.env` / Environment Variables)

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `sqlite:///./egyxos.db` | SQLite or PostgreSQL SQLAlchemy connection URL |
| `LAB_MODE` | `true` | Enables isolated `/lab-targets/dvwa` and `/lab-targets/juice-shop` evaluation routes |
| `DEMO_MODE` | `true` | Clean diagnostic fallback when an offline loopback target has no listener |
| `DEFAULT_RATE_LIMIT_RPS` | `5.0` | Per-target request-rate limit (`NFR3`) |
| `REQUEST_TIMEOUT_SECONDS` | `10.0` | Per-request HTTP timeout |
| `GEMINI_API_KEY` | unset | Optional Google Gemini API key for cloud LLM triage |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Gemini model identifier |
| `OLLAMA_URL` | unset | Optional local Ollama endpoint (e.g., `http://127.0.0.1:11434`) |
| `OLLAMA_MODEL` | `llama3.2` | Local Ollama model identifier |
| `REPORTS_DIR` | `reports` | Directory for exported Markdown, HTML, and JSON reports |

---

## Repository Structure

```text
Egyxos/
├── app/
│   ├── cli.py                       # Unified Egyxos CLI (rich / plain / json modes)
│   ├── main.py                      # FastAPI REST API & lifecycle bootstrap
│   ├── core/
│   │   ├── branding.py              # Byte-exact UTF-8 static brand header loader
│   │   ├── config.py                # Environment & runtime settings
│   │   ├── database.py              # SQLAlchemy engine & session management
│   │   └── governance.py            # Allow/deny scope validator, redaction & SHA-256 audit chain
│   ├── models/
│   │   └── assessment.py            # Relational ORM entities (Projects, Rules, Scans, Assets, Findings, Audit)
│   ├── schemas/
│   │   └── assessment.py            # Pydantic request/response validation schemas
│   ├── services/
│   │   ├── ai_analyzer.py           # Redacted AI triage (Gemini / Ollama / Deterministic v2) & playbooks
│   │   ├── catalog.py               # 10 integrated modules, 8 playbooks & 7-module academy
│   │   ├── diagnostics.py           # Egyxos System & Safety Doctor
│   │   ├── evaluator.py             # Precision / Recall / FPR benchmark engine
│   │   ├── lab_targets.py           # Isolated local DVWA & OWASP Juice Shop evaluation profiles
│   │   ├── orchestrator.py          # Rate-limited passive & active execution engines + deduplicator
│   │   └── reporter.py              # Branded Markdown, HTML & JSON report exporter
│   └── dashboard/
│       ├── templates/index.html     # WCAG 2.2 AA multi-view web console
│       └── static/                  # Self-contained offline CSS & JS application controller
├── assets/
│   ├── brand_header.txt             # Fixed UTF-8 ASCII/Unicode brand header asset
│   ├── logo.svg                     # Vector emblem
│   └── egyxos_pyramid_sword_transparent.png
├── docs/
│   ├── architecture.md              # Layered architecture & governance reference
│   └── dashboard-api.md             # Companion TypeScript dashboard API notes
├── src/                             # Companion TypeScript CLI modules (@egyxos/cli)
├── tests/
│   ├── test_egyxos_platform.py      # Comprehensive FastAPI & governance pytest suite
│   └── egyxos.test.ts               # Companion TypeScript unit tests
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

---

## Testing & Requirements Traceability

Run the automated test suite:

```bash
pytest -v
```

| Requirement Group | Capabilities Verified | Status |
| --- | --- | --- |
| `FR1–FR3`, `NFR1` | Projects, written authorization ref, allow/deny precedence, 100% out-of-scope & post-discovery host blocking | Passed |
| `FR4–FR8`, `NFR3` | Mode selection, passive discovery, human Approval Gate pausing/rejection, per-target RPS rate limiting | Passed |
| `FR9` | Unified `Asset` & `NormalizedFinding` normalization and SHA-256 duplicate consolidation | Passed |
| `FR10–FR11`, `NFR4–NFR5` | Secret/cookie/token redaction, prompt-injection neutralization, transparent FP flagging, human override | Passed |
| `FR12`, `NFR6` | Multi-view WCAG 2.2 AA web console, keyboard navigation, high-contrast theme, non-color severity badges | Passed |
| `FR13` | Branded Markdown, print-ready HTML, and JSON report generation with zero third-party branding | Passed |
| `FR14`, `NFR2` | Tamper-evident SHA-256 hash-chained audit trail & cryptographic chain verification | Passed |
| `NFR7–NFR9` | Scope snapshots, stage millisecond timings, DVWA & OWASP Juice Shop Precision/Recall benchmark, byte-exact brand header | Passed |

---

## Ethical Use & Acknowledgments

Egyxos is built strictly for **authorized security assessments, academic evaluation, and defensive security education** in compliance with NIST SP 800-115 and the ACM Code of Ethics. Active exploitation is intentionally excluded.

Grateful acknowledgment is given to the open-source communities and security standards referenced in the TM471A project, including FastAPI, SQLAlchemy, Pydantic, HTTPX, OWASP (WSTG, Top 10, LLM Top 10, Juice Shop), and DVWA. Released under the [MIT License](LICENSE).
