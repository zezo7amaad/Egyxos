<div align="center">

<img src="assets/egyxos_pyramid_sword_transparent.png" alt="EGYXOS Emblem" width="300" />

# EGYXOS

**AI-Assisted Web Reconnaissance & Vulnerability Assessment Platform**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![SQLAlchemy 2.0](https://img.shields.io/badge/SQLAlchemy-2.0-D71F00?style=flat-square)](https://www.sqlalchemy.org/)
[![Accessibility](https://img.shields.io/badge/WCAG_2.2-Level_AA-2563EB?style=flat-square)](https://www.w3.org/TR/WCAG22/)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=flat-square)](LICENSE)

[Overview](#overview) · [Architecture](#system-architecture) · [Capabilities](#functional-architecture) · [Linux Setup & Usage](#linux-installation--usage-guide) · [CLI Reference](#cli-reference) · [REST API](#rest-api-summary) · [Docker Lab](#isolated-docker-evaluation-lab) · [Verification](#testing--benchmark-verification)

</div>

---

## Overview

**Egyxos** is an authorized web reconnaissance and vulnerability assessment platform engineered with **Python, FastAPI, Pydantic, and SQLAlchemy**. It unifies passive surface discovery, live HTTP service probing, technology fingerprinting, and policy/signature vulnerability assessment inside a strictly scope-governed workflow—combining deterministic result normalization, secret-redacted advisory AI triage, human-in-the-loop approval gates, and tamper-evident cryptographic audit logging.

### Core Engineering Principles

- **Strict Scope Governance First:** Every project requires a recorded written authorization reference and explicit `allow` and `deny` rules (domains, wildcards, IPs, CIDRs) where `deny` rules strictly override `allow` rules. Scope validation executes **before** launch and **again** on every passively discovered hostname prior to active traffic.
- **Human-in-the-Loop Safety Gates:** Passive discovery executes immediately with zero intrusive traffic, whereas active HTTP probing and vulnerability checks automatically pause at a human **Approval Gate** until an authorized operator or supervisor signs off.
- **Transparent, Data-Minimized Advisory AI:** Credentials, session cookies, Bearer tokens, JWTs, API keys, and embedded prompt-injection directives are scrubbed prior to LLM prompt construction (**Google Gemini**, **Local Ollama**, or the offline **Egyxos Deterministic Advisory Engine v2**). Flagged false positives retain full reasoning rather than being silently deleted, and human analysts hold final override authority.
- **Tamper-Evident Accountability:** All scope modifications, blocked violations, scan approvals/rejections, report exports, and analyst overrides are recorded in a **SHA-256 hash-chained audit trail** verifiable at any time.

---

## System Architecture

```mermaid
flowchart LR
  Actor["Operator / Supervisor"] --> Console["Web Console & CLI"]
  Console --> API["FastAPI REST Layer (/api/v1)"]
  API --> Gov["Scope & Approval Engine"]
  API --> Chain["SHA-256 Hash-Chained Audit Log"]
  Gov -->|Authorized & Rate-Limited| Orch["Assessment Orchestrator"]
  Orch --> L1["Layer 1: Core Academic Pipeline"]
  Orch --> L2["Layer 2: Advanced Integrated Modules"]
  L1 --> Norm["Unified Normaliser & Deduplicator"]
  L2 --> Norm
  Norm --> Store[("SQLite / PostgreSQL (SQLAlchemy)")]
  Store -->|Redacted Payload| AI["Advisory AI Triage Service"]
  AI --> Store
  Store --> Export["Report Generator (MD / HTML / JSON)"]
```

---

## Functional Architecture

Egyxos is organized into **two distinct functional layers** so the primary assessment workflow stays focused and deterministic while specialized capabilities remain available on demand.

### Layer 1 — Core Academic Pipeline (Default Workflow)

| Module ID | Module Name | Stage | Execution Policy | Capability |
| :--- | :--- | :--- | :--- | :--- |
| `egyxos-recon-passive` | **Egyxos Surface Recon** | Discovery | Passive (Immediate) | Enumerates candidate subdomains via Certificate Transparency and DNS metadata, then filters results against project allow/deny rules |
| `egyxos-http-probe` | **Egyxos Live Service Probe** | Probing | Approval-Gated | Rate-limited HTTP/HTTPS probing capturing status codes, titles, server headers, and application technology fingerprints |
| `egyxos-vuln-scanner` | **Egyxos Vulnerability Engine** | Scanning | Approval-Gated | Non-destructive signature and policy checks mapped to CWE and OWASP Top 10 categories with SHA-256 duplicate merging |

### Layer 2 — Optional Advanced Integrated Capabilities

Accessible via expandable wizard controls and the **Integrated Module Workbench**:

| Module ID | Module Name | Stage | Execution Policy | Capability |
| :--- | :--- | :--- | :--- | :--- |
| `egyxos-dns-inspector` | **Egyxos DNS & Ownership Analyzer** | Discovery | Passive | Inspects A/AAAA/CNAME chains and flags potential dangling third-party cloud service delegations |
| `egyxos-tls-inspector` | **Egyxos TLS & Certificate Inspector** | Discovery | Passive | Audits X.509 certificate chains, cipher suites, Subject Alternative Names (SANs), expiry windows, and cleartext HTTP exposure |
| `egyxos-header-auditor` | **Egyxos Security Policy Auditor** | Probing | Read-Only | Evaluates HSTS, Content-Security-Policy, X-Frame-Options, Referrer-Policy, Permissions-Policy, CORS policies, and cookie flags |
| `egyxos-web-crawler` | **Egyxos Endpoint Crawler** | Probing | Approval-Gated | Extracts same-origin anchors, HTML forms, input parameters, and script bundles within scope boundaries |
| `egyxos-path-discoverer` | **Egyxos Exposure Path Finder** | Scanning | Approval-Gated | Rate-limited checks for exposed configuration backups, setup wizards, VCS metadata, directory listings, and telemetry endpoints |
| `egyxos-port-inspector` | **Egyxos Service Port Inspector** | Probing | Approval-Gated | Non-intrusive TCP reachability verification across standard web and administrative ports |
| `egyxos-api-analyzer` | **Egyxos API & Input Surface Analyzer** | Scanning | Approval-Gated | Discovers OpenAPI/Swagger specifications and verifies input encoding and SQL error handling using harmless markers |

Additionally includes **8 Advisory Security Playbooks**, a **7-Module Authorized Security Academy**, and the **Egyxos System & Safety Doctor**.

---

## Linux Installation & Usage Guide

Egyxos runs natively on **Ubuntu, Debian, Kali Linux, Parrot OS, Fedora, and Arch Linux**.

### 1. Install System Prerequisites

**Ubuntu / Debian / Kali Linux / Parrot OS:**
```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip
```

**Fedora / RHEL:**
```bash
sudo dnf install -y git python3 python3-pip
```

**Arch Linux:**
```bash
sudo pacman -S --needed git python python-pip
```

### 2. Clone & Install Egyxos

#### Option A — Automated One-Command Linux Installer *(Recommended)*
Creates `.venv`, installs all Python dependencies, runs the System Doctor health check, and installs the `egyxos` launcher into `~/.local/bin/egyxos`:

```bash
git clone https://github.com/zezo7amaad/Egyxos.git
cd Egyxos
chmod +x scripts/install-linux.sh
./scripts/install-linux.sh

# Ensure ~/.local/bin is in your PATH (add to ~/.bashrc or ~/.zshrc if needed)
export PATH="$HOME/.local/bin:$PATH"
```

#### Option B — Manual Virtual Environment Setup

```bash
git clone https://github.com/zezo7amaad/Egyxos.git
cd Egyxos
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt
```

### 3. Running Egyxos on Linux

#### Start the Web Application Console
```bash
# If installed with scripts/install-linux.sh:
egyxos serve --host 127.0.0.1 --port 8000

# Or inside an activated virtual environment:
python -m app.cli serve --host 127.0.0.1 --port 8000
```
Open **`http://127.0.0.1:8000`** in Firefox or Chromium.

#### Run Interactive CLI Assessments
```bash
# Assess the built-in isolated DVWA or OWASP Juice Shop lab targets
egyxos scan dvwa
egyxos scan juice-shop

# Assess a local authorized lab container with custom scope and rate limit (RPS)
egyxos scan http://127.0.0.1:8080 \
  --scope "127.0.0.1,localhost" \
  --modules "egyxos-recon-passive,egyxos-http-probe,egyxos-vuln-scanner,egyxos-header-auditor" \
  --rate-limit 5.0

# Output modes: rich (default), plain (no ANSI colors), or json (machine-readable)
egyxos scan dvwa --output rich
egyxos scan dvwa --output plain
egyxos scan dvwa --output json > assessment-result.json
```

#### Configure Local AI (Ollama) or Gemini API on Linux *(Optional)*
Egyxos works **100% offline** out of the box using its built-in deterministic triage engine. To connect a local LLM via Ollama or Google Gemini on Linux:

```bash
# Option 1: Local Ollama model (privacy-preserving, zero API cost)
export OLLAMA_URL="http://127.0.0.1:11434"
export OLLAMA_MODEL="llama3.2"

# Option 2: Google Gemini API
export GEMINI_API_KEY="your_api_key_here"
export GEMINI_MODEL="gemini-2.5-flash"

egyxos serve --host 127.0.0.1 --port 8000
```

#### Run Diagnostics & Quantitative Benchmarks
```bash
egyxos doctor
egyxos modules
egyxos playbooks
egyxos benchmark
```

---

## Windows Quick Start (PowerShell)

```powershell
git clone https://github.com/zezo7amaad/Egyxos.git
cd Egyxos
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python -m app.cli doctor
python -m app.cli serve --host 127.0.0.1 --port 8000
```

---

## Isolated Docker Evaluation Lab

To spin up Egyxos alongside live **OWASP Juice Shop** and **DVWA** containers bound strictly to `127.0.0.1` loopback:

```bash
docker compose up --build -d
```

| Service | Local Loopback URL | Role |
| :--- | :--- | :--- |
| **Egyxos Platform** | `http://127.0.0.1:8000` | Web Console & FastAPI REST API |
| **OWASP Juice Shop** | `http://127.0.0.1:3000` | Modern SPA/REST Evaluation Target |
| **DVWA** | `http://127.0.0.1:8080` | Classic PHP/SQL Evaluation Target |

Stop and clean up containers when finished:
```bash
docker compose down
```

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `egyxos serve [--host 127.0.0.1] [--port 8000] [--reload]` | Launch the FastAPI backend and multi-view web console |
| `egyxos scan <target> [--scope ...] [--modules ...] [--rate-limit 5] [--output rich\|plain\|json]` | Run a scope-validated assessment session from the terminal |
| `egyxos doctor [--output rich\|plain\|json]` | Execute 8 operational, database, redaction, and SHA-256 audit chain checks |
| `egyxos modules [--output rich\|plain\|json]` | List all Core Academic and Advanced Integrated assessment engines |
| `egyxos playbooks [--output rich\|plain\|json]` | List all 8 defensive security triage playbooks |
| `egyxos benchmark [--output rich\|plain\|json]` | Run Precision, Recall, FPR, and Scope Enforcement benchmarks on DVWA & Juice Shop |

---

## REST API Summary

Interactive OpenAPI documentation is served automatically at `http://127.0.0.1:8000/docs`.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/v1/overview` | Platform KPI metrics, severity distribution, and audit chain integrity status |
| `GET / POST` | `/api/v1/projects` (`/api/v1/scopes`) | List or create authorized projects with allow/deny rules and authorization references |
| `POST / DELETE` | `/api/v1/scopes/{id}/rules` | Dynamically add or remove `allow` / `deny` scope rules |
| `POST` | `/api/v1/scopes/validate` | Test any candidate URL/domain/IP against a project's allow/deny policy |
| `DELETE` | `/api/v1/projects/{id}` | Purge project assessment records under data-retention governance |
| `GET / POST` | `/api/v1/scans` | List sessions or launch a scope-validated assessment (auto-pauses active stages at Approval Gate) |
| `POST` | `/api/v1/scans/{id}/approval` | Approve or reject a paused active scan stage |
| `GET` | `/api/v1/assets` | Query normalized host and live HTTP service inventory |
| `GET` | `/api/v1/findings` | Query deduplicated, AI-triaged findings with severity and false-positive filters |
| `PATCH` | `/api/v1/findings/{id}/decision` | Record human analyst accept, severity override, or false-positive dismissal |
| `GET / POST` | `/api/v1/modules`, `/api/v1/modules/execute` | Inspect or run individual integrated modules inside the workbench |
| `GET / POST` | `/api/v1/playbooks`, `/api/v1/playbooks/advise` | List security playbooks and generate redacted AI advisory guidance |
| `POST` | `/api/v1/evaluation/run` | Execute quantitative DVWA & OWASP Juice Shop benchmark evaluation |
| `GET` | `/api/v1/reports/{scan_id}?format=html\|markdown\|json` | Generate and export self-contained assessment reports |
| `GET` | `/api/v1/audit`, `/api/v1/audit/verify` | Inspect audit events and verify SHA-256 hash-chain integrity |
| `GET / PUT` | `/api/v1/settings`, `/api/v1/doctor` | Manage runtime preferences and run platform health diagnostics |

---

## Configuration Reference

All settings can be configured via environment variables or a `.env` file in the repository root:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `DATABASE_URL` | `sqlite:///./egyxos.db` | SQLAlchemy database URL (SQLite or PostgreSQL) |
| `LAB_MODE` | `true` | Mounts isolated `/lab-targets/dvwa` and `/lab-targets/juice-shop` benchmark profiles |
| `DEMO_MODE` | `true` | Clean diagnostic fallback when an offline loopback port has no active HTTP listener |
| `DEFAULT_RATE_LIMIT_RPS` | `5.0` | Default per-target request-rate limit in requests/second |
| `REQUEST_TIMEOUT_SECONDS` | `10.0` | Per-request HTTP timeout in seconds |
| `GEMINI_API_KEY` | *unset* | Optional Google Gemini API key for cloud LLM triage |
| `GEMINI_MODEL` | `gemini-2.5-flash` | Google Gemini model identifier |
| `OLLAMA_URL` | *unset* | Optional local Ollama server URL (e.g., `http://127.0.0.1:11434`) |
| `OLLAMA_MODEL` | `llama3.2` | Local Ollama model name |
| `REPORTS_DIR` | `reports` | Output directory for exported `.md`, `.html`, and `.json` reports |

---

## Repository Structure

```text
Egyxos/
├── app/
│   ├── cli.py                       # Terminal CLI (rich, plain, and JSON output modes)
│   ├── main.py                      # FastAPI application & REST endpoints
│   ├── core/
│   │   ├── branding.py              # Byte-exact UTF-8 static brand header loader
│   │   ├── config.py                # Environment settings (Pydantic Settings)
│   │   ├── database.py              # SQLAlchemy engine & session lifecycle
│   │   └── governance.py            # Allow/deny scope engine, secret redaction & SHA-256 audit chain
│   ├── models/
│   │   └── assessment.py            # ORM models (Project, ScopeRule, ScanSession, Approval, Asset, Finding, AuditLog)
│   ├── schemas/
│   │   └── assessment.py            # Request/response validation schemas
│   ├── services/
│   │   ├── ai_analyzer.py           # Redacted advisory AI triage & playbook advisor
│   │   ├── catalog.py               # 10 assessment modules, 8 playbooks & 7-module academy
│   │   ├── diagnostics.py           # Platform System & Safety Doctor
│   │   ├── evaluator.py             # Precision / Recall / FPR benchmark engine
│   │   ├── lab_targets.py           # Isolated local DVWA & OWASP Juice Shop evaluation targets
│   │   ├── orchestrator.py          # Rate-limited discovery, probing & scanning engines + deduplicator
│   │   └── reporter.py              # Multi-format report builder (Markdown, HTML, JSON)
│   └── dashboard/
│       ├── templates/index.html     # WCAG 2.2 AA multi-view web console
│       └── static/                  # Offline CSS & JavaScript controller
├── assets/                          # Official brand header, SVG icon & PNG emblem
├── docs/                            # System architecture & technical references
├── scripts/
│   └── install-linux.sh             # Automated Linux virtualenv & CLI launcher installer
├── src/                             # Companion TypeScript modules
├── tests/
│   └── test_egyxos_platform.py      # End-to-end automated pytest verification suite
├── Dockerfile
├── docker-compose.yml
├── pyproject.toml
└── requirements.txt
```

---

## Testing & Benchmark Verification

Run the automated verification suite on Linux or Windows:

```bash
pytest -v
```

### Verified Requirements Matrix (TM471A)

| Area | Requirements Covered | Verification Status |
| :--- | :--- | :--- |
| **Scope & Authorization** | `FR1–FR3`, `NFR1` — Written authorization reference, `deny > allow` rule precedence, 100% pre-scan & post-discovery out-of-scope blocking | Verified (`pytest`) |
| **Orchestration & Gates** | `FR4–FR8`, `NFR3` — Passive discovery, human Approval Gate pause/approve/reject lifecycle, configurable per-target RPS rate limiting | Verified (`pytest`) |
| **Unified Schema & Dedup** | `FR9` — Normalized `DiscoveredAsset` & `NormalizedFinding` entities with SHA-256 duplicate merging | Verified (`pytest`) |
| **AI Triage & Privacy** | `FR10–FR11`, `NFR4–NFR5` — Cookie/token/JWT redaction, prompt-injection neutralization, transparent FP reasoning, human analyst override | Verified (`pytest`) |
| **Dashboard, Reports & Audit** | `FR12–FR14`, `NFR2`, `NFR6–NFR9` — WCAG 2.2 AA console, MD/HTML/JSON reports, SHA-256 tamper-evident audit chain, stage timings | Verified (`pytest`) |

---

## Academic Attribution & Responsible Use

Developed as part of **TM471A: Final Year Project** at the **Faculty of Computer Studies (Cyber Security Department), Arab Open University — Egypt**.

> **Responsible Use Notice:** Egyxos is intended strictly for authorized security assessments backed by explicit written permission, academic laboratory evaluation, and defensive security education in accordance with **NIST SP 800-115** and the **ACM Code of Ethics**. Active exploitation is out of scope by design.

We gratefully acknowledge the open-source projects and standards referenced by this platform, including FastAPI, SQLAlchemy, Pydantic, HTTPX, OWASP (WSTG, Top 10, LLM Top 10, Juice Shop), and DVWA. Distributed under the [MIT License](LICENSE).
