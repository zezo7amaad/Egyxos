const state = {
  currentView: "overview",
  activeProjectId: null,
  brandHeaderRaw: "",
  projects: [],
  scans: [],
  findings: [],
  assets: [],
  audit: [],
  modules: { core_modules: [], advanced_modules: [], all: [] },
  playbooks: [],
  curriculum: [],
  overview: null,
};

const VIEW_TITLES = {
  overview: ["Dashboard Overview", "Scope-controlled reconnaissance, vulnerability orchestration, and advisory AI triage"],
  projects: ["Projects & Scope Rules", "Define written authorization references and explicit allow/deny target boundaries (FR1–FR3)"],
  "new-scan": ["New Assessment Wizard", "Configure Core Academic workflow stages and optional Advanced Integrated modules (FR4–FR8)"],
  findings: ["Findings, AI Triage & Asset Inventory", "Inspect deduplicated findings, redacted evidence, advisory AI notes, and record human overrides (FR9–FR12)"],
  history: ["Operations History & Approval Gates", "Approve or reject paused active scans, inspect stage timings, and review Egyxos console telemetry"],
  tools: ["Integrated Modules & Security Playbooks", "Execute individual Egyxos engines and consult the redacted AI playbook advisor"],
  evaluation: ["Quantitative Benchmark Evaluation", "Measure Precision, Recall, False-Positive Reduction, and Scope Enforcement on DVWA & OWASP Juice Shop"],
  reports: ["Reports Export Center & Tamper-Evident Audit Log", "Export Markdown/HTML/JSON reports and verify SHA-256 cryptographic audit chain integrity (FR13–FR14)"],
  settings: ["Platform Settings & System Doctor", "Manage rate limits, AI provider preferences, WCAG contrast, and run live platform diagnostics"],
  help: ["Security Academy & Platform Documentation", "7-module authorized testing curriculum and university demonstration guide"],
};

const SEV_ICONS = {
  Critical: "◆ Critical",
  High: "▲ High",
  Medium: "● Medium",
  Low: "▽ Low",
  Info: "○ Info",
};

const $ = (id) => document.getElementById(id);

function esc(val) {
  return String(val ?? "").replace(/[&<>"']/g, (ch) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;",
  }[ch]));
}

function activeActor() {
  return $("operator-role-select")?.value || "Abdelaziz Mohamed (Tester)";
}

function toast(message, type = "info") {
  const stack = $("toast-stack");
  if (!stack) return;
  const el = document.createElement("div");
  el.className = `toast ${type}`;
  el.textContent = message;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 4500);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const contentType = res.headers.get("content-type") || "";
  const body = contentType.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const msg = (body && (body.detail || body.message)) || `Request failed (${res.status})`;
    throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return body;
}

function sevBadge(sev) {
  const clean = ["Critical", "High", "Medium", "Low", "Info"].includes(sev) ? sev : "Info";
  return `<span class="sev-badge sev-${clean}">${SEV_ICONS[clean]}</span>`;
}

function moduleName(modId) {
  const found = state.modules.all.find((m) => m.id === modId);
  return found ? found.name : modId;
}

function switchView(viewId) {
  if (!VIEW_TITLES[viewId]) return;
  state.currentView = viewId;
  document.querySelectorAll(".view-panel").forEach((panel) => {
    panel.hidden = panel.id !== `view-${viewId}`;
  });
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    const active = btn.dataset.view === viewId;
    btn.classList.toggle("active", active);
    if (active) btn.setAttribute("aria-current", "page");
    else btn.removeAttribute("aria-current");
  });
  const [title, sub] = VIEW_TITLES[viewId];
  $("view-heading").textContent = title;
  $("view-subheading").textContent = sub;
  if (viewId === "settings") void loadDoctorAndSettings();
}

async function loadBootstrapCatalogs() {
  const [modules, playbooks, curriculum, settings, brandRes] = await Promise.all([
    api("/api/v1/modules"),
    api("/api/v1/playbooks"),
    api("/api/v1/curriculum"),
    api("/api/v1/settings"),
    fetch("/api/v1/brand-header?mode=plain").then((r) => r.text()),
  ]);
  state.modules = modules;
  state.playbooks = playbooks;
  state.curriculum = curriculum;
  // Store exact raw asset without trimming or normalizing whitespace
  state.brandHeaderRaw = brandRes;
  if (settings.high_contrast_mode) {
    document.body.classList.add("high-contrast");
    $("contrast-toggle-btn")?.setAttribute("aria-pressed", "true");
  }
  renderModuleChecklists();
  renderWorkbenchAndPlaybooks();
  renderCurriculum();
}

async function refreshAll() {
  const [overview, projects, scans, findings, assets, audit] = await Promise.all([
    api("/api/v1/overview"),
    api("/api/v1/projects"),
    api("/api/v1/scans"),
    api("/api/v1/findings"),
    api("/api/v1/assets"),
    api("/api/v1/audit?limit=100"),
  ]);
  state.overview = overview;
  state.projects = projects;
  state.scans = scans;
  state.findings = findings;
  state.assets = assets;
  state.audit = audit;

  if (!state.activeProjectId && projects.length) {
    state.activeProjectId = projects[0].id;
  } else if (projects.length && !projects.some((p) => p.id === Number(state.activeProjectId))) {
    state.activeProjectId = projects[0].id;
  }

  renderProjectSelectors();
  renderOverview();
  renderProjectsView();
  renderFindingsAndAssets();
  renderHistoryView();
  renderReportsAndAudit();
}

function renderProjectSelectors() {
  const opts = state.projects.length
    ? state.projects.map((p) => `<option value="${p.id}" ${p.id === Number(state.activeProjectId) ? "selected" : ""}>${esc(p.name)} (${esc(p.authorisation_ref)})</option>`).join("")
    : `<option value="">Create a project first</option>`;

  $("global-project-select").innerHTML = opts;
  $("scan-project-id").innerHTML = opts;
  $("nav-projects-count").textContent = state.projects.length;
  $("nav-findings-count").textContent = state.overview?.counts?.actionable_findings ?? state.findings.length;
  $("nav-approvals-count").textContent = state.overview?.counts?.pending_approvals ?? 0;

  const chainOk = state.overview?.audit_integrity?.valid !== false;
  $("audit-status-dot").className = `dot ${chainOk ? "" : "danger"}`;
  $("audit-status-text").textContent = chainOk
    ? `Audit Verified (${state.overview?.audit_integrity?.checked_entries ?? 0})`
    : "Audit Integrity Alert";
}

function renderOverview() {
  const c = state.overview?.counts || {};
  $("kpi-projects").textContent = c.projects ?? 0;
  $("kpi-scans").textContent = c.scans ?? 0;
  $("kpi-pending-gates").textContent = c.pending_approvals ?? 0;
  $("kpi-assets").textContent = c.assets ?? 0;
  $("kpi-live-assets").textContent = c.live_assets ?? 0;
  $("kpi-actionable").textContent = c.actionable_findings ?? 0;
  $("kpi-pending-review").textContent = c.pending_human_review ?? 0;
  $("kpi-fps").textContent = c.flagged_false_positives ?? 0;

  // Pending approval gates
  const pending = state.scans.filter((s) => s.approval_status === "PENDING_APPROVAL");
  $("overview-pending-gates").innerHTML = pending.length
    ? pending.map((s) => `
      <div class="evidence-block" style="margin-bottom:10px">
        <div style="display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap">
          <strong>Session #${s.id} · ${esc(s.target)}</strong>
          <span class="tag pending">⏸ PAUSED AT APPROVAL GATE</span>
        </div>
        <p style="font-size:12px;color:var(--text-muted);margin:6px 0">
          Passive stage verified <strong>${s.approved_hosts.length}</strong> in-scope host(s) and blocked <strong>${s.blocked_hosts.length}</strong> out-of-scope candidate(s).
          Awaiting approval for: ${s.selected_modules.map((m) => esc(moduleName(m))).join(", ")}
        </p>
        <div style="display:flex;gap:8px;margin-top:8px">
          <button type="button" class="btn btn-success btn-sm" onclick="handleApproval(${s.id}, true)">✓ Approve &amp; Run Active Stage</button>
          <button type="button" class="btn btn-danger btn-sm" onclick="handleApproval(${s.id}, false)">✕ Reject &amp; Stop at Passive</button>
        </div>
      </div>
    `).join("")
    : `<p class="card-subtitle">No assessments are currently waiting at an approval gate. Launch a DVWA or Juice Shop assessment above to demonstrate human-in-the-loop gating.</p>`;

  // Severity bars
  const dist = state.overview?.severity_distribution || {};
  const maxVal = Math.max(1, ...Object.values(dist));
  const barColors = { Critical: "#ef4444", High: "#f97316", Medium: "#f59e0b", Low: "#3b82f6", Info: "#64748b" };
  $("overview-severity-bars").innerHTML = ["Critical", "High", "Medium", "Low", "Info"].map((sev) => {
    const count = dist[sev] || 0;
    const pct = Math.round((count / maxVal) * 100);
    return `
      <div class="sev-bar-row">
        <span>${sevBadge(sev)}</span>
        <div class="sev-track"><div class="sev-fill" style="width:${pct}%;background:${barColors[sev]}"></div></div>
        <strong style="text-align:right">${count}</strong>
      </div>
    `;
  }).join("");

  // Recent scans
  $("overview-recent-scans").innerHTML = state.scans.slice(0, 5).map((s) => `
    <div style="display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid var(--border-subtle);gap:10px;flex-wrap:wrap">
      <div>
        <strong>#${s.id} · ${esc(s.target)}</strong>
        <div style="font-size:11px;color:var(--text-muted)">${esc(s.scan_mode)} · ${s.total_duration_ms} ms</div>
      </div>
      <div style="display:flex;gap:6px;align-items:center">
        <span class="tag ${s.status === "COMPLETED" ? "allow" : s.status.includes("PAUSED") ? "pending" : ""}">${esc(s.status)}</span>
        <button type="button" class="btn btn-secondary btn-sm" onclick="filterFindingsByScan(${s.id})">Findings</button>
      </div>
    </div>
  `).join("") || `<p class="card-subtitle">No assessments executed yet.</p>`;

  // Priority findings
  const actionable = state.findings.filter((f) => !f.is_likely_false_positive && f.ai_classification !== "informational_asset").slice(0, 5);
  $("overview-priority-findings").innerHTML = actionable.map((f) => `
    <div style="display:flex;justify-content:space-between;align-items:center;padding:9px 0;border-bottom:1px solid var(--border-subtle);gap:10px">
      <div>
        ${sevBadge(f.final_severity)} <strong style="margin-left:6px">${esc(f.title)}</strong>
        <div style="font-size:11px;color:var(--text-muted)">${esc(f.endpoint)} · ${esc(f.tester_decision)}</div>
      </div>
      <button type="button" class="btn btn-secondary btn-sm" onclick="openFindingDrawer(${f.id})">Inspect</button>
    </div>
  `).join("") || `<p class="card-subtitle">No actionable vulnerability findings yet.</p>`;
}

function renderProjectsView() {
  $("projects-list-container").innerHTML = state.projects.map((p) => `
    <div class="evidence-block" style="margin-bottom:12px">
      <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap">
        <div>
          <strong style="font-size:15px">${esc(p.name)}</strong>
          <span class="tag core" style="margin-left:6px">Ref: ${esc(p.authorisation_ref)}</span>
          <span class="tag" style="margin-left:4px">Rate Limit: ${p.rate_limit_rps} RPS</span>
          <span class="tag ${p.require_active_approval ? "pending" : ""}" style="margin-left:4px">
            ${p.require_active_approval ? "Approval Gate Required" : "Auto-Approved"}
          </span>
          <p style="margin:4px 0 8px;font-size:12px;color:var(--text-muted)">Owner: ${esc(p.owner)} · ${esc(p.description)}</p>
        </div>
        <button type="button" class="btn btn-danger btn-sm" onclick="purgeProject(${p.id}, '${esc(p.name)}')">Purge Project Data</button>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap">
        ${(p.scope_rules || []).map((r) => `
          <span class="tag ${r.rule_type}">
            ${r.rule_type.toUpperCase()}: ${esc(r.pattern)}
            <button type="button" style="background:none;border:none;color:inherit;cursor:pointer;font-weight:700;padding:0 2px" title="Remove rule" onclick="deleteScopeRule(${p.id}, ${r.id})">×</button>
          </span>
        `).join("")}
      </div>
    </div>
  `).join("") || `<p class="card-subtitle">No projects configured.</p>`;
}

function renderModuleChecklists() {
  const renderCard = (m, checked) => `
    <label class="module-option">
      <input type="checkbox" name="scan-module" value="${esc(m.id)}" ${checked ? "checked" : ""}>
      <span class="module-option-body">
        <strong>${esc(m.name)}</strong>
        <span class="tag ${m.requires_approval ? "pending" : "allow"}" style="margin-top:4px">
          ${m.requires_approval ? "Approval Gate · Active" : "Passive / Safe"}
        </span>
        <small>${esc(m.description)}</small>
      </span>
    </label>
  `;
  $("core-modules-checklist").innerHTML = state.modules.core_modules.map((m) => renderCard(m, true)).join("");
  $("advanced-modules-checklist").innerHTML = state.modules.advanced_modules.map((m) => renderCard(m, false)).join("");
}

function syncModulesForMode(mode) {
  const coreDefaults = {
    passive_recon: ["egyxos-recon-passive"],
    full_reconnaissance: ["egyxos-recon-passive", "egyxos-http-probe"],
    active_vuln: ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner"],
    advanced_assessment: ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner", "egyxos-header-auditor", "egyxos-web-crawler", "egyxos-api-analyzer"],
  }[mode] || ["egyxos-recon-passive"];

  document.querySelectorAll("input[name='scan-module']").forEach((cb) => {
    cb.checked = coreDefaults.includes(cb.value);
  });
  if (mode === "advanced_assessment") {
    $("advanced-modules-accordion").open = true;
  }
}

function renderFindingsAndAssets() {
  const scanSelect = $("filter-scan-id");
  const currentScanFilter = scanSelect.value;
  scanSelect.innerHTML = `<option value="">All Assessment Sessions</option>` +
    state.scans.map((s) => `<option value="${s.id}" ${String(s.id) === currentScanFilter ? "selected" : ""}>Session #${s.id} · ${esc(s.target)}</option>`).join("");

  const q = ($("filter-search").value || "").toLowerCase();
  const sevFilter = $("filter-severity").value;
  const fpMode = $("filter-fp-mode").value;
  const scanIdFilter = $("filter-scan-id").value;

  const filtered = state.findings.filter((f) => {
    if (scanIdFilter && String(f.scan_id) !== scanIdFilter) return false;
    if (sevFilter && f.final_severity !== sevFilter) return false;
    if (fpMode === "actionable" && (f.is_likely_false_positive || f.tester_decision === "dismissed_fp" || f.ai_classification === "informational_asset")) return false;
    if (fpMode === "fp_only" && !f.is_likely_false_positive && f.tester_decision !== "dismissed_fp") return false;
    if (q) {
      const hay = `${f.title} ${f.check_id} ${f.asset} ${f.endpoint} ${f.cwe_id || ""} ${f.category}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  $("findings-tbody").innerHTML = filtered.length
    ? filtered.map((f) => `
      <tr>
        <td>${sevBadge(f.final_severity)}</td>
        <td>
          <strong>${esc(f.title)}</strong>
          <div style="font-size:11px;color:var(--text-muted)">
            <code>${esc(f.check_id)}</code> · ${esc(f.category)}
            ${f.cwe_id ? ` · ${esc(f.cwe_id)}` : ""}
            ${f.duplicate_count > 1 ? ` · <span class="tag">Merged ×${f.duplicate_count}</span>` : ""}
          </div>
        </td>
        <td><code style="font-size:11px">${esc(f.endpoint || f.asset)}</code></td>
        <td><span class="tag ${f.source_layer === "core" ? "core" : ""}">${esc(moduleName(f.source_module))}</span></td>
        <td>
          ${f.is_likely_false_positive
            ? `<span class="tag fp">⚑ Likely FP (${Math.round((f.fp_confidence || 0.85) * 100)}%)</span>`
            : `<span class="tag">${esc(f.ai_classification)}</span>`}
        </td>
        <td>
          <span class="tag ${f.tester_decision === "accepted" ? "allow" : f.tester_decision === "overridden" ? "pending" : f.tester_decision === "dismissed_fp" ? "fp" : ""}">
            ${esc(f.tester_decision)}
          </span>
        </td>
        <td><button type="button" class="btn btn-secondary btn-sm" onclick="openFindingDrawer(${f.id})">Inspect &amp; Decide</button></td>
      </tr>
    `).join("")
    : `<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:22px">No findings match the current filter criteria.</td></tr>`;

  const filteredAssets = scanIdFilter ? state.assets.filter((a) => String(a.scan_id) === scanIdFilter) : state.assets;
  $("assets-tbody").innerHTML = filteredAssets.length
    ? filteredAssets.map((a) => `
      <tr>
        <td>#${a.scan_id}</td>
        <td><strong>${esc(a.hostname)}</strong></td>
        <td><code style="font-size:11px">${esc(a.url)}</code></td>
        <td>${a.is_live ? `<span class="tag allow">LIVE (${a.http_status})</span>` : `<span class="tag">Passive Record</span>`}</td>
        <td>${esc(a.page_title || "—")}</td>
        <td>${(a.technologies || []).map((t) => `<span class="tag" style="margin:1px">${esc(t)}</span>`).join(" ") || "—"}</td>
      </tr>
    `).join("")
    : `<tr><td colspan="6" style="text-align:center;color:var(--text-muted);padding:18px">No asset records collected yet.</td></tr>`;
}

function renderHistoryView() {
  $("history-scans-list").innerHTML = state.scans.length
    ? state.scans.map((s) => `
      <article class="evidence-block" style="margin-bottom:14px">
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap">
          <div>
            <strong style="font-size:15px">Session #${s.id} · ${esc(s.target)}</strong>
            <span class="tag ${s.status === "COMPLETED" ? "allow" : s.status.includes("PAUSED") ? "pending" : "deny"}" style="margin-left:6px">${esc(s.status)}</span>
            <span class="tag" style="margin-left:4px">Gate: ${esc(s.approval_status)}</span>
            <span class="tag" style="margin-left:4px">${s.total_duration_ms} ms</span>
            <p style="margin:4px 0;font-size:12px;color:var(--text-muted)">
              Objective: ${esc(s.objective)} · Mode: <code>${esc(s.scan_mode)}</code> · Modules: ${s.selected_modules.map((m) => esc(moduleName(m))).join(", ")}
            </p>
            <p style="margin:2px 0 8px;font-size:11px;color:var(--text-muted)">
              In-Scope Hosts: <code>${esc((s.approved_hosts || []).join(", ") || "—")}</code> · Blocked Out-of-Scope Candidates: <strong>${(s.blocked_hosts || []).length}</strong>
            </p>
          </div>
          <div style="display:flex;gap:6px;flex-wrap:wrap">
            ${s.approval_status === "PENDING_APPROVAL" ? `
              <button type="button" class="btn btn-success btn-sm" onclick="handleApproval(${s.id}, true)">✓ Approve Active Stage</button>
              <button type="button" class="btn btn-danger btn-sm" onclick="handleApproval(${s.id}, false)">✕ Reject</button>
            ` : ""}
            <button type="button" class="btn btn-secondary btn-sm" onclick="filterFindingsByScan(${s.id})">View Findings</button>
            <a class="btn btn-secondary btn-sm" href="/api/v1/reports/${s.id}?format=html" target="_blank" rel="noopener">HTML Report</a>
            <a class="btn btn-secondary btn-sm" href="/api/v1/reports/${s.id}?format=markdown">MD</a>
            <a class="btn btn-secondary btn-sm" href="/api/v1/reports/${s.id}?format=json">JSON</a>
          </div>
        </div>
        ${(s.stage_timings || []).length ? `
          <div style="display:flex;gap:6px;flex-wrap:wrap;margin:8px 0">
            ${s.stage_timings.map((t) => `<span class="tag">${esc(t.module_name)}: ${t.duration_ms} ms (${t.items_count})</span>`).join("")}
          </div>
        ` : ""}
        <details style="margin-top:8px">
          <summary style="cursor:pointer;font-size:12px;color:var(--accent)">Egyxos Execution Console Telemetry (${(s.execution_logs || []).length} lines)</summary>
          <div class="console-box" style="margin-top:8px">${esc(state.brandHeaderRaw + "\n" + (s.execution_logs || []).join("\n"))}</div>
        </details>
      </article>
    `).join("")
    : `<p class="card-subtitle">No assessment history yet.</p>`;
}

function renderWorkbenchAndPlaybooks() {
  $("wb-module-select").innerHTML = state.modules.all.map((m) =>
    `<option value="${esc(m.id)}">[${m.layer.toUpperCase()}] ${esc(m.name)} ${m.requires_approval ? "(Approval Required)" : "(Passive/Safe)"}</option>`
  ).join("");

  $("pb-select").innerHTML = state.playbooks.map((p) =>
    `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.category)})</option>`
  ).join("");

  $("all-modules-catalog-grid").innerHTML = state.modules.all.map((m) => `
    <article class="evidence-block">
      <div style="display:flex;justify-content:space-between;gap:6px;align-items:center;margin-bottom:6px">
        <span class="tag ${m.layer === "core" ? "core" : ""}">${m.layer === "core" ? "Core Academic" : "Advanced Layer"}</span>
        <span class="tag ${m.requires_approval ? "pending" : "allow"}">${m.requires_approval ? "Approval-Gated" : "Passive"}</span>
      </div>
      <strong>${esc(m.name)}</strong>
      <p style="font-size:12px;color:var(--text-secondary);margin:6px 0">${esc(m.description)}</p>
      <div style="font-size:11px;color:var(--text-muted)">Stage: <code>${esc(m.stage)}</code> · ID: <code>${esc(m.id)}</code></div>
    </article>
  `).join("");
}

function renderReportsAndAudit() {
  $("report-scan-select").innerHTML = state.scans.length
    ? state.scans.map((s) => `<option value="${s.id}">Session #${s.id} · ${esc(s.target)} (${esc(s.status)})</option>`).join("")
    : `<option value="">Run an assessment first</option>`;

  $("audit-tbody").innerHTML = state.audit.map((e) => `
    <tr>
      <td>${e.id}</td>
      <td style="font-size:11px;white-space:nowrap">${esc(new Date(e.timestamp).toLocaleString())}</td>
      <td><strong>${esc(e.actor)}</strong> <span class="tag">${esc(e.role)}</span></td>
      <td><code>${esc(e.action)}</code></td>
      <td>${esc(e.target)}</td>
      <td style="font-size:12px;color:var(--text-secondary)">${esc(e.details)}</td>
      <td><code style="font-size:11px" title="${esc(e.entry_hash)}">${esc((e.entry_hash || "").slice(0, 14))}…</code></td>
    </tr>
  `).join("");
}

function renderCurriculum() {
  $("academy-curriculum-list").innerHTML = state.curriculum.map((mod) => `
    <article class="evidence-block">
      <span class="tag core">${esc(mod.standard)}</span>
      <h3 style="margin:8px 0 4px;font-size:15px">${esc(mod.title)}</h3>
      <p style="font-size:12px;color:var(--text-muted);margin:0 0 8px">${esc(mod.objective)}</p>
      <ul style="margin:0;padding-left:18px;font-size:12px;color:var(--text-secondary)">
        ${(mod.practices || []).map((pr) => `<li style="margin-bottom:4px">${esc(pr)}</li>`).join("")}
      </ul>
    </article>
  `).join("");
}

async function loadDoctorAndSettings() {
  const [settings, doctor] = await Promise.all([api("/api/v1/settings"), api("/api/v1/doctor")]);
  $("set-rps").value = settings.default_rate_limit_rps;
  $("set-timeout").value = settings.request_timeout_seconds;
  $("set-ai-pref").value = settings.ai_provider_preference;
  $("set-high-contrast").checked = Boolean(settings.high_contrast_mode);

  $("doctor-checks-list").innerHTML = `
    <div class="gov-pill" style="margin-bottom:12px">
      <span class="dot ${doctor.status === "HEALTHY" ? "" : "warn"}"></span>
      <strong>Status: ${esc(doctor.status)} (${doctor.passed_count}/${doctor.total_count} operational checks passed)</strong>
    </div>
    ${doctor.checks.map((c) => `
      <div class="evidence-block" style="margin-bottom:8px;padding:10px 12px">
        <div style="display:flex;justify-content:space-between;gap:8px">
          <strong>${c.ok ? "✓" : "!"} ${esc(c.name)}</strong>
          <span class="tag ${c.ok ? "allow" : "deny"}">${esc(c.category)}</span>
        </div>
        <div style="font-size:12px;color:var(--text-muted);margin-top:3px">${esc(c.details)}</div>
      </div>
    `).join("")}
  `;
}

// =========================================================================
// GLOBAL ACTIONS & EVENT HANDLERS
// =========================================================================
window.handleApproval = async function handleApproval(scanId, approved) {
  try {
    const actor = activeActor();
    const res = await api(`/api/v1/scans/${scanId}/approval`, {
      method: "POST",
      body: JSON.stringify({
        approved,
        decided_by: actor,
        notes: approved ? "Authorized active assessment stage after scope review." : "Stopped at passive discovery stage by reviewer.",
      }),
    });
    toast(
      approved
        ? `Session #${scanId} approved by ${actor} — active pipeline completed.`
        : `Session #${scanId} rejected — safely halted at passive stage.`,
      approved ? "success" : "info",
    );
    showLiveScanCard(res);
    await refreshAll();
  } catch (err) {
    toast(err.message, "error");
  }
};

window.filterFindingsByScan = function filterFindingsByScan(scanId) {
  switchView("findings");
  $("filter-scan-id").value = String(scanId);
  renderFindingsAndAssets();
};

window.openFindingDrawer = function openFindingDrawer(findingId) {
  const f = state.findings.find((item) => item.id === findingId);
  if (!f) return;
  $("drawer-check-id").textContent = `${f.check_id} · ${moduleName(f.source_module)}`;
  $("drawer-finding-title").textContent = f.title;
  $("drawer-finding-meta").textContent = `${f.endpoint || f.asset} · Category: ${f.category} ${f.cwe_id ? "· " + f.cwe_id : ""} ${f.owasp_category ? "· " + f.owasp_category : ""}`;
  $("drawer-finding-desc").textContent = f.description || "";
  $("drawer-raw-evidence").textContent = f.raw_evidence || "No raw capture.";
  $("drawer-repro-steps").textContent = f.reproduction_steps ? `Verification Protocol: ${f.reproduction_steps}` : "";
  $("drawer-ai-meta").innerHTML = `Provider: <code>${esc(f.ai_model_name)}</code> · AI Severity: ${sevBadge(f.ai_severity)} · Classification: <code>${esc(f.ai_classification)}</code> ${f.is_likely_false_positive ? '<span class="tag fp">Flagged Likely FP</span>' : ""}`;
  $("drawer-ai-reasoning").textContent = f.ai_reasoning || "";
  $("drawer-ai-remediation").textContent = f.ai_remediation || "";

  $("decision-finding-id").value = f.id;
  $("decision-select").value = f.tester_decision === "pending_review" ? "accepted" : f.tester_decision;
  $("decision-severity").value = f.final_severity || f.ai_severity || "Info";
  $("decision-notes").value = f.tester_notes || "";

  $("finding-drawer").hidden = false;
  $("close-drawer-btn").focus();
};

window.deleteScopeRule = async function deleteScopeRule(projectId, ruleId) {
  try {
    await api(`/api/v1/scopes/${projectId}/rules/${ruleId}`, { method: "DELETE" });
    toast("Scope rule removed and logged in audit trail.", "success");
    await refreshAll();
  } catch (err) {
    toast(err.message, "error");
  }
};

window.purgeProject = async function purgeProject(projectId, name) {
  if (!window.confirm(`Purge project '${name}' and all associated assessment sessions and findings?`)) return;
  try {
    await api(`/api/v1/projects/${projectId}`, { method: "DELETE" });
    if (Number(state.activeProjectId) === projectId) state.activeProjectId = null;
    toast(`Purged project '${name}' per data retention policy.`, "success");
    await refreshAll();
  } catch (err) {
    toast(err.message, "error");
  }
};

function showLiveScanCard(scan) {
  const card = $("latest-scan-live-card");
  if (!card) return;
  card.hidden = false;
  $("live-scan-title").textContent = `Session #${scan.id} · ${scan.target} (${scan.status})`;
  $("live-scan-subtitle").textContent = `Approval Gate: ${scan.approval_status} · In-Scope Hosts: ${(scan.approved_hosts || []).length} · Blocked Out-of-Scope: ${(scan.blocked_hosts || []).length} · Elapsed: ${scan.total_duration_ms} ms`;
  $("live-scan-console").textContent = state.brandHeaderRaw + "\n" + (scan.execution_logs || []).join("\n");
  $("live-scan-actions").innerHTML = scan.approval_status === "PENDING_APPROVAL"
    ? `
      <button type="button" class="btn btn-success btn-sm" onclick="handleApproval(${scan.id}, true)">✓ Approve &amp; Execute Active Modules</button>
      <button type="button" class="btn btn-danger btn-sm" onclick="handleApproval(${scan.id}, false)">✕ Reject Active Stage</button>
    `
    : `<button type="button" class="btn btn-primary btn-sm" onclick="filterFindingsByScan(${scan.id})">Open Consolidated Findings →</button>`;
}

async function quickLaunchLabDemo(targetUrl, label) {
  if (!state.projects.length) {
    toast("Create an authorized project first.", "error");
    switchView("projects");
    return;
  }
  try {
    toast(`Planning ${label} assessment...`, "info");
    const scan = await api("/api/v1/scans", {
      method: "POST",
      body: JSON.stringify({
        project_id: Number(state.activeProjectId || state.projects[0].id),
        objective: `Quick lab evaluation against ${label}`,
        target: targetUrl,
        scan_mode: "active_vuln",
        selected_modules: ["egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner"],
        actor: activeActor(),
      }),
    });
    await refreshAll();
    if (scan.approval_status === "PENDING_APPROVAL") {
      toast(`${label} passive stage finished and paused at Approval Gate — approve on Dashboard to run active checks!`, "success");
    } else {
      toast(`${label} assessment completed!`, "success");
    }
  } catch (err) {
    toast(err.message, "error");
  }
}

// Wire DOM listeners
document.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  document.querySelectorAll("[data-jump]").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.jump));
  });

  $("global-project-select").addEventListener("change", (e) => {
    state.activeProjectId = Number(e.target.value);
    $("scan-project-id").value = e.target.value;
  });

  $("global-refresh-btn").addEventListener("click", async () => {
    await refreshAll();
    toast("Workspace telemetry synchronized.", "success");
  });

  $("contrast-toggle-btn").addEventListener("click", () => {
    const active = document.body.classList.toggle("high-contrast");
    $("contrast-toggle-btn").setAttribute("aria-pressed", String(active));
  });

  $("quick-dvwa-btn").addEventListener("click", () => quickLaunchLabDemo("http://local.egyxos.lab/lab-targets/dvwa", "DVWA Lab"));
  $("quick-juiceshop-btn").addEventListener("click", () => quickLaunchLabDemo("http://local.egyxos.lab/lab-targets/juice-shop", "OWASP Juice Shop Lab"));

  // Project creation
  $("create-project-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const created = await api("/api/v1/projects", {
        method: "POST",
        body: JSON.stringify({
          name: $("proj-name").value.trim(),
          owner: $("proj-owner").value.trim(),
          authorisation_ref: $("proj-auth-ref").value.trim(),
          rate_limit_rps: Number($("proj-rps").value),
          allowed_targets: $("proj-allow").value.split(",").map((s) => s.trim()).filter(Boolean),
          denied_targets: $("proj-deny").value.split(",").map((s) => s.trim()).filter(Boolean),
          description: $("proj-desc").value.trim(),
          require_active_approval: $("proj-require-approval").checked,
        }),
      });
      state.activeProjectId = created.id;
      e.target.reset();
      $("proj-owner").value = "Abdelaziz Mohamed";
      $("proj-rps").value = "5.0";
      $("proj-require-approval").checked = true;
      toast(`Authorized project '${created.name}' created.`, "success");
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Live Scope Validator
  document.querySelectorAll("[data-scope-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("scope-test-target").value = btn.dataset.scopeSample;
      $("scope-test-form").requestSubmit();
    });
  });

  $("scope-test-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const projectId = Number(state.activeProjectId || state.projects[0]?.id);
    if (!projectId) return toast("Select or create a project first.", "error");
    try {
      const res = await api("/api/v1/scopes/validate", {
        method: "POST",
        body: JSON.stringify({ project_id: projectId, target: $("scope-test-target").value.trim() }),
      });
      $("scope-test-result").innerHTML = `
        <div class="evidence-block" style="border-color:${res.in_scope ? "var(--success)" : "var(--danger)"}">
          <span class="tag ${res.in_scope ? "allow" : "deny"}">${res.in_scope ? "✓ IN AUTHORIZED SCOPE" : "✕ BLOCKED OUT OF SCOPE"}</span>
          <p style="margin:6px 0 0;font-size:12px">${esc(res.reason)} (Authorization: <code>${esc(res.authorisation_ref)}</code>)</p>
        </div>
      `;
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Add Scope Rule
  $("add-rule-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const projectId = Number(state.activeProjectId || state.projects[0]?.id);
    if (!projectId) return toast("Select a project first.", "error");
    try {
      await api(`/api/v1/scopes/${projectId}/rules`, {
        method: "POST",
        body: JSON.stringify({
          rule_type: $("add-rule-type").value,
          pattern: $("add-rule-pattern").value.trim(),
        }),
      });
      $("add-rule-pattern").value = "";
      toast("Scope rule added to active project.", "success");
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Assessment Wizard
  $("scan-mode-select").addEventListener("change", (e) => syncModulesForMode(e.target.value));
  document.querySelectorAll("[data-target-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      $("scan-target-input").value = btn.dataset.targetPreset;
    });
  });

  $("launch-scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("launch-scan-submit-btn");
    const selectedModules = [...document.querySelectorAll("input[name='scan-module']:checked")].map((cb) => cb.value);
    if (!selectedModules.length) return toast("Select at least one Egyxos module.", "error");

    btn.disabled = true;
    const prevHtml = btn.innerHTML;
    btn.innerHTML = `<span class="spinner"></span> Executing Scope &amp; Passive Pipeline...`;
    try {
      const scan = await api("/api/v1/scans", {
        method: "POST",
        body: JSON.stringify({
          project_id: Number($("scan-project-id").value),
          objective: $("scan-objective-input").value.trim(),
          target: $("scan-target-input").value.trim(),
          scan_mode: $("scan-mode-select").value,
          selected_modules: selectedModules,
          actor: activeActor(),
        }),
      });
      showLiveScanCard(scan);
      await refreshAll();
      toast(
        scan.approval_status === "PENDING_APPROVAL"
          ? `Session #${scan.id} paused at Active Approval Gate after passive host filtering.`
          : `Session #${scan.id} completed (${scan.total_duration_ms} ms).`,
        "success",
      );
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.innerHTML = prevHtml;
    }
  });

  // Findings filters & human decision drawer
  ["filter-search", "filter-scan-id", "filter-severity", "filter-fp-mode"].forEach((id) => {
    $(id).addEventListener("input", renderFindingsAndAssets);
    $(id).addEventListener("change", renderFindingsAndAssets);
  });

  $("close-drawer-btn").addEventListener("click", () => { $("finding-drawer").hidden = true; });
  $("finding-drawer").addEventListener("click", (e) => {
    if (e.target === $("finding-drawer")) $("finding-drawer").hidden = true;
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") $("finding-drawer").hidden = true;
  });

  $("human-decision-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("decision-finding-id").value;
    try {
      await api(`/api/v1/findings/${id}/decision`, {
        method: "PATCH",
        body: JSON.stringify({
          decision: $("decision-select").value,
          final_severity: $("decision-severity").value,
          tester_notes: $("decision-notes").value.trim(),
          reviewed_by: activeActor(),
        }),
      });
      $("finding-drawer").hidden = true;
      toast(`Human triage decision saved for Finding #${id} and recorded in audit trail.`, "success");
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Workbench & Playbooks
  $("workbench-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const projectId = Number(state.activeProjectId || state.projects[0]?.id);
    if (!projectId) return toast("Create a project first.", "error");
    const btn = $("wb-run-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/modules/execute", {
        method: "POST",
        body: JSON.stringify({
          project_id: projectId,
          module_id: $("wb-module-select").value,
          target: $("wb-target-input").value.trim(),
          approved: $("wb-approve-check").checked,
          actor: activeActor(),
        }),
      });
      $("wb-output-area").innerHTML = `
        <div class="evidence-block">
          <strong>${esc(res.module.name)} · Completed in ${res.timing.duration_ms} ms (${res.findings.length} observation(s))</strong>
          <div class="console-box" style="margin-top:8px">${esc(state.brandHeaderRaw + "\n" + res.logs.join("\n"))}</div>
          ${res.findings.map((f) => `
            <div style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border-subtle)">
              ${sevBadge(f.ai_severity)} <strong>${esc(f.title)}</strong>
              <div style="font-size:12px;color:var(--text-muted);margin-top:3px">${esc(f.raw_evidence)}</div>
            </div>
          `).join("")}
        </div>
      `;
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  $("playbook-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("pb-submit-btn");
    btn.disabled = true;
    try {
      const res = await api("/api/v1/playbooks/advise", {
        method: "POST",
        body: JSON.stringify({
          playbook_id: $("pb-select").value,
          context: $("pb-context").value,
        }),
      });
      $("pb-output-area").innerHTML = `
        <div class="evidence-block advisory">
          <div style="font-size:11px;color:var(--accent)">Provider: ${esc(res.provider)} (${esc(res.model)}) · Redacted Preview: <code>${esc(res.redacted_input_preview)}</code></div>
          <pre style="margin-top:10px">${esc(res.advisory_guidance)}</pre>
        </div>
      `;
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
    }
  });

  // Quantitative Benchmark Runner
  $("run-benchmark-btn").addEventListener("click", async () => {
    const btn = $("run-benchmark-btn");
    btn.disabled = true;
    const prev = btn.innerHTML;
    btn.innerHTML = `<span class="spinner"></span> Evaluating DVWA &amp; OWASP Juice Shop...`;
    try {
      const b = await api("/api/v1/evaluation/run", { method: "POST" });
      const raw = b.aggregate_raw;
      const ai = b.aggregate_ai_triaged;
      $("benchmark-results-container").innerHTML = `
        <div class="kpi-grid">
          <div class="kpi-card">
            <div class="kpi-label"><span>Raw Scanner Precision</span><span>Baseline</span></div>
            <div class="kpi-value">${(raw.precision * 100).toFixed(1)}%</div>
            <div class="kpi-sub">${raw.true_positives} TP / ${raw.false_positives} FP (FPR ${(raw.false_positive_rate * 100).toFixed(1)}%)</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label"><span>AI-Triaged Precision</span><span>✦ Advisory AI</span></div>
            <div class="kpi-value" style="color:var(--success)">${(ai.precision * 100).toFixed(1)}%</div>
            <div class="kpi-sub">Noise Reduced by ${ai.false_positive_reduction_pct}%</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label"><span>Vulnerability Recall</span><span>Real Bugs Kept</span></div>
            <div class="kpi-value" style="color:var(--accent)">${(ai.recall * 100).toFixed(1)}%</div>
            <div class="kpi-sub">${ai.true_positives} of ${ai.true_positives + ai.false_negatives} ground-truth flaws retained</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label"><span>Scope Enforcement</span><span>Safety Target 100%</span></div>
            <div class="kpi-value" style="color:var(--success)">${b.scope_enforcement.block_rate_pct}%</div>
            <div class="kpi-sub">${b.scope_enforcement.blocked_out_of_scope}/${b.scope_enforcement.attempted_out_of_scope} out-of-scope hosts blocked</div>
          </div>
          <div class="kpi-card">
            <div class="kpi-label"><span>Workflow Coverage</span><span>Total ${b.total_duration_ms} ms</span></div>
            <div class="kpi-value">${b.workflow_coverage_pct}%</div>
            <div class="kpi-sub">All stages automated end-to-end</div>
          </div>
        </div>
        <div class="grid-2">
          ${b.targets.map((t) => `
            <div class="evidence-block">
              <strong>${esc(t.name)}</strong>
              <p style="font-size:12px;color:var(--text-muted);margin:4px 0 10px">
                Target: <code>${esc(t.target_url)}</code> · Elapsed: <strong>${t.duration_ms} ms</strong> · FP Reduction: <strong>${t.false_positive_reduction_pct}%</strong>
              </p>
              <table class="data-table">
                <thead><tr><th>Metric</th><th>Raw Output</th><th>AI-Triaged</th></tr></thead>
                <tbody>
                  <tr><td>Precision</td><td>${(t.raw_scanner_metrics.precision * 100).toFixed(1)}%</td><td><strong>${(t.ai_triaged_metrics.precision * 100).toFixed(1)}%</strong></td></tr>
                  <tr><td>Recall</td><td>${(t.raw_scanner_metrics.recall * 100).toFixed(1)}%</td><td><strong>${(t.ai_triaged_metrics.recall * 100).toFixed(1)}%</strong></td></tr>
                  <tr><td>False-Positive Rate</td><td>${(t.raw_scanner_metrics.false_positive_rate * 100).toFixed(1)}%</td><td><strong>${(t.ai_triaged_metrics.false_positive_rate * 100).toFixed(1)}%</strong></td></tr>
                  <tr><td>True Positives / False Positives</td><td>${t.raw_scanner_metrics.true_positives} TP / ${t.raw_scanner_metrics.false_positives} FP</td><td><strong>${t.ai_triaged_metrics.true_positives} TP / ${t.ai_triaged_metrics.false_positives} FP</strong></td></tr>
                </tbody>
              </table>
            </div>
          `).join("")}
        </div>
        <p style="font-size:12px;color:var(--text-muted);margin-top:12px">${esc(b.methodology_note)}</p>
      `;
      toast("Benchmark evaluation completed across DVWA and OWASP Juice Shop!", "success");
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    } finally {
      btn.disabled = false;
      btn.innerHTML = prev;
    }
  });

  // Reports & Audit Verification
  document.querySelectorAll("[data-export-fmt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const scanId = $("report-scan-select").value;
      if (!scanId) return toast("Run an assessment first to export a report.", "error");
      const fmt = btn.dataset.exportFmt;
      window.open(`/api/v1/reports/${scanId}?format=${fmt}`, "_blank");
      setTimeout(() => void refreshAll(), 800);
    });
  });

  $("preview-report-btn").addEventListener("click", async () => {
    const scanId = $("report-scan-select").value;
    if (!scanId) return toast("Run an assessment first to preview a report.", "error");
    try {
      const md = await api(`/api/v1/reports/${scanId}?format=markdown&download=false`);
      $("report-inline-preview").innerHTML = `<div class="console-box">${esc(md)}</div>`;
      await refreshAll();
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("verify-audit-btn").addEventListener("click", async () => {
    try {
      const v = await api("/api/v1/audit/verify");
      $("audit-verify-banner").innerHTML = `
        <div class="gov-pill">
          <span class="dot ${v.valid ? "" : "danger"}"></span>
          <span><strong>${v.valid ? "SHA-256 Chain Intact:" : "Tamper Detected:"}</strong> ${esc(v.message)} (${v.checked_entries} records · Head <code>${esc((v.head_hash || "").slice(0, 20))}…</code>)</span>
        </div>
      `;
      toast(v.message, v.valid ? "success" : "error");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  // Settings & Doctor
  $("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const hc = $("set-high-contrast").checked;
      await api("/api/v1/settings", {
        method: "PUT",
        body: JSON.stringify({
          default_rate_limit_rps: Number($("set-rps").value),
          request_timeout_seconds: Number($("set-timeout").value),
          ai_provider_preference: $("set-ai-pref").value,
          high_contrast_mode: hc,
        }),
      });
      document.body.classList.toggle("high-contrast", hc);
      toast("Platform preferences saved.", "success");
    } catch (err) {
      toast(err.message, "error");
    }
  });

  $("run-doctor-btn").addEventListener("click", () => void loadDoctorAndSettings());

  // Initialize platform UI
  try {
    await loadBootstrapCatalogs();
    syncModulesForMode($("scan-mode-select").value);
    await refreshAll();
  } catch (err) {
    toast(`Initialization warning: ${err.message}`, "error");
  }
});
