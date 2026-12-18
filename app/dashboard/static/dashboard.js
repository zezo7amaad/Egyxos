/* =========================================
   Egyxos Security Dashboard — Controller
   Connected directly to FastAPI (/api/*, /api/v1/*) & WebSockets (/ws/scans/{id})
   ========================================= */

const state = {
  activeView: "overview",
  activeProjectId: null,
  theme: document.documentElement.classList.contains("dark") ? "dark" : "light",
  timeframe: "7D",
  severityFilter: "All",
  statusFilter: "All",
  includeFp: true,
  searchQuery: "",
  selectedFindingIds: new Set(),
  chartInstance: null,
  doughnutInstance: null,
  overview: null,
  profiles: [],
  modulesCatalog: { core_modules: [], advanced_modules: [], all: [] },
  playbooks: [],
  scans: [],
  targetsData: { project: null, targets: [] },
  assets: [],
  findings: [],
  auditLogs: [],
  benchmarkResult: null,
  activeStreamScanId: null,
  ws: null,
  streamLines: [],
  streamBanner: "",
  streamProgress: 0,
  streamStatus: "IDLE",
  reportScanId: null,
  reportPreviewFormat: "markdown",
  reportPreviewText: "",
  lastLatencyMs: null,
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

let toastTimer = null;
function showToast(msg) {
  const el = $("toast");
  $("toastMsg").textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
}

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  const procMs = res.headers.get("X-Process-Time-Ms");
  if (procMs) state.lastLatencyMs = procMs;
  const ct = res.headers.get("content-type") || "";
  const body = ct.includes("application/json") ? await res.json() : await res.text();
  if (!res.ok) {
    const detail = body && (body.detail || body.message);
    throw new Error(typeof detail === "string" ? detail : `Request failed (${res.status})`);
  }
  return body;
}

function copyText(text, okMsg = "Copied to clipboard") {
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => showToast(okMsg)).catch(() => fallbackCopy(text, okMsg));
  } else {
    fallbackCopy(text, okMsg);
  }
}

function fallbackCopy(text, okMsg) {
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.style.position = "fixed";
  ta.style.opacity = "0";
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand("copy");
    showToast(okMsg);
  } catch {
    showToast("Unable to copy text");
  }
  document.body.removeChild(ta);
}

function toggleMobileSidebar(open) {
  $("sidebar")?.classList.toggle("mobile-open", open);
  $("mobileOverlay")?.classList.toggle("open", open);
}

function severityPill(sev) {
  const map = {
    Critical: "pill-critical",
    High: "pill-high",
    Medium: "pill-medium",
    Low: "pill-low",
    Info: "pill-info",
  };
  const clean = map[sev] ? sev : "Info";
  return `<span class="pill ${map[clean]}">${esc(clean)}</span>`;
}

function statusPill(status) {
  const s = String(status || "");
  let cls = "pill-info";
  if (["COMPLETED", "accepted", "allow", "HEALTHY"].includes(s)) cls = "pill-success";
  else if (["RUNNING", "QUEUED"].includes(s)) cls = "pill-low";
  else if (["PAUSED_AT_APPROVAL_GATE", "overridden", "pending_review"].includes(s)) cls = "pill-medium";
  else if (["FAILED", "BLOCKED", "deny", "dismissed_fp"].includes(s)) cls = "pill-critical";
  return `<span class="pill ${cls}">${esc(s)}</span>`;
}

function moduleDisplayName(modId) {
  const found = state.modulesCatalog.all.find((m) => m.id === modId);
  return found ? found.name : modId;
}

function updateActiveScansBadge() {
  const badge = $("activeScansBadge");
  if (!badge) return;
  const count = state.scans.filter((s) => ["RUNNING", "QUEUED", "PAUSED_AT_APPROVAL_GATE"].includes(s.status)).length;
  badge.textContent = String(count);
  badge.style.display = count > 0 ? "flex" : "none";
}

function projectParam(prefix = "?") {
  return state.activeProjectId ? `${prefix}project_id=${state.activeProjectId}` : "";
}

// =========================================
// Data Synchronization
// =========================================
async function refreshData() {
  const pq = projectParam("&");
  const pqFirst = projectParam("?");
  const [overview, profiles, modulesCatalog, playbooks, scans, targetsData, findings, assets] = await Promise.all([
    api(`/api/overview?range=${encodeURIComponent(state.timeframe)}${pq}`),
    api("/api/profiles"),
    api("/api/v1/modules"),
    api("/api/v1/playbooks"),
    api(`/api/scans${pqFirst}`),
    api(`/api/targets${pqFirst}`),
    api(`/api/findings${pqFirst}`),
    api(`/api/assets${pqFirst}`),
  ]);
  state.overview = overview;
  state.profiles = profiles;
  state.modulesCatalog = modulesCatalog;
  state.playbooks = playbooks;
  state.scans = scans;
  state.targetsData = targetsData;
  state.findings = findings;
  state.assets = assets;

  if (!state.activeProjectId && overview.project?.id) {
    state.activeProjectId = overview.project.id;
  }
  if (!state.reportScanId && scans.length) {
    state.reportScanId = scans[0].id;
  } else if (scans.length && !scans.some((s) => s.id === Number(state.reportScanId))) {
    state.reportScanId = scans[0].id;
  }

  if ($("topbarProjectLabel")) $("topbarProjectLabel").textContent = overview.project?.name || "Workspace";
  if ($("sidebarProjectName")) $("sidebarProjectName").textContent = overview.project?.name || "Egyxos Suite";
  if (state.lastLatencyMs && $("connStatusText")) {
    $("connStatusText").textContent = `Egyxos Engine • Online (v${overview.version} · ${Math.round(Number(state.lastLatencyMs))} ms)`;
  }

  populateProfileSelect($("modalScanProfile"));
  updateActiveScansBadge();
}

function populateProfileSelect(selectEl) {
  if (!selectEl || !state.profiles.length) return;
  const current = selectEl.value || "standard";
  selectEl.innerHTML = state.profiles.map((p) =>
    `<option value="${esc(p.id)}" ${p.id === current ? "selected" : ""}>${esc(p.name)}</option>`
  ).join("");
}

function filterFindingsList() {
  const q = state.searchQuery.trim().toLowerCase();
  return state.findings.filter((f) => {
    if (!state.includeFp && f.is_likely_false_positive) return false;
    if (state.severityFilter !== "All" && f.severity !== state.severityFilter) return false;
    if (state.statusFilter !== "All" && f.status !== state.statusFilter) return false;
    if (!q) return true;
    const hay = `${f.title} ${f.check_id} ${f.asset} ${f.endpoint} ${f.module_name || f.module} ${f.severity} ${f.category}`.toLowerCase();
    return hay.includes(q);
  });
}

// =========================================
// Navigation & View Rendering
// =========================================
function navigateTo(view) {
  state.activeView = view;
  document.querySelectorAll(".nav-item").forEach((el) => {
    el.classList.toggle("active", el.dataset.view === view);
  });
  toggleMobileSidebar(false);
  renderCurrentView();
}

function renderCurrentView() {
  const container = $("workspaceContent");
  const titles = {
    overview: "Overview",
    scanner: "Scanner & Live Console",
    targets: "Targets, Scope & Assets",
    findings: "Findings",
    scans: "Active Scans",
    modules: "Integrated Modules & Playbooks",
    benchmark: "Benchmark & Audit Trail",
    reports: "Reports",
  };
  $("pageTitle").textContent = titles[state.activeView] || "Overview";

  if (state.chartInstance) {
    state.chartInstance.destroy();
    state.chartInstance = null;
  }
  if (state.doughnutInstance) {
    state.doughnutInstance.destroy();
    state.doughnutInstance = null;
  }

  container.classList.remove("animate-fade");
  void container.offsetWidth;
  container.classList.add("animate-fade");

  switch (state.activeView) {
    case "overview": renderOverview(container); break;
    case "scanner": renderScanner(container); break;
    case "targets": renderTargets(container); break;
    case "findings": renderFindings(container); break;
    case "scans": renderScans(container); break;
    case "modules": renderModules(container); break;
    case "benchmark": renderBenchmark(container); break;
    case "reports": renderReports(container); break;
  }
}

// -----------------------------------------
// VIEW 1: Overview
// -----------------------------------------
function renderOverview(container) {
  const kpis = state.overview?.kpis || {
    total_findings: 0, critical_high: 0, active_scans: 0, targets_in_scope: 0,
    flagged_false_positives: 0, total_scans: 0, live_assets: 0, risk_score: 0,
  };
  const activeQueue = state.scans.filter((s) => ["RUNNING", "QUEUED", "PAUSED_AT_APPROVAL_GATE"].includes(s.status));
  const recentQueue = activeQueue.length ? activeQueue : state.scans.slice(0, 4);
  const filteredFindings = filterFindingsList().slice(0, 10);

  container.innerHTML = `
    <section class="kpi-grid">
      <div class="surface-card kpi-card">
        <div class="kpi-top">
          <div>
            <div class="kpi-label">Total Findings</div>
            <div class="kpi-val" style="margin-top:6px;">${kpis.total_findings}</div>
          </div>
          <span class="kpi-icon-box blue">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>
          </span>
        </div>
        <div class="kpi-sub">${kpis.flagged_false_positives} flagged likely false positive(s)</div>
      </div>

      <div class="surface-card kpi-card">
        <div class="kpi-top">
          <div>
            <div class="kpi-label">Critical / High</div>
            <div class="kpi-val" style="margin-top:6px;">${kpis.critical_high}</div>
          </div>
          <span class="kpi-icon-box rose">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>
          </span>
        </div>
        <div class="kpi-sub">Risk Posture Index: <strong>${kpis.risk_score}/100</strong></div>
      </div>

      <div class="surface-card kpi-card">
        <div class="kpi-top">
          <div>
            <div class="kpi-label">Active Scans</div>
            <div class="kpi-val" style="margin-top:6px;">${kpis.active_scans}</div>
          </div>
          <span class="kpi-icon-box emerald">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>
          </span>
        </div>
        <div class="kpi-sub">${kpis.total_scans} total session(s) recorded</div>
      </div>

      <div class="surface-card kpi-card">
        <div class="kpi-top">
          <div>
            <div class="kpi-label">Targets in Scope</div>
            <div class="kpi-val" style="margin-top:6px;">${kpis.targets_in_scope}</div>
          </div>
          <span class="kpi-icon-box indigo">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><circle cx="12" cy="12" r="6"/><circle cx="12" cy="12" r="2"/></svg>
          </span>
        </div>
        <div class="kpi-sub">${kpis.live_assets} live HTTP asset(s) verified</div>
      </div>
    </section>

    <section class="split-grid">
      <div class="surface-card card-pad">
        <div class="card-head">
          <div>
            <h2 class="card-title">Assessment &amp; Vulnerability Telemetry</h2>
            <p class="card-subtitle">Scans executed vs. actionable findings over ${esc(state.timeframe)}</p>
          </div>
          <div class="seg-group" role="group" aria-label="Chart timeframe">
            ${["7D", "30D", "1Y"].map((tf) => `
              <button type="button" onclick="switchTimeframe('${tf}')" class="seg-btn ${state.timeframe === tf ? "active" : ""}">${tf}</button>
            `).join("")}
          </div>
        </div>
        <div class="chart-wrap">
          <canvas id="egyxosChart"></canvas>
        </div>
      </div>

      <div class="surface-card card-pad" style="display:flex;flex-direction:column;justify-content:space-between;">
        <div class="card-head" style="margin-bottom:8px;">
          <div>
            <h2 class="card-title">Risk Posture &amp; Severity</h2>
            <p class="card-subtitle">Actionable findings breakdown</p>
          </div>
          <span class="pill ${kpis.risk_score >= 60 ? "pill-critical" : kpis.risk_score >= 25 ? "pill-medium" : "pill-success"}">${kpis.risk_score}/100</span>
        </div>
        <div class="doughnut-wrap">
          <canvas id="egyxosDoughnut"></canvas>
          <div class="doughnut-center">
            <span class="risk-score-num">${kpis.total_findings}</span>
            <span class="risk-score-lbl">Findings</span>
          </div>
        </div>
        <div class="pill-bar" style="justify-content:center;margin-top:8px;">
          <span class="pill pill-critical">Crit: ${state.overview?.severity?.Critical ?? 0}</span>
          <span class="pill pill-high">High: ${state.overview?.severity?.High ?? 0}</span>
          <span class="pill pill-medium">Med: ${state.overview?.severity?.Medium ?? 0}</span>
          <span class="pill pill-low">Low: ${state.overview?.severity?.Low ?? 0}</span>
        </div>
      </div>
    </section>

    <section class="split-grid" style="grid-template-columns:1fr 1.8fr;">
      <div class="surface-card card-pad" style="display:flex;flex-direction:column;">
        <div class="card-head">
          <div>
            <h2 class="card-title">Active Scan Queue</h2>
            <p class="card-subtitle">${activeQueue.length} active · ${state.scans.length} total</p>
          </div>
          <button type="button" onclick="navigateTo('scans')" class="btn-subtle btn-sm">Manage</button>
        </div>
        <div class="scan-queue-list">
          ${recentQueue.length ? recentQueue.map((s) => renderScanItemHTML(s)).join("") : `
            <div style="text-align:center;padding:24px 8px;" class="text-muted">
              <p style="margin:0 0 12px;font-size:12.5px;">No scans recorded yet. Launch an authorized lab assessment:</p>
              <div style="display:flex;gap:8px;justify-content:center;flex-wrap:wrap;">
                <button type="button" class="btn-primary btn-sm" onclick="quickStartScan('dvwa')">Scan DVWA Lab</button>
                <button type="button" class="btn-subtle btn-sm" onclick="quickStartScan('juice-shop')">Scan Juice Shop</button>
              </div>
            </div>
          `}
        </div>
      </div>

      <div class="surface-card card-pad">
        <div class="card-head">
          <div>
            <h2 class="card-title">Recent Findings</h2>
            <p class="card-subtitle">${state.searchQuery ? `Filtered by "${esc(state.searchQuery)}"` : "Click Inspect PoC to view HTTP evidence &amp; record analyst verdict"}</p>
          </div>
          <div class="pill-bar">
            ${["All", "Critical", "High", "Medium", "Low"].map((sev) => `
              <button type="button" onclick="setSeverityFilter('${sev}')" class="seg-btn ${state.severityFilter === sev ? "active" : ""}" style="background:${state.severityFilter === sev ? "var(--primary)" : "var(--bg-input)"};color:${state.severityFilter === sev ? "#fff" : "var(--text-secondary)"}">${sev}</button>
            `).join("")}
          </div>
        </div>
        ${renderFindingsTableHTML(filteredFindings, false)}
      </div>
    </section>
  `;

  initAnalyticsChart();
  initDoughnutChart();
}

function renderScanItemHTML(s) {
  return `
    <div class="scan-queue-item">
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;">
        <div style="min-width:0;">
          <div style="font-size:12.5px;font-weight:700;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">#${s.id} · ${esc(s.target)}</div>
          <div style="font-size:11px;" class="text-muted">${esc(s.mode)} · ${s.findings_count} finding(s)</div>
        </div>
        ${statusPill(s.status)}
      </div>
      <div class="progress-track"><div class="progress-fill" style="width:${s.progress}%"></div></div>
      <div style="display:flex;align-items:center;justify-content:space-between;font-size:11px;">
        <span class="text-muted">${s.progress}% · ${s.duration_ms || 0} ms</span>
        <div style="display:flex;gap:6px;">
          ${s.approval_status === "PENDING_APPROVAL" ? `<button type="button" class="btn-success" onclick="approveScan(${s.id})">Approve</button>` : ""}
          ${["RUNNING", "QUEUED", "PAUSED_AT_APPROVAL_GATE"].includes(s.status) ? `<button type="button" class="btn-danger" onclick="cancelActiveScan(${s.id})">Cancel</button>` : ""}
          <button type="button" class="btn-subtle btn-sm" onclick="attachConsoleToScan(${s.id})">Console</button>
        </div>
      </div>
    </div>
  `;
}

function renderFindingsTableHTML(list, withSelection = false) {
  if (!list.length) {
    return `<div style="text-align:center;padding:30px 12px;" class="text-muted">No findings match the current filter. Launch a scan on DVWA or OWASP Juice Shop to populate results.</div>`;
  }
  return `
    <div class="table-wrap">
      <table class="data-table">
        <thead>
          <tr>
            ${withSelection ? `<th style="width:28px;"><input type="checkbox" aria-label="Select all visible findings" onchange="toggleAllVisibleFindings(this.checked)" /></th>` : ""}
            <th>Vulnerability</th>
            <th>Target</th>
            <th>Egyxos Module</th>
            <th>Severity</th>
            <th>Status</th>
            <th style="text-align:right;">Action</th>
          </tr>
        </thead>
        <tbody>
          ${list.map((f) => `
            <tr>
              ${withSelection ? `<td><input type="checkbox" ${state.selectedFindingIds.has(f.id) ? "checked" : ""} onchange="toggleFindingSelection(${f.id}, this.checked)" aria-label="Select finding ${f.id}" /></td>` : ""}
              <td>
                <div style="font-weight:600;">${esc(f.title)}</div>
                <div style="font-size:11px;" class="text-muted"><code>${esc(f.check_id)}</code>${f.cwe_id ? ` · ${esc(f.cwe_id)}` : ""}${f.is_likely_false_positive ? " · Flagged Likely FP" : ""}</div>
              </td>
              <td class="mono" style="font-size:12px;">${esc(f.asset)}</td>
              <td style="font-size:12.5px;" class="text-muted">${esc(f.module_name || moduleDisplayName(f.module))}</td>
              <td>${severityPill(f.severity)}</td>
              <td>${statusPill(f.status)}</td>
              <td style="text-align:right;">
                <button type="button" onclick="openInspectModal(${f.id})" class="btn-subtle btn-sm">Inspect PoC</button>
              </td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
  `;
}

// -----------------------------------------
// VIEW 2: Scanner / Launcher + Live WebSocket Console
// -----------------------------------------
function renderScanner(container) {
  const defaultProfile = state.profiles.find((p) => p.id === "standard")?.modules.map((m) => m.id) || [
    "egyxos-recon-passive", "egyxos-http-probe", "egyxos-vuln-scanner",
  ];
  const canCancel = state.activeStreamScanId && ["RUNNING", "QUEUED", "CONNECTING"].includes(state.streamStatus);
  container.innerHTML = `
    <div class="split-grid" style="grid-template-columns:1fr 1.55fr;">
      <div class="surface-card card-pad">
        <h2 class="card-title">Assessment Launcher</h2>
        <p class="card-subtitle" style="margin-bottom:16px;">Select an authorized target and Egyxos modules to stream live over WebSockets.</p>
        <form id="scannerLaunchForm" onsubmit="submitScannerLaunch(event)" style="display:flex;flex-direction:column;gap:14px;">
          <div>
            <label class="kpi-label" style="display:block;margin-bottom:6px;" for="launchTarget">Target URL or Domain</label>
            <input type="text" id="launchTarget" class="input-field" required value="dvwa" placeholder="e.g., dvwa, juice-shop, http://127.0.0.1:8080" />
            <div class="pill-bar" style="margin-top:8px;">
              <button type="button" class="btn-subtle btn-sm" onclick="document.getElementById('launchTarget').value='dvwa'">DVWA Lab</button>
              <button type="button" class="btn-subtle btn-sm" onclick="document.getElementById('launchTarget').value='juice-shop'">Juice Shop Lab</button>
            </div>
          </div>

          <div>
            <label class="kpi-label" style="display:block;margin-bottom:6px;" for="launchProfile">Scan Profile</label>
            <select id="launchProfile" class="input-field" onchange="syncLaunchProfileModules(this.value)">
              ${state.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === "standard" ? "selected" : ""}>${esc(p.name)}</option>`).join("")}
            </select>
          </div>

          <div>
            <label class="kpi-label" style="display:block;margin-bottom:8px;">Integrated Egyxos Modules</label>
            <div style="display:flex;flex-direction:column;gap:8px;max-height:220px;overflow-y:auto;padding-right:4px;">
              ${state.modulesCatalog.all.map((m) => `
                <label class="module-check-item">
                  <input type="checkbox" name="launchMod" value="${esc(m.id)}" ${defaultProfile.includes(m.id) ? "checked" : ""} />
                  <div>
                    <div style="font-size:12.5px;font-weight:600;">${esc(m.name)}</div>
                    <div style="font-size:11px;" class="text-muted">${esc(m.category)} · ${m.layer === "core" ? "Core" : "Advanced"}</div>
                  </div>
                </label>
              `).join("")}
            </div>
          </div>

          <label style="display:flex;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;">
            <input type="checkbox" id="launchRequireApproval" style="width:16px;height:16px;accent-color:var(--primary);" />
            <span>Pause at Supervisor Approval Gate before active modules</span>
          </label>

          <button type="submit" class="btn-primary" id="launchSubmitBtn">▶ Start Live Assessment</button>
        </form>
      </div>

      <div class="surface-card card-pad" style="display:flex;flex-direction:column;">
        <div class="card-head" style="margin-bottom:10px;">
          <div>
            <h2 class="card-title">Live Execution Console ${state.activeStreamScanId ? `· Session #${state.activeStreamScanId}` : ""}</h2>
            <p class="card-subtitle">Real-time WebSocket stream (<span id="wsStateText">${esc(state.streamStatus)}</span>)</p>
          </div>
          <span id="consoleProgressText" style="font-size:13px;font-weight:700;color:var(--primary);">${state.streamProgress}%</span>
        </div>
        <div class="progress-track" style="margin-bottom:12px;">
          <div id="consoleProgressBar" class="progress-fill" style="width:${state.streamProgress}%"></div>
        </div>
        <div class="terminal-frame">
          <div class="terminal-header">
            <div class="terminal-dots" aria-hidden="true">
              <span style="background:#ef4444;"></span>
              <span style="background:#f59e0b;"></span>
              <span style="background:#10b981;"></span>
              <code style="color:#94a3b8;font-size:11.5px;margin-left:8px;">egyxos-worker-stream</code>
            </div>
            <div style="display:flex;gap:6px;align-items:center;">
              ${canCancel ? `<button type="button" class="btn-danger" onclick="cancelActiveScan(${state.activeStreamScanId})">Cancel Scan</button>` : ""}
              <button type="button" class="btn-subtle btn-sm" onclick="copyConsoleLog()">Copy Log</button>
              <button type="button" class="btn-subtle btn-sm" onclick="downloadConsoleLog()">Download .log</button>
            </div>
          </div>
          <div id="liveConsoleBox" class="console-box" style="height:410px;"></div>
        </div>
      </div>
    </div>
  `;
  renderConsoleOutput();
}

function renderConsoleOutput() {
  const box = $("liveConsoleBox");
  if (!box) return;
  const parts = [];
  if (state.streamBanner) parts.push(state.streamBanner);
  if (state.streamLines.length) parts.push(state.streamLines.join("\n"));
  else if (!state.streamBanner) parts.push("[EGYXOS] Live WebSocket console ready. Select a target and click 'Start Live Assessment'.");
  box.textContent = parts.join("\n");
  box.scrollTop = box.scrollHeight;
}

function copyConsoleLog() {
  const text = [state.streamBanner, ...state.streamLines].filter(Boolean).join("\n");
  if (!text) return showToast("Console is empty");
  copyText(text, "Console output copied");
}

function downloadConsoleLog() {
  const text = [state.streamBanner, ...state.streamLines].filter(Boolean).join("\n");
  const blob = new Blob([text], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `egyxos-session-${state.activeStreamScanId || "console"}.log`;
  a.click();
  URL.revokeObjectURL(url);
}

function syncLaunchProfileModules(profileId) {
  const prof = state.profiles.find((p) => p.id === profileId);
  if (!prof) return;
  const ids = new Set(prof.modules.map((m) => m.id));
  document.querySelectorAll("input[name='launchMod']").forEach((cb) => {
    cb.checked = ids.has(cb.value);
  });
}

async function submitScannerLaunch(e) {
  e.preventDefault();
  const target = $("launchTarget").value.trim();
  const profile = $("launchProfile").value;
  const modules = [...document.querySelectorAll("input[name='launchMod']:checked")].map((cb) => cb.value);
  const requireApproval = Boolean($("launchRequireApproval")?.checked);
  if (!modules.length) return showToast("Select at least one Egyxos module.");
  await launchAndStreamScan(target, profile, modules, null, requireApproval);
}

async function launchAndStreamScan(target, profile = "standard", modules = null, rps = null, requireApproval = false) {
  try {
    const scan = await api("/api/scans", {
      method: "POST",
      body: JSON.stringify({
        target,
        profile,
        modules,
        project_id: state.activeProjectId,
        rate_limit_rps: rps,
        require_approval: requireApproval,
      }),
    });
    showToast(
      scan.status === "PAUSED_AT_APPROVAL_GATE"
        ? `Assessment #${scan.id} paused at Supervisor Approval Gate`
        : `Assessment #${scan.id} started on ${target}`,
    );
    await refreshData();
    attachConsoleToScan(scan.id);
  } catch (err) {
    showToast(err.message);
  }
}

function attachConsoleToScan(scanId) {
  state.activeStreamScanId = scanId;
  state.streamBanner = "";
  state.streamLines = [];
  state.streamProgress = 0;
  state.streamStatus = "CONNECTING";
  if (state.ws) {
    try { state.ws.close(); } catch {}
    state.ws = null;
  }
  if (state.activeView !== "scanner") {
    navigateTo("scanner");
  } else {
    renderCurrentView();
  }

  const proto = location.protocol === "https:" ? "wss:" : "ws:";
  const ws = new WebSocket(`${proto}//${location.host}/ws/scans/${scanId}`);
  state.ws = ws;

  ws.onmessage = async (event) => {
    const msg = JSON.parse(event.data);
    if (msg.type === "ping") return;
    if (msg.type === "banner") {
      state.streamBanner = msg.message;
    } else if (msg.type === "log" || msg.type === "finding") {
      if (msg.message) state.streamLines.push(msg.message);
    } else if (msg.type === "status") {
      if (msg.message) state.streamLines.push(msg.message);
      if (typeof msg.progress === "number") state.streamProgress = msg.progress;
      if (msg.status) state.streamStatus = msg.status;
    } else if (msg.type === "end") {
      await refreshData();
      if (state.activeView === "overview") renderCurrentView();
    } else if (msg.type === "error") {
      state.streamLines.push(`[ERROR] ${msg.message}`);
    }
    if ($("consoleProgressBar")) $("consoleProgressBar").style.width = `${state.streamProgress}%`;
    if ($("consoleProgressText")) $("consoleProgressText").textContent = `${state.streamProgress}%`;
    if ($("wsStateText")) $("wsStateText").textContent = state.streamStatus;
    renderConsoleOutput();
  };

  ws.onerror = () => {
    state.streamStatus = "DISCONNECTED";
    if ($("wsStateText")) $("wsStateText").textContent = "DISCONNECTED";
  };
}

// -----------------------------------------
// VIEW 3: Targets, Scope & Discovered Live Assets
// -----------------------------------------
function renderTargets(container) {
  const q = state.searchQuery.trim().toLowerCase();
  const rules = (state.targetsData.targets || []).filter((r) =>
    !q || r.pattern.toLowerCase().includes(q) || r.notes.toLowerCase().includes(q)
  );
  const assets = (state.assets || []).filter((a) =>
    !q || a.hostname.toLowerCase().includes(q) || (a.url || "").toLowerCase().includes(q)
  );
  const proj = state.targetsData.project;

  container.innerHTML = `
    <div class="two-col-grid" style="margin-bottom:20px;">
      <div class="surface-card card-pad">
        <h2 class="card-title">Add Scope Rule</h2>
        <p class="card-subtitle" style="margin-bottom:14px;">Active project: <strong>${esc(proj?.name || "Workspace")}</strong> (${esc(proj?.authorisation_ref || "AUTH")})</p>
        <form onsubmit="submitAddTarget(event)" style="display:flex;flex-direction:column;gap:12px;">
          <div style="display:flex;gap:10px;">
            <select id="newTargetType" class="input-field" style="width:130px;">
              <option value="allow">ALLOW</option>
              <option value="deny">DENY</option>
            </select>
            <input type="text" id="newTargetPattern" class="input-field" required placeholder="e.g., staging.example.test or 10.0.0.0/24" />
          </div>
          <input type="text" id="newTargetNotes" class="input-field" placeholder="Scope note / authorization reference..." />
          <button type="submit" class="btn-primary">Add to Scope Policy</button>
        </form>
      </div>

      <div class="surface-card card-pad">
        <h2 class="card-title">Live Scope Boundary Check</h2>
        <p class="card-subtitle" style="margin-bottom:14px;">Verify whether a candidate URL or IP is permitted (deny rules always override allow rules).</p>
        <form onsubmit="submitScopeCheck(event)" style="display:flex;gap:10px;margin-bottom:12px;">
          <input type="text" id="scopeCheckInput" class="input-field" required value="http://local.egyxos.lab/lab-targets/dvwa" />
          <button type="submit" class="btn-subtle">Validate</button>
        </form>
        <div id="scopeCheckResult" style="font-size:13px;"></div>
      </div>
    </div>

    <div class="cards-grid-3" style="margin-bottom:22px;">
      ${rules.map((r) => `
        <div class="surface-card card-pad" style="display:flex;flex-direction:column;justify-content:space-between;gap:12px;">
          <div>
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px;">
              ${statusPill(r.rule_type)}
              <button type="button" class="btn-danger" onclick="removeTargetRule(${r.id})">Remove</button>
            </div>
            <div class="mono" style="font-size:14px;font-weight:700;word-break:break-all;">${esc(r.pattern)}</div>
            <p class="card-subtitle" style="margin-top:4px;">${esc(r.notes || "Authorized scope rule")}</p>
          </div>
          ${r.rule_type === "allow" ? `
            <button type="button" class="btn-subtle btn-sm" onclick="quickStartScan('${esc(r.pattern)}')">▶ Scan Target</button>
          ` : `<span class="text-muted" style="font-size:11.5px;">Explicit exclusion boundary</span>`}
        </div>
      `).join("")}
    </div>

    <div class="surface-card card-pad">
      <div class="card-head">
        <div>
          <h2 class="card-title">Discovered Live Assets Inventory (${assets.length})</h2>
          <p class="card-subtitle">Normalized hosts, HTTP status codes, and fingerprinted technology stacks</p>
        </div>
      </div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>Scan</th><th>Hostname</th><th>Service URL</th><th>State</th><th>Title</th><th>Technologies</th></tr></thead>
          <tbody>
            ${assets.length ? assets.slice(0, 25).map((a) => `
              <tr>
                <td>#${a.scan_id}</td>
                <td class="mono" style="font-weight:600;">${esc(a.hostname)}</td>
                <td class="mono" style="font-size:12px;">${esc(a.url)}</td>
                <td>${a.is_live ? `<span class="pill pill-success">LIVE (${a.http_status})</span>` : `<span class="pill pill-info">Passive</span>`}</td>
                <td>${esc(a.page_title || "—")}</td>
                <td>${(a.technologies || []).map((t) => `<span class="pill pill-low" style="margin:1px;">${esc(t)}</span>`).join(" ") || "—"}</td>
              </tr>
            `).join("") : `<tr><td colspan="6" class="text-muted" style="text-align:center;padding:22px;">No discovered assets recorded yet.</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

async function submitAddTarget(e) {
  e.preventDefault();
  try {
    await api("/api/targets", {
      method: "POST",
      body: JSON.stringify({
        rule_type: $("newTargetType").value,
        pattern: $("newTargetPattern").value.trim(),
        notes: $("newTargetNotes").value.trim(),
        project_id: state.targetsData.project?.id || state.activeProjectId,
      }),
    });
    showToast("Scope rule added");
    await refreshData();
    renderCurrentView();
  } catch (err) {
    showToast(err.message);
  }
}

async function removeTargetRule(ruleId) {
  try {
    await api(`/api/targets/${ruleId}`, { method: "DELETE" });
    showToast("Scope rule removed");
    await refreshData();
    renderCurrentView();
  } catch (err) {
    showToast(err.message);
  }
}

async function submitScopeCheck(e) {
  e.preventDefault();
  try {
    const res = await api("/api/v1/scopes/validate", {
      method: "POST",
      body: JSON.stringify({
        project_id: state.targetsData.project?.id || state.activeProjectId || 1,
        target: $("scopeCheckInput").value.trim(),
      }),
    });
    $("scopeCheckResult").innerHTML = `
      <div class="bg-subtle" style="padding:10px 12px;border-radius:12px;border:1px solid var(--border-color);">
        ${res.in_scope ? `<span class="pill pill-success">IN SCOPE</span>` : `<span class="pill pill-critical">BLOCKED</span>`}
        <span style="margin-left:8px;">${esc(res.reason)}</span>
      </div>
    `;
  } catch (err) {
    showToast(err.message);
  }
}

function quickStartScan(target) {
  launchAndStreamScan(target, "standard");
}

// -----------------------------------------
// VIEW 4: Findings (Multi-Filter + Bulk Triage)
// -----------------------------------------
function renderFindings(container) {
  const list = filterFindingsList();
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const f of state.findings) {
    if (!f.is_likely_false_positive && counts[f.severity] !== undefined) counts[f.severity] += 1;
  }
  const selectedCount = state.selectedFindingIds.size;

  container.innerHTML = `
    <section class="kpi-grid" style="margin-bottom:20px;">
      <div class="surface-card kpi-card"><div class="kpi-label">Critical</div><div class="kpi-val" style="color:#e11d48;">${counts.Critical}</div></div>
      <div class="surface-card kpi-card"><div class="kpi-label">High</div><div class="kpi-val" style="color:#ea580c;">${counts.High}</div></div>
      <div class="surface-card kpi-card"><div class="kpi-label">Medium</div><div class="kpi-val" style="color:#d97706;">${counts.Medium}</div></div>
      <div class="surface-card kpi-card"><div class="kpi-label">Low</div><div class="kpi-val" style="color:var(--primary);">${counts.Low}</div></div>
    </section>

    <section class="surface-card card-pad">
      <div class="card-head">
        <div>
          <h2 class="card-title">All Findings (${list.length})</h2>
          <p class="card-subtitle">Unified, deduplicated results with redacted evidence and advisory AI triage</p>
        </div>
        <div class="pill-bar">
          <select class="input-field" style="width:155px;padding:6px 10px;font-size:12px;" onchange="setStatusFilter(this.value)" aria-label="Filter by status">
            ${["All", "pending_review", "accepted", "overridden", "dismissed_fp"].map((st) => `
              <option value="${st}" ${state.statusFilter === st ? "selected" : ""}>Status: ${st}</option>
            `).join("")}
          </select>
          <label style="display:inline-flex;align-items:center;gap:6px;font-size:12px;margin:0 6px;cursor:pointer;">
            <input type="checkbox" ${state.includeFp ? "checked" : ""} onchange="toggleIncludeFp(this.checked)" />
            Show Flagged FPs
          </label>
          ${["All", "Critical", "High", "Medium", "Low", "Info"].map((sev) => `
            <button type="button" onclick="setSeverityFilter('${sev}')" class="seg-btn ${state.severityFilter === sev ? "active" : ""}" style="background:${state.severityFilter === sev ? "var(--primary)" : "var(--bg-input)"};color:${state.severityFilter === sev ? "#fff" : "var(--text-secondary)"}">${sev}</button>
          `).join("")}
        </div>
      </div>

      ${selectedCount ? `
        <div class="bulk-bar">
          <span style="font-size:13px;font-weight:700;">${selectedCount} finding(s) selected</span>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <button type="button" class="btn-success" onclick="runBulkDecision('accepted')">✓ Bulk Accept</button>
            <button type="button" class="btn-danger" onclick="runBulkDecision('dismissed_fp')">⚑ Bulk Dismiss FP</button>
            <button type="button" class="btn-subtle btn-sm" onclick="clearFindingSelection()">Clear</button>
          </div>
        </div>
      ` : ""}

      ${renderFindingsTableHTML(list, true)}
    </section>
  `;
}

function toggleIncludeFp(checked) {
  state.includeFp = checked;
  renderCurrentView();
}

function setStatusFilter(st) {
  state.statusFilter = st;
  renderCurrentView();
}

function toggleFindingSelection(id, checked) {
  if (checked) state.selectedFindingIds.add(id);
  else state.selectedFindingIds.delete(id);
  renderCurrentView();
}

function toggleAllVisibleFindings(checked) {
  const list = filterFindingsList();
  for (const f of list) {
    if (checked) state.selectedFindingIds.add(f.id);
    else state.selectedFindingIds.delete(f.id);
  }
  renderCurrentView();
}

function clearFindingSelection() {
  state.selectedFindingIds.clear();
  renderCurrentView();
}

async function runBulkDecision(decision) {
  const ids = [...state.selectedFindingIds];
  if (!ids.length) return;
  try {
    const res = await api("/api/findings/bulk-decision", {
      method: "POST",
      body: JSON.stringify({
        finding_ids: ids,
        decision,
        notes: `Bulk ${decision} from Findings register`,
        operator: "Security Operator",
      }),
    });
    state.selectedFindingIds.clear();
    showToast(`Updated ${res.updated} finding(s)`);
    await refreshData();
    renderCurrentView();
  } catch (err) {
    showToast(err.message);
  }
}

// -----------------------------------------
// VIEW 5: Active & Historical Scans
// -----------------------------------------
function renderScans(container) {
  container.innerHTML = `
    <div class="surface-card card-pad">
      <div class="card-head">
        <div>
          <h2 class="card-title">Assessment Sessions (${state.scans.length})</h2>
          <p class="card-subtitle">Live running scans, approval gates, cancellation, and completed sessions</p>
        </div>
        <button type="button" class="btn-primary btn-sm" onclick="openNewScanModal()">+ New Scan</button>
      </div>
      <div style="display:flex;flex-direction:column;gap:12px;">
        ${state.scans.length ? state.scans.map((s) => `
          <div style="display:flex;flex-direction:column;gap:6px;">
            ${renderScanItemHTML(s)}
            ${!["RUNNING", "QUEUED"].includes(s.status) ? `
              <div style="display:flex;justify-content:flex-end;gap:6px;padding:0 4px 6px;">
                <button type="button" class="btn-subtle btn-sm" onclick="openScanReport(${s.id})">Report</button>
                <button type="button" class="btn-danger" onclick="deleteScanRecord(${s.id})">Delete</button>
              </div>
            ` : ""}
          </div>
        `).join("") : `<div class="text-muted" style="padding:20px 0;">No scans executed yet.</div>`}
      </div>
    </div>
  `;
}

async function approveScan(scanId) {
  try {
    await api(`/api/scans/${scanId}/approve`, { method: "POST" });
    showToast(`Scan #${scanId} approved & started`);
    await refreshData();
    attachConsoleToScan(scanId);
  } catch (err) {
    showToast(err.message);
  }
}

async function cancelActiveScan(scanId) {
  try {
    await api(`/api/scans/${scanId}/cancel`, { method: "POST" });
    showToast(`Scan #${scanId} cancelled`);
    await refreshData();
    renderCurrentView();
  } catch (err) {
    showToast(err.message);
  }
}

async function deleteScanRecord(scanId) {
  try {
    await api(`/api/scans/${scanId}`, { method: "DELETE" });
    showToast(`Scan #${scanId} deleted`);
    await refreshData();
    renderCurrentView();
  } catch (err) {
    showToast(err.message);
  }
}

function openScanReport(scanId) {
  state.reportScanId = scanId;
  navigateTo("reports");
}

// -----------------------------------------
// VIEW 6: Integrated Modules & Playbooks
// -----------------------------------------
function renderModules(container) {
  container.innerHTML = `
    <div class="two-col-grid" style="margin-bottom:20px;">
      <div class="surface-card card-pad">
        <h2 class="card-title">Module Workbench</h2>
        <p class="card-subtitle" style="margin-bottom:14px;">Execute any single Core or Advanced Egyxos module directly against an authorized target.</p>
        <form onsubmit="submitWorkbenchModule(event)" style="display:flex;flex-direction:column;gap:12px;">
          <select id="wbModule" class="input-field">
            ${state.modulesCatalog.all.map((m) => `<option value="${esc(m.id)}">[${m.layer.toUpperCase()}] ${esc(m.name)}</option>`).join("")}
          </select>
          <input type="text" id="wbTarget" class="input-field" required value="juice-shop" placeholder="Target URL or lab profile" />
          <button type="submit" class="btn-primary" id="wbRunBtn">▶ Run Module</button>
        </form>
        <div id="wbResult" style="margin-top:14px;"></div>
      </div>

      <div class="surface-card card-pad">
        <h2 class="card-title">Advisory Security Playbook Advisor</h2>
        <p class="card-subtitle" style="margin-bottom:14px;">Secrets and prompt-injection patterns are automatically redacted before analysis.</p>
        <form onsubmit="submitPlaybookAdvise(event)" style="display:flex;flex-direction:column;gap:12px;">
          <select id="pbSelect" class="input-field">
            ${state.playbooks.map((p) => `<option value="${esc(p.id)}">${esc(p.name)} (${esc(p.category)})</option>`).join("")}
          </select>
          <textarea id="pbContext" class="input-field" rows="3" required>GET /lab-targets/dvwa/setup.php -> HTTP 200 | Set-Cookie: PHPSESSID=secret123</textarea>
          <button type="submit" class="btn-subtle" id="pbRunBtn">Analyze with Redaction</button>
        </form>
        <div id="pbResult" style="margin-top:14px;"></div>
      </div>
    </div>

    <div class="cards-grid-3">
      ${state.modulesCatalog.all.map((m) => `
        <div class="surface-card card-pad">
          <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
            <span class="pill ${m.layer === "core" ? "pill-low" : "pill-purple"}">${m.layer === "core" ? "Core Academic" : "Advanced"}</span>
            <span class="pill ${m.requires_approval ? "pill-medium" : "pill-success"}">${m.requires_approval ? "Approval-Gated" : "Passive"}</span>
          </div>
          <div style="font-weight:700;margin-bottom:4px;">${esc(m.name)}</div>
          <p class="card-subtitle">${esc(m.description)}</p>
        </div>
      `).join("")}
    </div>
  `;
}

async function submitWorkbenchModule(e) {
  e.preventDefault();
  const btn = $("wbRunBtn");
  btn.disabled = true;
  try {
    const res = await api("/api/v1/modules/execute", {
      method: "POST",
      body: JSON.stringify({
        project_id: state.targetsData.project?.id || state.activeProjectId || 1,
        module_id: $("wbModule").value,
        target: $("wbTarget").value.trim(),
        approved: true,
      }),
    });
    $("wbResult").innerHTML = `
      <div class="console-box wrap-pre" style="max-height:200px;">${esc(res.logs.join("\n"))}\n\nObservations: ${res.findings.length} (${res.timing.duration_ms} ms)</div>
    `;
    showToast(`${res.module.name} completed (${res.findings.length} observation(s))`);
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
  }
}

async function submitPlaybookAdvise(e) {
  e.preventDefault();
  const btn = $("pbRunBtn");
  btn.disabled = true;
  try {
    const res = await api("/api/v1/playbooks/advise", {
      method: "POST",
      body: JSON.stringify({ playbook_id: $("pbSelect").value, context: $("pbContext").value }),
    });
    $("pbResult").innerHTML = `
      <div class="console-box wrap-pre" style="max-height:200px;">Provider: ${esc(res.provider)} (${esc(res.model)})\n\n${esc(res.advisory_guidance)}</div>
    `;
  } catch (err) {
    showToast(err.message);
  } finally {
    btn.disabled = false;
  }
}

// -----------------------------------------
// VIEW 7: Benchmark & SHA-256 Audit Trail
// -----------------------------------------
async function renderBenchmark(container) {
  if (!state.auditLogs.length) {
    try { state.auditLogs = await api("/api/v1/audit?limit=40"); } catch {}
  }
  const b = state.benchmarkResult;
  container.innerHTML = `
    <div class="surface-card card-pad" style="margin-bottom:20px;">
      <div class="card-head">
        <div>
          <h2 class="card-title">DVWA &amp; OWASP Juice Shop Accuracy Benchmark</h2>
          <p class="card-subtitle">Measures Precision, Recall, False-Positive Reduction, and 100% Out-of-Scope Enforcement</p>
        </div>
        <button type="button" class="btn-primary" id="runBenchBtn" onclick="executeBenchmark()">▶ Run Benchmark Suite</button>
      </div>
      ${b ? `
        <div class="kpi-grid" style="margin-bottom:0;">
          <div class="bg-subtle" style="padding:14px;border-radius:14px;"><div class="kpi-label">Raw Precision</div><div class="kpi-val">${(b.aggregate_raw.precision * 100).toFixed(1)}%</div></div>
          <div class="bg-subtle" style="padding:14px;border-radius:14px;"><div class="kpi-label">AI-Triaged Precision</div><div class="kpi-val" style="color:#10b981;">${(b.aggregate_ai_triaged.precision * 100).toFixed(1)}%</div></div>
          <div class="bg-subtle" style="padding:14px;border-radius:14px;"><div class="kpi-label">Recall</div><div class="kpi-val" style="color:var(--primary);">${(b.aggregate_ai_triaged.recall * 100).toFixed(1)}%</div></div>
          <div class="bg-subtle" style="padding:14px;border-radius:14px;"><div class="kpi-label">Scope Block Rate</div><div class="kpi-val" style="color:#10b981;">${b.scope_enforcement.block_rate_pct}%</div></div>
        </div>
      ` : `<p class="card-subtitle">Click <strong>Run Benchmark Suite</strong> to evaluate live accuracy metrics.</p>`}
    </div>

    <div class="surface-card card-pad">
      <div class="card-head">
        <div>
          <h2 class="card-title">Tamper-Evident SHA-256 Audit Trail</h2>
          <p class="card-subtitle">Cryptographically hash-chained governance &amp; approval events</p>
        </div>
        <button type="button" class="btn-success" onclick="verifyAuditIntegrity()">✓ Verify SHA-256 Chain</button>
      </div>
      <div id="auditVerifyMsg" style="margin-bottom:12px;"></div>
      <div class="table-wrap">
        <table class="data-table">
          <thead><tr><th>#</th><th>Actor</th><th>Action</th><th>Target</th><th>Hash</th></tr></thead>
          <tbody>
            ${state.auditLogs.slice(0, 20).map((e) => `
              <tr>
                <td>${e.id}</td>
                <td>${esc(e.actor)}</td>
                <td><code>${esc(e.action)}</code></td>
                <td class="mono" style="font-size:12px;">${esc(e.target)}</td>
                <td class="mono" style="font-size:11px;">${esc((e.entry_hash || "").slice(0, 14))}…</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

async function executeBenchmark() {
  const btn = $("runBenchBtn");
  if (btn) btn.disabled = true;
  try {
    state.benchmarkResult = await api("/api/v1/evaluation/run", { method: "POST" });
    state.auditLogs = await api("/api/v1/audit?limit=40");
    showToast("Benchmark completed across DVWA & OWASP Juice Shop");
    renderCurrentView();
  } catch (err) {
    showToast(err.message);
  }
}

async function verifyAuditIntegrity() {
  try {
    const res = await api("/api/v1/audit/verify");
    $("auditVerifyMsg").innerHTML = `<span class="pill ${res.valid ? "pill-success" : "pill-critical"}">${esc(res.message)} (${res.checked_entries} entries)</span>`;
    showToast(res.message);
  } catch (err) {
    showToast(err.message);
  }
}

// -----------------------------------------
// VIEW 8: Reports (MD, HTML, JSON, CSV, SARIF 2.1.0)
// -----------------------------------------
async function renderReports(container) {
  const scanOptions = state.scans.length
    ? state.scans.map((s) => `<option value="${s.id}" ${s.id === Number(state.reportScanId) ? "selected" : ""}>Session #${s.id} · ${esc(s.target)} (${esc(s.status)})</option>`).join("")
    : `<option value="">Run a scan first to generate a report</option>`;

  container.innerHTML = `
    <div class="surface-card card-pad">
      <div class="card-head">
        <div>
          <h2 class="card-title">Enterprise Report Center</h2>
          <p class="card-subtitle">Preview &amp; export Markdown, HTML, CSV, JSON, and OASIS SARIF 2.1.0</p>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          <select id="reportScanSelect" class="input-field" style="width:240px;" onchange="changeReportScan(this.value)">${scanOptions}</select>
          <button type="button" class="btn-subtle btn-sm" onclick="copyReportPreview()">Copy Preview</button>
          <button type="button" class="btn-primary btn-sm" onclick="downloadReport('markdown')">.md</button>
          <button type="button" class="btn-subtle btn-sm" onclick="downloadReport('html')">.html</button>
          <button type="button" class="btn-subtle btn-sm" onclick="downloadReport('sarif')">.sarif</button>
          <button type="button" class="btn-subtle btn-sm" onclick="downloadReport('csv')">.csv</button>
          <button type="button" class="btn-subtle btn-sm" onclick="downloadReport('json')">.json</button>
        </div>
      </div>
      <div class="tab-bar" style="margin-bottom:12px;">
        ${["markdown", "sarif", "json"].map((fmt) => `
          <button type="button" class="tab-btn ${state.reportPreviewFormat === fmt ? "active" : ""}" onclick="switchReportPreview('${fmt}')">${fmt.toUpperCase()}</button>
        `).join("")}
      </div>
      <pre id="markdownPreview" class="console-box wrap-pre" style="max-height:520px;">Loading report preview...</pre>
    </div>
  `;

  if (!state.scans.length) {
    $("markdownPreview").textContent = "No completed scans available yet. Launch a scan on DVWA or OWASP Juice Shop to generate a report.";
    return;
  }
  await loadReportPreview();
}

async function switchReportPreview(fmt) {
  state.reportPreviewFormat = fmt;
  renderCurrentView();
}

async function loadReportPreview() {
  if (!state.reportScanId) return;
  try {
    const raw = await api(`/api/reports/export?format=${encodeURIComponent(state.reportPreviewFormat)}&download=false&scan_id=${state.reportScanId}`);
    state.reportPreviewText = typeof raw === "string" ? raw : JSON.stringify(raw, null, 2);
    if ($("markdownPreview")) $("markdownPreview").textContent = state.reportPreviewText;
  } catch (err) {
    if ($("markdownPreview")) $("markdownPreview").textContent = err.message;
  }
}

function changeReportScan(id) {
  state.reportScanId = Number(id);
  loadReportPreview();
}

function copyReportPreview() {
  if (!state.reportPreviewText) return showToast("No report loaded.");
  copyText(state.reportPreviewText, `${state.reportPreviewFormat.toUpperCase()} report copied!`);
}

function downloadReport(fmt) {
  if (!state.reportScanId) return showToast("Run a scan first.");
  window.open(`/api/reports/export?format=${encodeURIComponent(fmt)}&scan_id=${state.reportScanId}`, "_blank");
}

// =========================================
// Chart.js Initialization (Line + Doughnut)
// =========================================
function initAnalyticsChart() {
  const canvas = $("egyxosChart");
  if (!canvas || typeof Chart === "undefined") return;
  const ctx = canvas.getContext("2d");
  const chart = state.overview?.chart || { labels: [], scans: [], findings: [] };
  const isDark = state.theme === "dark";

  const primary = isDark ? "#3b82f6" : "#2563eb";
  const gridColor = isDark ? "rgba(148, 163, 184, 0.12)" : "rgba(148, 163, 184, 0.2)";
  const tickColor = isDark ? "#94a3b8" : "#64748b";

  const gradient = ctx.createLinearGradient(0, 0, 0, 260);
  gradient.addColorStop(0, isDark ? "rgba(59, 130, 246, 0.36)" : "rgba(37, 99, 235, 0.25)");
  gradient.addColorStop(1, "rgba(37, 99, 235, 0.0)");

  state.chartInstance = new Chart(ctx, {
    type: "line",
    data: {
      labels: chart.labels,
      datasets: [
        {
          label: "Scans Executed",
          data: chart.scans,
          borderColor: primary,
          backgroundColor: gradient,
          borderWidth: 2.5,
          fill: true,
          tension: 0.35,
          pointRadius: 3.5,
          pointBackgroundColor: primary,
        },
        {
          label: "Actionable Findings",
          data: chart.findings,
          borderColor: "#f43f5e",
          backgroundColor: "transparent",
          borderWidth: 2,
          borderDash: [5, 5],
          tension: 0.35,
          pointRadius: 3,
          pointBackgroundColor: "#f43f5e",
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          display: true,
          position: "top",
          align: "end",
          labels: { color: tickColor, boxWidth: 10, font: { size: 11 } },
        },
        tooltip: {
          backgroundColor: isDark ? "#1f2633" : "#1e293b",
          titleColor: "#f8fafc",
          bodyColor: "#e2e8f0",
          padding: 10,
          cornerRadius: 10,
        },
      },
      scales: {
        x: { grid: { display: false }, ticks: { color: tickColor, font: { size: 11 } } },
        y: { beginAtZero: true, grid: { color: gridColor }, ticks: { color: tickColor, precision: 0, font: { size: 11 } } },
      },
    },
  });
}

function initDoughnutChart() {
  const canvas = $("egyxosDoughnut");
  if (!canvas || typeof Chart === "undefined") return;
  const sev = state.overview?.severity || { Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
  const vals = [sev.Critical || 0, sev.High || 0, sev.Medium || 0, sev.Low || 0];
  const hasData = vals.some((v) => v > 0);
  const isDark = state.theme === "dark";

  state.doughnutInstance = new Chart(canvas.getContext("2d"), {
    type: "doughnut",
    data: {
      labels: ["Critical", "High", "Medium", "Low"],
      datasets: [{
        data: hasData ? vals : [1],
        backgroundColor: hasData
          ? ["#f43f5e", "#f97316", "#f59e0b", "#3b82f6"]
          : [isDark ? "#232b3a" : "#e2e8f0"],
        borderWidth: 0,
        hoverOffset: 4,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: "72%",
      plugins: {
        legend: { display: false },
        tooltip: { enabled: hasData },
      },
    },
  });
}

// =========================================
// Modals, Project Switcher & Command Palette
// =========================================
async function switchTimeframe(tf) {
  state.timeframe = tf;
  await refreshData();
  renderCurrentView();
}

function setSeverityFilter(sev) {
  state.severityFilter = sev;
  renderCurrentView();
}

function resetWorkspaceFilters() {
  state.searchQuery = "";
  state.severityFilter = "All";
  state.statusFilter = "All";
  state.includeFp = true;
  if ($("globalSearch")) $("globalSearch").value = "";
  renderCurrentView();
  showToast("Workspace filters reset");
}

function openNewScanModal() {
  populateProfileSelect($("modalScanProfile"));
  $("newScanModal").classList.add("open");
}

function closeNewScanModal() {
  $("newScanModal").classList.remove("open");
}

let currentInspectPocText = "";
let currentInspectCurlText = "";
function switchInspectTab(tab) {
  document.querySelectorAll("[data-inspect-tab]").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.inspectTab === tab);
  });
  $("inspectTabPoc").style.display = tab === "poc" ? "flex" : "none";
  $("inspectTabAi").style.display = tab === "ai" ? "flex" : "none";
  $("inspectDecisionForm").style.display = tab === "verdict" ? "flex" : "none";
}

async function openInspectModal(findingId) {
  try {
    const f = await api(`/api/findings/${findingId}`);
    currentInspectPocText = `${f.poc.request}\n\n${f.poc.raw_evidence}`;
    currentInspectCurlText = `curl -i "${f.endpoint || f.asset}"`;
    $("inspectBadges").innerHTML = `${severityPill(f.severity)} ${statusPill(f.status)} ${f.cwe_id ? `<span class="pill pill-info">${esc(f.cwe_id)}</span>` : ""}`;
    $("inspectTitle").textContent = f.title;
    $("inspectMeta").textContent = `${f.endpoint} · ${f.module_name || f.module} · ${f.check_id}`;
    $("inspectSummary").textContent = f.description || f.title;
    $("inspectAiModel").textContent = f.ai_model || "egyxos-advisory";
    $("inspectAiReasoning").textContent = f.ai_reasoning || "Advisory triage recorded.";
    $("inspectRemediation").textContent = f.remediation || "Validate and apply least-privilege controls.";
    $("inspectPoc").textContent = currentInspectPocText;

    $("inspectFindingId").value = f.id;
    $("inspectDecisionSelect").value = f.status === "pending_review" ? "accepted" : f.status;
    $("inspectSeveritySelect").value = f.severity;
    $("inspectNotesInput").value = f.tester_notes || "";
    switchInspectTab("poc");
    $("inspectModal").classList.add("open");
  } catch (err) {
    showToast(err.message);
  }
}

function closeInspectModal() {
  $("inspectModal").classList.remove("open");
}

function copyInspectPoc() {
  copyText(currentInspectPocText, "PoC evidence copied!");
}

function copyInspectCurl() {
  copyText(currentInspectCurlText, "cURL command copied!");
}

function openProjectModal() {
  const projs = state.overview?.projects || [];
  $("projectListWrap").innerHTML = projs.map((p) => `
    <div class="bg-subtle" style="padding:10px 14px;border-radius:12px;border:1px solid ${p.id === state.activeProjectId ? "var(--primary)" : "var(--border-color)"};display:flex;justify-content:space-between;align-items:center;gap:10px;">
      <div>
        <strong>${esc(p.name)}</strong>
        <div class="text-muted" style="font-size:11.5px;">Auth: <code>${esc(p.authorisation_ref)}</code> · ${p.targets_count} allow rule(s)</div>
      </div>
      <button type="button" class="${p.id === state.activeProjectId ? "btn-primary btn-sm" : "btn-subtle btn-sm"}" onclick="selectActiveProject(${p.id})">
        ${p.id === state.activeProjectId ? "Active" : "Switch"}
      </button>
    </div>
  `).join("") || `<div class="text-muted">No projects found.</div>`;
  $("projectModal").classList.add("open");
}

function closeProjectModal() {
  $("projectModal").classList.remove("open");
}

async function selectActiveProject(pid) {
  state.activeProjectId = pid;
  state.reportScanId = null;
  closeProjectModal();
  await refreshData();
  renderCurrentView();
  showToast("Switched active project workspace");
}

async function submitCreateProject(e) {
  e.preventDefault();
  try {
    const created = await api("/api/v1/projects", {
      method: "POST",
      body: JSON.stringify({
        name: $("projNewName").value.trim(),
        authorisation_ref: $("projNewAuth").value.trim(),
        allowed_targets: $("projNewAllow").value.split(",").map((s) => s.trim()).filter(Boolean),
      }),
    });
    e.target.reset();
    await selectActiveProject(created.id);
    showToast(`Created & switched to '${created.name}'`);
  } catch (err) {
    showToast(err.message);
  }
}

async function openSettingsModal() {
  $("settingsModal").classList.add("open");
  const body = $("settingsModalBody");
  body.innerHTML = "Loading platform settings & diagnostics...";
  try {
    const [settings, doctor] = await Promise.all([api("/api/v1/settings"), api("/api/v1/doctor")]);
    body.innerHTML = `
      <form onsubmit="savePlatformSettings(event)" style="display:flex;flex-direction:column;gap:12px;margin-bottom:18px;">
        <div class="two-col-grid" style="gap:12px;">
          <div>
            <label class="kpi-label" style="display:block;margin-bottom:4px;">Default Rate Limit (RPS)</label>
            <input type="number" id="setRps" class="input-field" step="0.5" min="0.5" max="100" value="${settings.default_rate_limit_rps}" />
          </div>
          <div>
            <label class="kpi-label" style="display:block;margin-bottom:4px;">Probe Timeout (sec)</label>
            <input type="number" id="setTimeout" class="input-field" step="1" min="2" max="60" value="${settings.request_timeout_seconds}" />
          </div>
        </div>
        <div>
          <label class="kpi-label" style="display:block;margin-bottom:4px;">Advisory AI Provider</label>
          <select id="setAiPref" class="input-field">
            <option value="auto" ${settings.ai_provider_preference === "auto" ? "selected" : ""}>Auto (Gemini / Ollama -&gt; Deterministic Fallback)</option>
            <option value="gemini" ${settings.ai_provider_preference === "gemini" ? "selected" : ""}>Google Gemini</option>
            <option value="ollama" ${settings.ai_provider_preference === "ollama" ? "selected" : ""}>Local Ollama</option>
            <option value="deterministic" ${settings.ai_provider_preference === "deterministic" ? "selected" : ""}>Egyxos Deterministic Advisory Engine (Offline)</option>
          </select>
        </div>
        <div style="display:flex;justify-content:flex-end;">
          <button type="submit" class="btn-primary btn-sm">Save Preferences</button>
        </div>
      </form>
      <div class="kpi-label" style="margin-bottom:8px;">System Doctor (${esc(doctor.status)} · ${doctor.passed_count}/${doctor.total_count})</div>
      <div style="display:flex;flex-direction:column;gap:8px;max-height:220px;overflow-y:auto;">
        ${doctor.checks.map((c) => `
          <div class="bg-subtle" style="padding:9px 12px;border-radius:10px;display:flex;justify-content:space-between;gap:10px;">
            <div><strong>${c.ok ? "✓" : "!"} ${esc(c.name)}</strong><div class="text-muted" style="font-size:11.5px;">${esc(c.details)}</div></div>
            ${statusPill(c.ok ? "HEALTHY" : "FAILED")}
          </div>
        `).join("")}
      </div>
    `;
  } catch (err) {
    body.innerHTML = `<p class="text-muted">${esc(err.message)}</p>`;
  }
}

function closeSettingsModal() {
  $("settingsModal").classList.remove("open");
}

async function savePlatformSettings(e) {
  e.preventDefault();
  try {
    await api("/api/v1/settings", {
      method: "PUT",
      body: JSON.stringify({
        default_rate_limit_rps: Number($("setRps").value),
        request_timeout_seconds: Number($("setTimeout").value),
        ai_provider_preference: $("setAiPref").value,
      }),
    });
    showToast("Platform settings saved");
  } catch (err) {
    showToast(err.message);
  }
}

// Command Palette (Ctrl+K)
const COMMANDS = [
  { label: "Go to Overview", hint: "View", run: () => navigateTo("overview") },
  { label: "Go to Scanner / Live WebSocket Console", hint: "View", run: () => navigateTo("scanner") },
  { label: "Go to Targets, Scope & Live Assets", hint: "View", run: () => navigateTo("targets") },
  { label: "Go to Findings & Bulk Triage", hint: "View", run: () => navigateTo("findings") },
  { label: "Go to Integrated Modules & Playbooks", hint: "View", run: () => navigateTo("modules") },
  { label: "Go to Benchmark & SHA-256 Audit Trail", hint: "View", run: () => navigateTo("benchmark") },
  { label: "Go to Enterprise Reports (MD/HTML/SARIF/CSV)", hint: "View", run: () => navigateTo("reports") },
  { label: "Launch Quick Scan: DVWA Lab", hint: "Action", run: () => quickStartScan("dvwa") },
  { label: "Launch Quick Scan: OWASP Juice Shop Lab", hint: "Action", run: () => quickStartScan("juice-shop") },
  { label: "Toggle Light / Dark Theme", hint: "Theme", run: () => $("themeToggle").click() },
  { label: "Switch or Create Project Workspace", hint: "Workspace", run: () => openProjectModal() },
  { label: "Open Platform Settings & System Doctor", hint: "System", run: () => openSettingsModal() },
];

function openCommandPalette() {
  $("cmdModal").classList.add("open");
  $("cmdSearchInput").value = "";
  renderCommandList("");
  setTimeout(() => $("cmdSearchInput").focus(), 20);
}

function closeCommandPalette() {
  $("cmdModal").classList.remove("open");
}

function renderCommandList(q) {
  const ql = q.trim().toLowerCase();
  const matches = COMMANDS.filter((c) => !ql || c.label.toLowerCase().includes(ql) || c.hint.toLowerCase().includes(ql));
  $("cmdList").innerHTML = matches.map((c, idx) => `
    <button type="button" class="cmd-item" onclick="runCommandByIndex(${COMMANDS.indexOf(c)})">
      <span>${esc(c.label)}</span>
      <span class="kbd-hint">${esc(c.hint)}</span>
    </button>
  `).join("") || `<div class="text-muted" style="padding:14px;text-align:center;">No matching commands.</div>`;
}

function runCommandByIndex(idx) {
  closeCommandPalette();
  COMMANDS[idx]?.run();
}

// =========================================
// Event Listeners & Boot
// =========================================
document.addEventListener("DOMContentLoaded", async () => {
  if (state.theme === "dark") {
    document.body.classList.add("dark");
  }

  document.querySelectorAll(".nav-item").forEach((item) => {
    item.addEventListener("click", () => navigateTo(item.dataset.view));
    item.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        navigateTo(item.dataset.view);
      }
    });
  });

  $("globalSearch").addEventListener("input", (e) => {
    state.searchQuery = e.target.value;
    if (["overview", "findings", "targets"].includes(state.activeView)) {
      renderCurrentView();
    }
  });

  $("cmdSearchInput")?.addEventListener("input", (e) => renderCommandList(e.target.value));

  const themeToggle = $("themeToggle");
  themeToggle.addEventListener("click", () => {
    state.theme = state.theme === "light" ? "dark" : "light";
    const isDark = state.theme === "dark";
    document.documentElement.classList.toggle("dark", isDark);
    document.body.classList.toggle("dark", isDark);
    try { localStorage.setItem("egyxos_theme", state.theme); } catch {}
    themeToggle.classList.add("highlight");
    setTimeout(() => themeToggle.classList.remove("highlight"), 320);

    if (state.activeView === "overview") {
      if (state.chartInstance) state.chartInstance.destroy();
      if (state.doughnutInstance) state.doughnutInstance.destroy();
      initAnalyticsChart();
      initDoughnutChart();
    }
  });

  $("newScanForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = $("modalScanTarget").value.trim();
    const profile = $("modalScanProfile").value;
    const rps = Number($("modalScanRps").value) || 10;
    const reqApproval = Boolean($("modalRequireApproval")?.checked);
    closeNewScanModal();
    await launchAndStreamScan(target, profile, null, rps, reqApproval);
  });

  $("inspectDecisionForm").addEventListener("submit", async (e) => {
    e.preventDefault();
    const id = $("inspectFindingId").value;
    try {
      await api(`/api/v1/findings/${id}/decision`, {
        method: "PATCH",
        body: JSON.stringify({
          decision: $("inspectDecisionSelect").value,
          final_severity: $("inspectSeveritySelect").value,
          tester_notes: $("inspectNotesInput").value.trim(),
          reviewed_by: "Security Operator",
        }),
      });
      closeInspectModal();
      showToast(`Decision saved for finding #${id}`);
      await refreshData();
      renderCurrentView();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if ($("cmdModal").classList.contains("open")) closeCommandPalette();
      else openCommandPalette();
    } else if (e.key === "Escape") {
      closeNewScanModal();
      closeInspectModal();
      closeSettingsModal();
      closeProjectModal();
      closeCommandPalette();
    }
  });

  setInterval(async () => {
    try {
      const h = await api("/health");
      $("connDot").classList.remove("offline");
      $("connDotPing").classList.remove("offline");
      const lat = state.lastLatencyMs ? ` · ${Math.round(Number(state.lastLatencyMs))} ms` : "";
      $("connStatusText").textContent = `Egyxos Engine • Online (v${h.version}${lat})`;
    } catch {
      $("connDot").classList.add("offline");
      $("connDotPing").classList.add("offline");
      $("connStatusText").textContent = "Egyxos Engine • Reconnecting...";
    }
  }, 15000);

  try {
    await refreshData();
    renderCurrentView();
  } catch (err) {
    showToast(`Failed to connect to Egyxos API: ${err.message}`);
  }
});
