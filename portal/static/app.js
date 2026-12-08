// Sentinel Core console — plain JS, no build step. Every number shown comes from the API (stored records).
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (ts) => (ts ? new Date(ts).toLocaleString() : "-");
const dur = (s) => (s == null ? "-" : s < 90 ? `${Math.round(s)}s` : s < 5400 ? `${Math.round(s / 60)}m` : `${(s / 3600).toFixed(1)}h`);
const S = { user: null, csrf: null, timer: null };

async function api(path, opts = {}) {
  const headers = { ...(opts.headers || {}) };
  if (opts.body && !(opts.body instanceof Blob) && !(opts.body instanceof ArrayBuffer) && typeof opts.body !== "string") {
    headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(opts.body);
  } else if (typeof opts.body === "string") headers["Content-Type"] = "application/json";
  if (opts.method && opts.method !== "GET" && S.csrf) headers["X-CSRF-Token"] = S.csrf;
  const r = await fetch(path, { credentials: "same-origin", ...opts, headers });
  if (r.status === 401 && !path.startsWith("/api/auth/login")) { showLogin(); throw new Error("Please sign in"); }
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.detail) ? (typeof data.detail === "string" ? data.detail : JSON.stringify(data.detail)) : `HTTP ${r.status}`);
  return data;
}
function toast(msg, bad = false) { const t = $("#toast"); t.textContent = msg; t.classList.toggle("bad", bad); t.classList.remove("hidden"); clearTimeout(t._h); t._h = setTimeout(() => t.classList.add("hidden"), bad ? 7000 : 3500); }
function modal(html) { $("#modal-body").innerHTML = html; $("#modal").classList.remove("hidden"); }
function closeModal() { $("#modal").classList.add("hidden"); }
const can = (p) => S.user && S.user.permissions.includes(p);
const sev = (s) => `<span class="sev ${esc(s)}">${esc(s)}</span>`;
const badge = (s, label) => `<span class="badge ${esc(String(s).replace(/\s/g, "_"))}">${esc(label ?? s)}</span>`;
const st = (s) => `<span class="status ${esc(s)}">${esc(s)}</span>`;
function applyWidths(root = document) { $$("[data-w]", root).forEach((el) => (el.style.width = el.dataset.w + "%")); $$("[data-h]", root).forEach((el) => (el.style.height = el.dataset.h + "%")); }
async function guard(btn, fn) { if (btn) btn.disabled = true; try { await fn(); } catch (e) { toast(e.message, true); } finally { if (btn) btn.disabled = false; } }

// ------------------------------------------------------------------------- auth
function showLogin() { $("#app").classList.add("hidden"); $("#login").classList.remove("hidden"); clearInterval(S.timer); }
async function boot() {
  try { const me = await api("/api/auth/me"); S.user = me.user; S.csrf = me.csrf_token; startApp(); }
  catch { showLogin(); }
}
$("#login-form").addEventListener("submit", async (e) => {
  e.preventDefault(); $("#login-err").classList.add("hidden");
  try {
    const r = await api("/api/auth/login", { method: "POST", body: { username: $("#lu").value, password: $("#lp").value } });
    S.user = r.user; S.csrf = r.csrf_token; $("#lp").value = ""; startApp();
  } catch (err) { $("#login-err").textContent = err.message; $("#login-err").classList.remove("hidden"); }
});
$("#logout").addEventListener("click", async () => { try { await api("/api/auth/logout", { method: "POST" }); } catch {} S.user = null; showLogin(); });
$("#modal-close").addEventListener("click", closeModal);
$("#modal").addEventListener("click", (e) => { if (e.target.id === "modal") closeModal(); });

function startApp() {
  $("#login").classList.add("hidden"); $("#app").classList.remove("hidden");
  $("#who").textContent = `${S.user.username} · ${S.user.role}`;
  route(); clearInterval(S.timer); S.timer = setInterval(refreshBadges, 15000); refreshBadges();
}
async function refreshBadges() {
  try { const a = await api("/api/approvals?status=pending"); const p = $("#nav-appr"); p.textContent = a.length; p.classList.toggle("hidden", !a.length); } catch {}
}

// ------------------------------------------------------------------------- router
const ROUTES = { overview: viewOverview, ingest: viewIngest, incidents: viewIncidents, rules: viewRules, playbooks: viewPlaybooks,
  hosts: viewHosts, reports: viewReports, settings: viewSettings, audit: viewAudit };
async function route() {
  if (!S.user) return;
  const [, page = "overview", arg] = location.hash.split("/");
  $$("#nav a").forEach((a) => a.classList.toggle("active", a.dataset.r === page));
  closeModal(); const v = $("#view"); v.innerHTML = `<p class="loading" role="status">Loading…</p>`;
  try { if (page === "incidents" && arg) await viewIncident(v, decodeURIComponent(arg)); else await (ROUTES[page] || viewOverview)(v); }
  catch (e) { v.innerHTML = `<div class="notice warn">Could not load this page: ${esc(e.message)}</div>`; }
}
window.addEventListener("hashchange", route);

// ------------------------------------------------------------------------- overview
const SEVS = ["critical", "high", "medium", "low"];
function trendChart(trend) {
  const tot = (d) => SEVS.reduce((n, k) => n + (d[k] || 0), 0);
  const max = Math.max(1, ...trend.map(tot));
  const tip = (d) => `${d.date}: ${tot(d)} incident(s)` + SEVS.filter((k) => d[k]).map((k) => `, ${k} ${d[k]}`).join("");
  return `<div class="chart" role="img" aria-label="Incidents per day over the last ${trend.length} days, stacked by severity">
    <div class="yaxis" aria-hidden="true"><span>${max}</span><span>${Math.round((2 * max) / 3)}</span><span>${Math.round(max / 3)}</span><span>0</span></div>
    <div class="bars">${trend.map((d) => `<div class="bar" title="${esc(tip(d))}">${["low", "medium", "high", "critical"].map((k) =>
    d[k] ? `<div class="seg ${k}" data-h="${(100 * d[k]) / max}"></div>` : "").join("")}</div>`).join("")}</div></div>
    <div class="blabels" aria-hidden="true">${trend.map((d, n) => `<span>${n % 2 ? "" : esc(d.date.slice(5))}</span>`).join("")}</div>
    <div class="legend">${SEVS.map((k) => `<span><i class="${k}"></i>${k}</span>`).join("")}</div>`;
}
function hbars(obj) {
  const e = Object.entries(obj || {}); if (!e.length) return `<p class="muted small">No data yet.</p>`;
  const max = Math.max(...e.map(([, v]) => v));
  return e.sort((a, b) => b[1] - a[1]).map(([k, v]) => `<div class="hbar" title="${esc(k)}: ${v}"><span class="lbl">${esc(k)}</span><span class="trk"><span class="fill" data-w="${(100 * v) / max}"></span></span><span class="n">${v}</span></div>`).join("");
}
async function viewOverview(v) {
  const o = await api("/api/overview");
  const i = o.incidents, runs = o.playbooks.runs_by_state;
  v.innerHTML = `<div class="page-h"><div><h1>Security Overview</h1><p class="sub">Live picture from stored events, incidents and playbook runs.</p></div><span class="spacer"></span>
    <span class="small muted">Response adapter ${badge(o.modes.response_adapter)}${o.modes.response_adapter === "mock" ? ` <span class="muted">actions are recorded, not enforced</span>` : ""}</span></div>
  <div class="mode-cards">
    <div class="mode-card" data-go="#/hosts" role="link" tabindex="0"><h3>Mode A · Live monitoring</h3><p class="muted small">Enroll hosts (agent, Wazuh, syslog) and process events continuously.
      ${o.sources.length ? `${o.sources.filter((s) => s.status === "connected").length}/${o.sources.length} sources connected.` : "<b>Not connected</b> — no sources enrolled yet."}</p></div>
    <div class="mode-card" data-go="#/ingest" role="link" tabindex="0"><h3>Mode B · Upload &amp; analyze logs</h3><p class="muted small">Upload .log .txt .json .jsonl .csv files for historical analysis through the same pipeline.</p></div>
  </div>
  <div class="tiles">
    <div class="tile acc"><div class="k">Total incidents</div><div class="v">${i.total}</div><div class="d">all time</div></div>
    <div class="tile ${i.open ? "warn" : "okv"}"><div class="k">Open incidents</div><div class="v">${i.open}</div><div class="d">not resolved or closed</div></div>
    <div class="tile ${i.high_critical_open ? "crit" : "okv"}"><div class="k">High / Critical open</div><div class="v">${i.high_critical_open}</div><div class="d">need attention first</div></div>
    <div class="tile acc"><div class="k">Events processed</div><div class="v">${o.events.total}</div><div class="d">${Object.entries(o.events.by_origin).map(([k, n]) => `${k}: ${n}`).join(" · ") || "none"}</div></div>
    <div class="tile ${o.ingest_errors_24h ? "crit" : "okv"}"><div class="k">Ingestion errors</div><div class="v">${o.ingest_errors_24h}</div><div class="d">last 24 hours</div></div>
    <div class="tile ${o.playbooks.pending_approvals ? "warn" : "okv"}"><div class="k">Pending approvals</div><div class="v">${o.playbooks.pending_approvals}</div><div class="d"><a href="#/playbooks">review in Playbooks</a></div></div>
  </div>
  <div class="grid2">
    <div class="panel"><div class="panel-h">Incident trend (14 days) <span class="spacer"></span>${can("simulate") ? `<label class="inline small">Scenario <select id="sim-pick" aria-label="Simulation scenario">
      ${["ssh-bruteforce", "password-spray", "port-scan", "phishing", "ransomware", "c2-beacon", "privesc", "persistence", "low-risk", "repeat-attack"].map((s) => `<option>${s}</option>`).join("")}
      </select></label><button class="btn primary small" id="sim" title="Runs synthetic events through the real pipeline">Run simulation</button>` : ""}</div><div class="panel-b">${trendChart(o.trend)}</div></div>
    <div class="panel"><div class="panel-h">Detections by category</div><div class="panel-b">${hbars(i.by_category)}</div></div>
  </div>
  <div class="grid2">
    <div class="panel"><div class="panel-h">Recent incidents <span class="spacer"></span><a href="#/incidents">Open queue →</a></div>
      <table><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th class="num">Risk</th><th>Status</th><th>Origin</th></tr></thead><tbody>
      ${i.recent.map((x) => `<tr class="click" tabindex="0" data-id="${esc(x.id)}"><td class="mono">${esc(x.id)}</td><td>${sev(x.severity)}</td><td>${esc(x.title)}</td><td class="mono num">${x.risk_score ?? "-"}</td><td>${st(x.status)}</td><td>${badge(x.origin || "-")}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">No incidents yet. Upload a log file, connect a source, or run a simulation.</td></tr>`}
      </tbody></table></div>
    <div>
      <div class="panel"><div class="panel-h">Source health</div><div class="panel-b">${o.sources.length ? o.sources.map((s) => `<div class="row small"><b>${esc(s.name)}</b> ${badge(s.status, s.status.replace("_", " "))}<span class="spacer"></span><span class="muted">${s.events_received} ev · ${s.errors} err</span></div>`).join("") : `<span class="muted small">No live sources: ${badge("not_connected", "not connected")}</span>`}</div></div>
      <div class="panel"><div class="panel-h">Playbook and response status <span class="spacer"></span><a href="#/playbooks">Playbooks →</a></div><div class="panel-b small">
        ${Object.entries(runs).map(([k, n]) => `<div class="row">${badge(k)}<span class="spacer"></span><b>${n}</b></div>`).join("") || `<span class="muted">No playbook runs yet.</span>`}
        <hr class="muted"><div class="muted">Response actions: ${Object.entries(o.response_actions).map(([k, n]) => `${esc(k)} ${n}`).join(", ") || "none"}</div>
        <div class="muted">Adapter: ${badge(o.modes.response_adapter)} Slack: ${badge(o.modes.slack.startsWith("live") ? "live" : "mock", o.modes.slack)} · audit events 24h: ${o.audit_events_24h}</div></div></div>
    </div>
  </div>`;
  applyWidths(v);
  $$("[data-go]", v).forEach((c) => c.addEventListener("click", () => (location.hash = c.dataset.go)));
  $$("tr[data-id]", v).forEach((tr) => tr.addEventListener("click", () => (location.hash = `#/incidents/${tr.dataset.id}`)));
  const b = $("#sim", v);
  if (b) b.addEventListener("click", () => guard(b, async () => {
    const sc = $("#sim-pick").value; toast(`Running ${sc} simulation through the pipeline…`);
    const r = await api(`/api/simulate/${sc}`, { method: "POST" });
    const made = (r.incidents_created || []).length, upd = (r.incidents_updated || []).length;
    toast(`${sc}: ${r.stored} events stored, ${r.duplicates} duplicates, ${made} incident(s) created, ${upd} updated` +
      ((r.playbook_runs || []).length ? `, playbooks: ${r.playbook_runs.map((p) => `${p.playbook_id} ${p.state}`).join(", ")}` : ""));
    if (made === 1) location.hash = `#/incidents/${r.incidents_created[0]}`; else viewOverview(v);
  }));
}

// ------------------------------------------------------------------------- ingestion (Mode B upload + Mode A pointer)
async function viewIngest(v) {
  const imports = await api("/api/imports");
  v.innerHTML = `<h1>Ingestion Center</h1><p class="sub">Uploaded files and live sources feed the same normalization → detection → incident pipeline. Imported events are tagged <span class="badge">import</span>.</p>
  <div class="grid2"><div class="panel"><div class="panel-h">Upload &amp; analyze logs</div><div class="panel-b">
    ${can("upload") ? `<div id="drop" class="drop" role="button" tabindex="0" aria-label="Choose a log file to upload">Drop a log file here or click to choose<br><span class="small">.log .txt .json .jsonl .csv · Linux auth/syslog, Windows/Sysmon JSON, Wazuh alerts, generic JSON/CSV</span></div>
    <input type="file" id="file" class="hidden" accept=".log,.txt,.json,.jsonl,.csv">
    <div class="row"><label>Format<select id="fmt"><option value="auto">auto-detect</option>${["linux_syslog", "windows_json", "wazuh_json", "json", "jsonl", "csv"].map((f) => `<option>${f}</option>`).join("")}</select></label>
      <label>Timezone of naive timestamps<input id="tz" value="${esc(Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC")}"></label></div>
    <div id="preview"></div>` : `<div class="notice">Your role cannot upload files.</div>`}
  </div></div>
  <div class="panel"><div class="panel-h">Live monitoring</div><div class="panel-b small">
    <p>Live events arrive from enrolled collectors (Sentinel Core agent for Linux/Windows), Wazuh, or syslog forwarders with a per-source token.</p>
    <p><a href="#/hosts">Hosts &amp; Sources →</a> to enroll a host and see connection health.</p>
    <p class="muted">A web server cannot read logs from your computer by itself; a collector must be installed on each host.</p></div></div></div>
  <div class="panel"><div class="panel-h">Import history</div><table><thead><tr><th>ID</th><th>File</th><th>Format</th><th>Status</th><th>Records</th><th>New events</th><th>Dupes</th><th>Failed</th><th>Incidents</th><th>When</th></tr></thead>
  <tbody>${imports.map((m) => `<tr class="click" tabindex="0" data-imp="${esc(m.id)}"><td class="mono">${esc(m.id)}</td><td>${esc(m.filename)}</td><td class="mono">${esc(m.format === "auto" ? m.detected_format : m.format)}</td><td>${badge(m.status)}${m.duplicate_of ? ` <span class="small warn">dup of ${esc(m.duplicate_of)}</span>` : ""}</td>
    <td class="mono">${m.processed_records}/${m.total_records}</td><td class="mono">${m.new_events}</td><td class="mono">${m.duplicates}</td><td class="mono">${m.failed}</td><td class="mono">${m.incidents_created} new · ${m.incidents_updated} upd</td><td class="small muted">${fmt(m.created_at)}</td></tr>`).join("") || `<tr><td colspan="10" class="muted">No imports yet.</td></tr>`}</tbody></table></div>`;
  $$("tr[data-imp]", v).forEach((tr) => tr.addEventListener("click", () => showImport(tr.dataset.imp)));
  const drop = $("#drop", v); if (!drop) return;
  const pick = $("#file", v);
  drop.addEventListener("click", () => pick.click());
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files[0]) uploadFile(e.dataTransfer.files[0], v); });
  pick.addEventListener("change", () => pick.files[0] && uploadFile(pick.files[0], v));
}
async function uploadFile(file, v) {
  const allowed = [".log", ".txt", ".json", ".jsonl", ".csv"];
  if (!allowed.some((x) => file.name.toLowerCase().endsWith(x))) return toast(`Unsupported file type. Allowed: ${allowed.join(" ")}`, true);
  if (file.size > 25 * 1024 * 1024) toast("Large file: the server limit (MAX_UPLOAD_MB) may reject it", true);
  const fmtSel = $("#fmt", v).value, tz = $("#tz", v).value;
  $("#preview", v).innerHTML = `<p class="muted">Uploading and parsing a preview…</p>`;
  try {
    const r = await api(`/api/imports/preview?filename=${encodeURIComponent(file.name)}&format=${fmtSel}&timezone_name=${encodeURIComponent(tz)}`,
      { method: "POST", body: await file.arrayBuffer(), headers: { "Content-Type": "application/octet-stream" } });
    renderPreview(r, v);
  } catch (e) { $("#preview", v).innerHTML = `<div class="notice warn">${esc(e.message)}</div>`; }
}
function renderPreview(r, v) {
  const d = r.detected;
  $("#preview", v).innerHTML = `<div class="notice ${d.uncertain ? "warn" : ""}">Detected <b>${esc(d.format)}</b> (confidence ${Math.round(d.confidence * 100)}%): ${esc(d.reason)}.
    ${d.uncertain ? "Detection is uncertain — choose the format manually below if the preview looks wrong." : ""}</div>
    ${r.duplicate_of ? `<div class="notice warn">This exact file was already imported as ${esc(r.duplicate_of)}. Processing again is allowed; events are de-duplicated.</div>` : ""}
    <div class="small muted">${esc(r.filename)} · ${(r.size / 1024).toFixed(1)} KB · sampled ${r.preview_stats.records_sampled} records: ${r.preview_stats.parsed} parsed, ${r.preview_stats.failed} failed</div>
    <div class="panel"><table><thead><tr><th>Time (UTC)</th><th>Host</th><th>Action</th><th>Outcome</th><th>User</th><th>Src</th><th>Dst</th></tr></thead><tbody>
    ${r.preview.slice(0, 12).map((e) => `<tr><td class="mono small">${esc(e.ts)}</td><td>${esc(e.host)}</td><td class="mono">${esc(e.action)}</td><td>${esc(e.outcome)}</td><td>${esc(e.user)}</td><td class="mono">${esc(e.src_ip)}${e.src_port ? ":" + e.src_port : ""}</td><td class="mono">${esc(e.dst_ip || "")}${e.dst_port ? ":" + e.dst_port : ""}</td></tr>`).join("") || `<tr><td colspan="7" class="muted">Nothing parsed.</td></tr>`}</tbody></table></div>
    ${r.errors.length ? `<details><summary class="warn small">${r.errors.length} parse error(s) in sample</summary><pre>${esc(r.errors.map((x) => `#${x.record}: ${x.error} | ${x.sample}`).join("\n"))}</pre></details>` : ""}
    <div class="row"><label>Process as<select id="fmt2">${r.formats.map((f) => `<option ${f === r.format_used ? "selected" : ""}>${f}</option>`).join("")}</select></label>
    <button class="btn primary" id="process">Process ${esc(r.import_id)}</button><span id="prog" class="small muted"></span></div>`;
  $("#process", v).addEventListener("click", (ev) => guard(ev.target, async () => {
    await api(`/api/imports/${r.import_id}/process`, { method: "POST", body: { format: $("#fmt2", v).value, force: !!r.duplicate_of } });
    pollImport(r.import_id, v);
  }));
}
async function pollImport(id, v) {
  const m = await api(`/api/imports/${id}`);
  const pct = m.total_records ? Math.round((100 * m.processed_records) / m.total_records) : 0;
  const prog = $("#prog", v);
  if (prog) prog.innerHTML = `${badge(m.status)} ${m.processed_records}/${m.total_records} records (${pct}%) · ${m.new_events} new events · ${m.incidents_created} incidents`;
  if (["queued", "processing"].includes(m.status)) return setTimeout(() => pollImport(id, v), 800);
  if (m.status === "failed") toast(`Import failed: ${m.error}`, true); else toast(`Import ${id} completed: ${m.incidents_created} incident(s) created`);
  viewIngest(v).then(() => showImport(id));
}
async function showImport(id) {
  const m = await api(`/api/imports/${id}`);
  modal(`<h2>${esc(m.id)} · ${esc(m.filename)}</h2><div class="kv">
    <div>Status</div><div>${badge(m.status)} ${esc(m.error || "")}</div><div>Format</div><div class="mono">${esc(m.format)} (detected ${esc(m.detected_format)})</div>
    <div>Timezone</div><div>${esc(m.timezone)}</div><div>Records</div><div>${m.total_records} total · ${m.parsed} parsed · ${m.failed} failed</div>
    <div>Events</div><div>${m.new_events} new · ${m.duplicates} duplicates</div><div>Incidents</div><div>${m.incidents.map((x) => `<a href="#/incidents/${esc(x)}">${esc(x)}</a>`).join(", ") || "none"}</div>
    <div>SHA-256</div><div class="mono small">${esc(m.sha256)}</div></div>
    ${m.errors.length ? `<h3 class="small muted">Errors</h3><pre>${esc(m.errors.map((e) => `${e.error} | ${e.sample || ""}`).join("\n"))}</pre>` : ""}`);
  $$("#modal-body a").forEach((a) => a.addEventListener("click", closeModal));
}

// ------------------------------------------------------------------------- incident queue
const Q = { offset: 0, limit: 25 };
async function viewIncidents(v) {
  v.innerHTML = `<h1>Incident Queue</h1><p class="sub">Correlated tickets — repeated events update the same incident instead of creating duplicates.</p>
  <div class="filters">
    <label>Search<input id="f-q" placeholder="id, title, IP, user…"></label>
    <label>Severity<select id="f-sev"><option value="">any</option><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
    <label>Status<select id="f-st"><option value="">any</option><option value="open">open (not closed)</option>${["new", "acknowledged", "investigating", "escalated", "contained", "resolved", "false_positive"].map((s) => `<option>${s}</option>`).join("")}</select></label>
    <label>Category<select id="f-cat"><option value="">any</option>${["brute_force", "recon", "phishing", "ransomware", "c2", "privesc", "persistence"].map((s) => `<option>${s}</option>`).join("")}</select></label>
    <label>Host<input id="f-host" size="10"></label><label>User<input id="f-user" size="10"></label>
    <label>Source<select id="f-origin"><option value="">any</option><option>live</option><option>import</option><option>simulation</option></select></label>
    <label>Since<input id="f-since" type="date"></label>
    <label>Sort<select id="f-sort"><option value="created_at">newest</option><option value="risk">risk</option><option value="severity">severity</option><option value="last_seen">last activity</option></select></label>
    <button class="btn" id="f-go">Apply</button><span class="spacer"></span><a class="btn" href="/api/incidents/export.csv">Export CSV</a>
  </div><div id="q"></div>`;
  $("#f-go", v).addEventListener("click", () => { Q.offset = 0; loadQueue(v); });
  $$("input", v).forEach((i) => i.addEventListener("keydown", (e) => e.key === "Enter" && (Q.offset = 0, loadQueue(v))));
  loadQueue(v);
}
async function loadQueue(v) {
  const p = new URLSearchParams({ limit: Q.limit, offset: Q.offset, sort: $("#f-sort", v).value, order: "desc" });
  const add = (k, id) => { const x = $(id, v).value.trim(); if (x) p.set(k, x); };
  add("q", "#f-q"); add("severity", "#f-sev"); add("category", "#f-cat"); add("host", "#f-host"); add("account", "#f-user"); add("origin", "#f-origin"); add("since", "#f-since");
  const s = $("#f-st", v).value; if (s === "open") p.set("open_only", "true"); else if (s) p.set("status", s);
  const r = await api(`/api/incidents?${p}`);
  $("#q", v).innerHTML = `<div class="panel"><table><thead><tr><th>ID</th><th>Sev</th><th>Title</th><th>Category</th><th>ATT&amp;CK</th><th>Risk</th><th>Conf.</th><th>Events</th><th>Status</th><th>Assignee</th><th>Origin</th><th>Last activity</th></tr></thead><tbody>
  ${r.items.map((i) => `<tr class="click" tabindex="0" data-id="${esc(i.id)}"><td class="mono">${esc(i.id)}</td><td>${sev(i.severity)}</td><td>${esc(i.title)}</td><td class="small">${esc(i.category)}</td><td class="mono">${esc(i.attack_id || "—")}</td>
    <td class="mono">${i.risk_score ?? "-"}</td><td class="small">${esc(i.confidence_label || "-")}</td><td class="mono">${i.event_count}</td><td>${st(i.status)}</td><td class="small">${esc(i.assignee || "—")}</td><td>${badge(i.origin || "-")}</td><td class="small muted">${fmt(i.last_seen || i.created_at)}</td></tr>`).join("") || `<tr><td colspan="12" class="muted">No incidents match.</td></tr>`}
  </tbody></table><div class="pager"><span class="small muted">${r.total ? `${r.offset + 1}–${Math.min(r.offset + r.limit, r.total)} of ${r.total}` : "0"}</span>
  <button class="btn small" id="pg-prev" ${r.offset ? "" : "disabled"}>‹ Prev</button><button class="btn small" id="pg-next" ${r.offset + r.limit < r.total ? "" : "disabled"}>Next ›</button></div></div>`;
  $$("tr[data-id]", v).forEach((tr) => tr.addEventListener("click", () => (location.hash = `#/incidents/${tr.dataset.id}`)));
  $("#pg-prev", v).addEventListener("click", () => { Q.offset = Math.max(0, Q.offset - Q.limit); loadQueue(v); });
  $("#pg-next", v).addEventListener("click", () => { Q.offset += Q.limit; loadQueue(v); });
}

// ------------------------------------------------------------------------- incident details
const NEXT = { new: ["acknowledged", "investigating", "escalated", "resolved", "false_positive"], acknowledged: ["investigating", "escalated", "resolved", "false_positive"],
  investigating: ["escalated", "contained", "resolved", "false_positive"], escalated: ["investigating", "contained", "resolved", "false_positive"],
  contained: ["investigating", "resolved", "false_positive"], resolved: ["investigating"], false_positive: ["investigating"] };
const LABEL = { acknowledged: "Acknowledge", investigating: "Investigate", escalated: "Escalate", contained: "Mark contained", resolved: "Resolve (true positive)", false_positive: "Close as false positive" };
async function viewIncident(v, id) {
  const d = await api(`/api/incidents/${encodeURIComponent(id)}`);
  const i = d.incident, A = d.assistant;
  const events = await api(`/api/incidents/${encodeURIComponent(id)}/events?limit=200`);
  const assignees = can("incident_write") ? await api("/api/assignees") : [];
  const nexts = (NEXT[i.status] || []).map((s) => (s === "investigating" && ["resolved", "false_positive"].includes(i.status) ? ["investigating", "Reopen"] : [s, LABEL[s]]));
  const attack = i.attack_id ? `<a href="https://attack.mitre.org/techniques/${esc(i.attack_id.replace(".", "/"))}/" target="_blank" rel="noopener">${esc(i.attack_id)}</a> ${esc(i.attack_name || "")} · ${esc(i.attack_tactic || "")}` : `<span class="muted">Not mapped — evidence does not justify a specific technique</span>`;
  v.innerHTML = `<div class="row"><a href="#/incidents">← Queue</a></div>
  <div class="row">${sev(i.severity)} ${st(i.status)} ${badge(i.origin || "-")} ${i.assignee ? `<span class="small muted">assigned to <b>${esc(i.assignee)}</b></span>` : ""}</div>
  <h1>${esc(i.title)}</h1><div class="mono muted">${esc(i.id)} · rule ${esc(i.rule_id || "-")} v${esc(i.rule_version || "-")}</div>
  ${can("incident_write") ? `<div class="row"><span class="spacer"></span>
    ${nexts.map(([s, l]) => `<button class="btn ${s === "escalated" ? "danger" : ""}" data-st="${s}">${esc(l)}</button>`).join("")}
    <select id="asg" aria-label="Assign incident to"><option value="">— assign —</option>${assignees.map((a) => `<option ${a === i.assignee ? "selected" : ""}>${esc(a)}</option>`).join("")}</select>
    <button class="btn" id="rep">Generate report</button>${i.report_path ? `<a class="btn" href="/api/incidents/${esc(i.id)}/report" target="_blank">Download PDF</a>` : ""}</div>` : i.report_path ? `<a class="btn" href="/api/incidents/${esc(i.id)}/report">Download PDF</a>` : ""}
  <div class="tiles">
    <div class="tile"><div class="k">Risk score</div><div class="v">${i.risk_score ?? "-"}</div><div class="d">prioritisation, not proof</div></div>
    <div class="tile"><div class="k">Severity</div><div class="v">${esc(i.severity)}</div><div class="d">potential impact</div></div>
    <div class="tile"><div class="k">Confidence</div><div class="v">${i.confidence ?? "-"}</div><div class="d">${esc(i.confidence_label || "")} evidence strength</div></div>
    <div class="tile"><div class="k">Events</div><div class="v">${i.event_count}</div><div class="d">${i.correlation_count} correlation update(s)</div></div>
  </div>
  <div class="tabs" id="tabs">${["Summary", "Evidence", "Events", "Timeline", "Investigation", "Response", "Notes"].map((t, n) => `<button data-t="${t}" class="${n ? "" : "on"}">${t}</button>`).join("")}</div>
  <div id="tab-body"></div>`;
  const T = {
    Summary: () => `<div class="grid-half"><div class="panel"><div class="panel-b"><div class="kv">
      <div>Category</div><div>${esc(i.category || i.type)}</div><div>MITRE ATT&amp;CK</div><div>${attack}</div>
      <div>First seen</div><div>${fmt(i.first_seen)}</div><div>Last seen</div><div>${fmt(i.last_seen)}</div><div>Detected</div><div>${fmt(i.detected_at || i.created_at)}</div>
      <div>Acknowledged</div><div>${fmt(i.acknowledged_at)}</div><div>Contained</div><div>${fmt(i.contained_at)}</div><div>Closed</div><div>${fmt(i.closed_at)} ${i.closure_reason ? "— " + esc(i.closure_reason) : ""}</div>
      <div>Hosts</div><div>${esc(i.hosts.join(", ") || "-")}</div><div>Accounts</div><div>${esc(i.users.join(", ") || "-")}</div>
      <div>Indicators</div><div>${i.iocs.map((x) => `<span class="mono">${esc(x.type)}:${esc(x.value)}</span> ${x.blocked ? badge("enforced", "blocked · confirmed") : ""}`).join("<br>") || "-"}</div>
      <div>Imports</div><div>${esc(i.import_ids.join(", ") || "-")}</div></div></div></div>
      <div class="panel"><div class="panel-h">Why this classification</div><div class="panel-b small"><p>${esc(i.rationale)}</p><p class="muted">Severity: ${esc(i.severity_reason)}</p>
      <table><thead><tr><th>Risk factor</th><th>Value</th><th>Weight</th><th>Points</th></tr></thead><tbody>${(i.risk_factors || []).map((f) => `<tr><td>${esc(f.factor)}</td><td class="mono">${f.value ?? "n/a"}</td><td class="mono">${f.weight}</td><td class="mono">${f.points}</td></tr>${f.note ? `<tr><td colspan="4" class="muted small">↳ ${esc(f.note)}</td></tr>` : ""}`).join("")}</tbody></table>
      ${d.related.length ? `<h3 class="small muted">Related incidents</h3>${d.related.map((r) => `<div><a href="#/incidents/${esc(r.id)}">${esc(r.id)}</a> ${sev(r.severity)} ${esc(r.title)} <span class="muted">(shared ${esc(r.shared.join(", "))})</span></div>`).join("")}` : ""}</div></div></div>`,
    Evidence: () => `<div class="panel"><div class="panel-b"><div class="kv">${Object.entries(i.evidence || {}).map(([k, val]) => `<div>${esc(k.replace(/_/g, " "))}</div><div class="mono small">${esc(typeof val === "object" ? JSON.stringify(val) : val)}</div>`).join("")}</div></div></div>
      ${(i.threat_intel || []).length ? `<div class="panel"><div class="panel-h">Threat intelligence</div><table><thead><tr><th>Indicator</th><th>Source</th><th>Mode</th><th>Status</th><th>Summary</th></tr></thead><tbody>
      ${i.threat_intel.map((t) => `<tr><td class="mono">${esc(t.ioc)}</td><td>${esc(t.source)}</td><td>${badge(t.mode, t.mode === "mock" ? "Mock" : t.mode)}</td><td>${badge(t.status)}</td><td class="small">${esc(t.summary)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="notice">No threat-intel results (not configured, disabled, or no external indicators).</div>`}
      ${i.source_alert ? `<div class="panel"><div class="panel-h">Source alert</div><div class="panel-b"><pre>${esc(JSON.stringify(i.source_alert, null, 2))}</pre></div></div>` : ""}`,
    Events: () => `<div class="panel"><table><thead><tr><th>Time (UTC)</th><th>Host</th><th>Action</th><th>Outcome</th><th>User</th><th>Src</th><th>Dst</th><th>Parser</th></tr></thead><tbody>
      ${events.map((e, n) => `<tr class="click" tabindex="0" data-ev="${n}"><td class="mono small">${esc(e.ts)}</td><td>${esc(e.host)}</td><td class="mono">${esc(e.action)}</td><td>${esc(e.outcome)}</td><td>${esc(e.user)}</td><td class="mono">${esc(e.src_ip || "")}</td><td class="mono">${esc(e.dst_ip || "")}${e.dst_port ? ":" + e.dst_port : ""}</td><td class="small muted">${esc(e.parser)}</td></tr>`).join("")}</tbody></table>
      <div class="panel-b small muted">Click a row to see the raw and normalized record. Showing ${events.length} of ${i.event_count}.</div></div>`,
    Timeline: () => `<div class="panel"><div class="panel-b"><div class="tl">${i.timeline.map((e) => `<div class="e ${esc(e.status)}"><span class="step">${esc(e.step)}</span><span class="t">${fmt(e.ts)} · ${esc(e.actor)} · ${esc(e.status)}</span><div>${esc(e.detail)}</div>${e.data && e.data.commands && e.data.commands.length ? `<pre>${e.data.commands.map(esc).join("\n")}</pre>` : ""}</div>`).join("")}</div></div></div>`,
    Investigation: () => `<div class="grid-half"><div class="panel"><div class="panel-h">Investigation checklist</div><div class="panel-b">${i.checklist.map((c, n) => `<label class="check"><input type="checkbox" data-ck="${n}" ${c.done ? "checked" : ""} ${can("incident_write") ? "" : "disabled"}><span>${esc(c.item)}${c.done_by ? ` <span class="muted small">(${esc(c.done_by)})</span>` : ""}</span></label>`).join("")}</div></div>
      <div class="panel"><div class="panel-h">Assistant</div><div class="panel-b small">
      <div class="lbl-fact"><b>Observed facts</b> (from stored evidence)</div>${A.observed_facts.map((f) => `<div class="fact">${esc(f)}</div>`).join("")}
      <div class="lbl-inf"><b>Rule-based inferences</b></div>${A.rule_based_inferences.map((f) => `<div class="fact">${esc(f)}</div>`).join("")}
      <div><b>Recommended containment</b></div>${A.recommended.containment.map((f) => `<div class="fact">• ${esc(f)}</div>`).join("") || "<div class='muted'>—</div>"}
      <div><b>Recovery</b></div>${A.recommended.recovery.map((f) => `<div class="fact">• ${esc(f)}</div>`).join("") || "<div class='muted'>—</div>"}
      <div class="lbl-ai"><b>AI-generated summary</b> (optional)</div>${A.ai.configured ? `<button class="btn small" id="ai">Ask AI (labelled, advisory only)</button><div id="ai-out"></div>` : `<div class="muted">AI assistant not configured (LLM_API_URL / LLM_API_KEY). Rule-based guidance above works without it.</div>`}
      </div></div></div>`,
    Response: () => `<div class="panel"><div class="panel-h">Playbook executions <span class="spacer"></span>${can("playbook_run") ? `<select id="pb-pick" aria-label="Playbook to run">${d.available_playbooks.map((p) => `<option>${p}</option>`).join("")}</select><button class="btn small" id="pb-dry">Dry run</button>${can("playbook_config") ? `<button class="btn small" id="pb-act">Run active</button>` : ""}` : ""}</div>
      ${d.runs.map((r) => `<div class="panel-b"><div class="row">${badge(r.state)} <b>${esc(r.playbook_id)}</b> <span class="mono small">${esc(r.id)}</span> ${badge(r.mode)}<span class="spacer"></span><span class="small muted">${fmt(r.started_at)}</span>
        ${["failed", "partial"].includes(r.state) && can("playbook_run") ? `<button class="btn small" data-retry="${esc(r.id)}">Retry</button>` : ""}</div>
        <table><tbody>${r.steps.map((s) => `<tr><td class="mono small">${esc(s.name)}</td><td>${badge(s.state)}</td><td class="small">${esc(s.detail || "")}</td></tr>`).join("")}</tbody></table></div>`).join("") || `<div class="panel-b muted">No playbook has run for this incident (no matching playbook, below its trigger thresholds, or disabled).</div>`}</div>
      <div class="panel"><div class="panel-h">Response actions</div><table><thead><tr><th>Action</th><th>Target</th><th>Adapter</th><th>Status</th><th>Enforced</th><th>Expires</th><th>Detail</th><th></th></tr></thead><tbody>
      ${d.actions.map((a) => `<tr><td class="mono">${esc(a.action)}</td><td class="mono">${esc(a.target)}</td><td>${badge(a.adapter === "mock" ? "mock" : a.adapter, a.adapter)}</td><td>${badge(a.status)}</td><td>${a.confirmed ? badge("enforced", "yes · confirmed") : `<span class="muted small">no</span>`}</td><td class="small">${fmt(a.expires_at)}</td><td class="small">${esc(a.detail)}</td>
        <td>${a.status === "executed" && !a.rolled_back_at && can("approve") ? `<button class="btn small" data-rb="${esc(a.id)}">Roll back</button>` : ""}${a.status === "executed" ? `<button class="btn small" data-vf="${esc(a.id)}">Verify</button>` : ""}
        ${a.status === "awaiting_approval" ? `<a href="#/playbooks">approval queue</a>` : ""}</td></tr>`).join("") || `<tr><td colspan="8" class="muted">No response actions.</td></tr>`}</tbody></table></div>`,
    Notes: () => `<div class="panel"><div class="panel-b">${i.notes.map((n) => `<div class="fact"><b>${esc(n.author)}</b> <span class="muted small">${fmt(n.ts)}</span><br>${esc(n.text)}</div>`).join("") || `<p class="muted">No notes yet.</p>`}
      ${can("incident_write") ? `<textarea id="note" rows="3" placeholder="Add an analyst note…"></textarea><div class="row"><button class="btn primary" id="add-note">Add note</button></div>` : ""}</div></div>`,
  };
  const show = (t) => {
    $$("#tabs button", v).forEach((b) => b.classList.toggle("on", b.dataset.t === t));
    const body = $("#tab-body", v); body.innerHTML = T[t]();
    $$("[data-ev]", body).forEach((tr) => tr.addEventListener("click", () => { const e = events[+tr.dataset.ev]; modal(`<h2>Event ${esc(e.id)}</h2><h3 class="small muted">Raw record</h3><pre>${esc(e.raw)}</pre><h3 class="small muted">Normalized</h3><pre>${esc(JSON.stringify({ ...e, raw: undefined }, null, 2))}</pre>`); }));
    $$("[data-ck]", body).forEach((c) => c.addEventListener("change", () => guard(null, () => api(`/api/incidents/${i.id}`, { method: "PATCH", body: { checklist_index: +c.dataset.ck, checklist_done: c.checked } }))));
    const ai = $("#ai", body); if (ai) ai.addEventListener("click", () => guard(ai, async () => { const r = await api(`/api/incidents/${i.id}/assistant/ai`, { method: "POST" }); $("#ai-out", body).innerHTML = `<div class="notice">${esc(r.label)}</div><pre>${esc(r.text)}</pre>`; }));
    const an = $("#add-note", body); if (an) an.addEventListener("click", () => guard(an, async () => { await api(`/api/incidents/${i.id}`, { method: "PATCH", body: { note: $("#note", body).value } }); viewIncident(v, id).then(() => show("Notes")); }));
    const runPb = async (mode, btn) => guard(btn, async () => { const r = await api(`/api/incidents/${i.id}/playbooks/run`, { method: "POST", body: { playbook_id: $("#pb-pick", body).value, mode } }); toast(r.map((x) => `${x.playbook_id}: ${x.state}`).join(", ")); viewIncident(v, id).then(() => show("Response")); });
    const pd = $("#pb-dry", body); if (pd) pd.addEventListener("click", () => runPb("dry_run", pd));
    const pa = $("#pb-act", body); if (pa) pa.addEventListener("click", () => runPb("active", pa));
    $$("[data-rb]", body).forEach((b) => b.addEventListener("click", () => guard(b, async () => { const r = await api(`/api/actions/${b.dataset.rb}/rollback`, { method: "POST" }); toast(r.detail, !r.ok); viewIncident(v, id).then(() => show("Response")); })));
    $$("[data-vf]", body).forEach((b) => b.addEventListener("click", () => guard(b, async () => { const r = await api(`/api/actions/${b.dataset.vf}/verify`, { method: "POST" }); toast(`Effective: ${r.effective === null ? "unknown" : r.effective} — ${r.detail}`, r.effective === false); })));
    $$("[data-retry]", body).forEach((b) => b.addEventListener("click", () => guard(b, async () => { const r = await api(`/api/playbook-runs/${b.dataset.retry}/retry`, { method: "POST" }); toast(`Retry: ${r.state}`); viewIncident(v, id).then(() => show("Response")); })));
  };
  $$("#tabs button", v).forEach((b) => b.addEventListener("click", () => show(b.dataset.t)));
  show("Summary");
  $$("[data-st]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => {
    const to = b.dataset.st; let reason = null;
    if (["resolved", "false_positive"].includes(to) || ["resolved", "false_positive"].includes(i.status)) { reason = prompt(to === "investigating" ? "Reason for reopening:" : "Closure reason (required):"); if (!reason) return; }
    await api(`/api/incidents/${i.id}`, { method: "PATCH", body: { status: to, closure_reason: reason } }); toast(`Status → ${to}`); viewIncident(v, id);
  })));
  const asg = $("#asg", v); if (asg) asg.addEventListener("change", () => guard(null, async () => { await api(`/api/incidents/${i.id}`, { method: "PATCH", body: { assignee: asg.value } }); toast(`Assigned to ${asg.value || "nobody"}`); }));
  const rep = $("#rep", v); if (rep) rep.addEventListener("click", () => guard(rep, async () => { await api(`/api/incidents/${i.id}/report`, { method: "POST" }); toast("Report generated"); viewIncident(v, id); }));
}

// ------------------------------------------------------------------------- rules
async function viewRules(v) {
  const rules = await api("/api/rules");
  v.innerHTML = `<h1>Detection Rules</h1><p class="sub">Seven categories. Each rule lists the telemetry it needs — without that telemetry it cannot fire.</p>
  ${rules.map((r) => `<div class="panel"><div class="panel-h">${badge(r.enabled ? "succeeded" : "failed", r.enabled ? "enabled" : "disabled")} <b>${esc(r.id)}</b> ${esc(r.name)} <span class="muted small">v${esc(r.version)} · ${esc(r.category)} · ${r.incidents} incident(s)</span><span class="spacer"></span>
    ${can("rules_write") ? `<button class="btn small" data-tog="${esc(r.id)}" data-en="${r.enabled ? 0 : 1}">${r.enabled ? "Disable" : "Enable"}</button>` : ""}<button class="btn small" data-test="${esc(r.id)}">Test with sample</button></div>
    <div class="panel-b small"><p>${esc(r.purpose)}</p><div class="kv"><div>ATT&amp;CK</div><div class="mono">${esc(r.attack.join(", "))}</div><div>Telemetry required</div><div>${esc(r.telemetry.join("; "))}</div>
    <div>Required fields</div><div class="mono">${esc(r.required_fields.join(", "))}</div><div>Optional fields</div><div class="mono">${esc(r.optional_fields.join(", "))}</div>
    <div>Thresholds</div><div>${Object.entries(r.thresholds).map(([k, val]) => `<label class="row"><span class="mono">${esc(k)}</span><input data-th="${esc(r.id)}" data-k="${esc(k)}" value="${esc(val)}" size="6" ${can("rules_write") ? "" : "disabled"}></label>`).join("")}
      ${can("rules_write") ? `<button class="btn small" data-save="${esc(r.id)}">Save thresholds</button>` : ""}</div>
    <div>False positives</div><div>${esc(r.false_positives)}</div><div>Tuning</div><div>${esc(r.tuning)}</div><div>Last change</div><div>${esc(r.updated_by || "defaults")} ${r.updated_at ? fmt(r.updated_at) : ""}</div></div></div></div>`).join("")}`;
  $$("[data-tog]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => { await api(`/api/rules/${b.dataset.tog}`, { method: "PATCH", body: { enabled: b.dataset.en === "1" } }); viewRules(v); })));
  $$("[data-save]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => {
    const th = {}; $$(`[data-th="${b.dataset.save}"]`, v).forEach((i) => (th[i.dataset.k] = Number(i.value)));
    await api(`/api/rules/${b.dataset.save}`, { method: "PATCH", body: { thresholds: th } }); toast("Thresholds saved (audited)"); viewRules(v);
  })));
  $$("[data-test]", v).forEach((b) => b.addEventListener("click", () => {
    modal(`<h2>Test ${esc(b.dataset.test)}</h2><p class="small muted">Paste sample log lines or JSON. Runs in memory only: nothing is stored, no incident or playbook is triggered.</p>
      <textarea id="rt-text" rows="10"></textarea><div class="row"><label>Format<select id="rt-fmt"><option>auto</option><option>linux_syslog</option><option>jsonl</option><option>json</option><option>csv</option><option>windows_json</option><option>wazuh_json</option></select></label><button class="btn primary" id="rt-go">Run test</button></div><div id="rt-out"></div>`);
    $("#rt-go").addEventListener("click", (e) => guard(e.target, async () => {
      const r = await api(`/api/rules/${b.dataset.test}/test`, { method: "POST", body: { text: $("#rt-text").value, format: $("#rt-fmt").value } });
      $("#rt-out").innerHTML = `<p class="small">Format ${esc(r.format)} · ${r.parsed} events parsed · ${r.findings.length} finding(s)</p>${r.findings.map((f) => `<div class="notice">${sev(f.severity)} <b>${esc(f.title)}</b> conf ${f.confidence} ${esc(f.attack_id)}<br><span class="small">${esc(f.rationale)}</span></div>`).join("")}${r.errors.length ? `<pre>${esc(r.errors.map((x) => x.error).join("\n"))}</pre>` : ""}`;
    }));
  }));
}

// ------------------------------------------------------------------------- playbooks
async function viewPlaybooks(v) {
  const [pbs, approvals, runs, actions] = await Promise.all([api("/api/playbooks"), api("/api/approvals?status=pending"), api("/api/playbook-runs?limit=50"), api("/api/actions?limit=50")]);
  v.innerHTML = `<h1>Playbooks</h1><p class="sub">Selected automatically by category, severity and confidence. Response adapter: ${badge(pbs[0] ? pbs[0].adapter : "mock")} — mock records actions without changing anything.</p>
  <div class="panel"><div class="panel-h">Approval queue ${approvals.length ? `<span class="pill">${approvals.length}</span>` : ""}</div>
    <table><thead><tr><th>ID</th><th>Request</th><th>Incident</th><th>Requested</th><th>Expires</th><th></th></tr></thead><tbody>
    ${approvals.map((a) => `<tr><td class="mono">${esc(a.id)}</td><td>${esc(a.summary)}</td><td><a href="#/incidents/${esc(a.incident_id)}">${esc(a.incident_id)}</a></td><td class="small">${fmt(a.requested_at)}</td><td class="small">${fmt(a.expires_at)}</td>
      <td>${can("approve") ? `<button class="btn primary small" data-ap="${esc(a.id)}" data-ok="1">Approve</button> <button class="btn danger small" data-ap="${esc(a.id)}" data-ok="0">Reject</button>` : `<span class="small muted">approver role required</span>`}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">Nothing waiting for approval.</td></tr>`}</tbody></table></div>
  <div class="panel"><div class="panel-h">Available playbooks</div><table><thead><tr><th>Playbook</th><th>Trigger</th><th>Action</th><th>Mode</th><th>Policy</th><th>Runs</th><th></th></tr></thead><tbody>
    ${pbs.map((p) => `<tr><td><b>${esc(p.id)}</b><br><span class="small">${esc(p.name)}</span><br><span class="small muted">${esc(p.description)}</span></td><td class="small mono">${esc(p.trigger)}</td><td class="mono small">${esc(p.response_action || "none")}</td>
      <td>${badge(p.enabled ? p.mode : "failed", p.enabled ? p.mode : "disabled")}</td><td class="small">${p.policy.require_approval ? "approval required" : "no approval"} · ${p.policy.auto_contain ? `auto if risk≥${p.policy.min_risk} & conf≥${p.policy.min_confidence}` : "no auto-containment"} · TTL ${p.policy.block_ttl_minutes}m</td>
      <td class="small">${Object.entries(p.runs).map(([k, n]) => `${esc(k)}: ${n}`).join("<br>") || "-"}</td>
      <td>${can("playbook_config") ? `<button class="btn small" data-cfg="${esc(p.id)}">Configure</button>` : ""}</td></tr>`).join("")}</tbody></table></div>
  <div class="grid-half"><div class="panel"><div class="panel-h">Execution history</div><table><thead><tr><th>Run</th><th>Playbook</th><th>Incident</th><th>Mode</th><th>State</th></tr></thead><tbody>
    ${runs.map((r) => `<tr><td class="mono small">${esc(r.id)}</td><td class="mono small">${esc(r.playbook_id)}</td><td><a href="#/incidents/${esc(r.incident_id)}">${esc(r.incident_id)}</a></td><td>${badge(r.mode)}</td><td>${badge(r.state)}${r.error ? `<br><span class="small">${esc(r.error)}</span>` : ""}</td></tr>`).join("") || `<tr><td colspan="5" class="muted">No runs yet.</td></tr>`}</tbody></table></div>
  <div class="panel"><div class="panel-h">Response actions &amp; active blocks</div><table><thead><tr><th>Action</th><th>Target</th><th>Status</th><th>Enforced</th><th>Expires</th></tr></thead><tbody>
    ${actions.map((a) => `<tr><td class="mono small">${esc(a.action)}</td><td class="mono small">${esc(a.target)}</td><td>${badge(a.status)} ${badge(a.adapter === "mock" ? "mock" : a.adapter, a.adapter)}</td><td>${a.confirmed ? badge("enforced", "yes") : "no"}</td><td class="small">${fmt(a.expires_at)}</td></tr>`).join("") || `<tr><td colspan="5" class="muted">No actions.</td></tr>`}</tbody></table></div></div>`;
  $$("[data-ap]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => {
    const ok = b.dataset.ok === "1"; const reason = prompt(ok ? "Approval note (optional):" : "Reason for rejection:") ?? "";
    const r = await api(`/api/approvals/${b.dataset.ap}`, { method: "POST", body: { approve: ok, reason } });
    const c = r.steps.find((s) => s.name === "contain"); toast(`${r.playbook_id}: ${r.state} — ${c ? c.detail : ""}`); viewPlaybooks(v); refreshBadges();
  })));
  $$("[data-cfg]", v).forEach((b) => b.addEventListener("click", () => {
    const p = pbs.find((x) => x.id === b.dataset.cfg), P = p.policy;
    modal(`<h2>Configure ${esc(p.id)}</h2><div class="kv"><div>Enabled</div><div><input type="checkbox" id="c-en" aria-label="Enabled" ${p.enabled ? "checked" : ""}></div>
      <div>Mode</div><div><select id="c-mode" aria-label="Mode"><option ${p.mode === "dry_run" ? "selected" : ""}>dry_run</option><option ${p.mode === "active" ? "selected" : ""}>active</option></select></div>
      <div>Require approval</div><div><input type="checkbox" id="c-ap" aria-label="Require approval" ${P.require_approval ? "checked" : ""}></div>
      <div>Auto-containment</div><div><input type="checkbox" id="c-auto" aria-label="Auto-containment" ${P.auto_contain ? "checked" : ""}> <span class="small muted">only block_ip, only above both thresholds, never allowlisted targets</span></div>
      <div>Min risk</div><div><input id="c-risk" aria-label="Minimum risk" value="${P.min_risk}" size="4"></div><div>Min confidence</div><div><input id="c-conf" aria-label="Minimum confidence" value="${P.min_confidence}" size="4"></div>
      <div>Block TTL (min)</div><div><input id="c-ttl" aria-label="Block TTL in minutes" value="${P.block_ttl_minutes}" size="5"></div><div>Approval TTL (h)</div><div><input id="c-attl" aria-label="Approval TTL in hours" value="${P.approval_ttl_hours}" size="4"></div></div>
      <div class="notice warn small">With the mock adapter nothing is enforced. Real enforcement needs RESPONSE_ADAPTER=runner with IPTABLES_MODE=live (or wazuh) — see docs/DEPLOYMENT.md.</div>
      <button class="btn primary" id="c-save">Save (audited)</button>`);
    $("#c-save").addEventListener("click", (e) => guard(e.target, async () => {
      await api(`/api/playbooks/${p.id}`, { method: "PATCH", body: { enabled: $("#c-en").checked, mode: $("#c-mode").value, policy: { require_approval: $("#c-ap").checked, auto_contain: $("#c-auto").checked, min_risk: +$("#c-risk").value, min_confidence: +$("#c-conf").value, block_ttl_minutes: +$("#c-ttl").value, approval_ttl_hours: +$("#c-attl").value } } });
      closeModal(); toast("Playbook updated"); viewPlaybooks(v);
    }));
  }));
}

// ------------------------------------------------------------------------- hosts & sources
async function viewHosts(v) {
  const [sources, errors] = await Promise.all([api("/api/sources"), api("/api/ingest-errors?limit=30")]);
  const origin = location.origin;
  v.innerHTML = `<h1>Hosts &amp; Sources</h1><p class="sub">Live monitoring requires a collector on each host. Sources without heartbeats show as <b>Not connected</b>.</p>
  ${can("sources_write") ? `<div class="panel"><div class="panel-h">Enroll a host or integration</div><div class="panel-b row">
    <label>Name<input id="s-name" placeholder="web01"></label><label>OS<select id="s-os"><option>linux</option><option>windows</option><option>other</option></select></label>
    <label>Kind<select id="s-kind"><option value="agent">Sentinel Core agent</option><option value="wazuh">Wazuh integration</option><option value="syslog">syslog forwarder</option><option value="api">custom API</option></select></label>
    <label>Asset criticality<select id="s-crit"><option>medium</option><option>low</option><option>high</option><option>critical</option></select></label><button class="btn primary" id="s-add">Create &amp; get token</button></div></div>` : ""}
  <div class="panel"><table><thead><tr><th>Source</th><th>Kind</th><th>OS</th><th>Status</th><th>Last heartbeat</th><th>Last event</th><th>Received</th><th>Processed</th><th>Errors</th><th>Log sources</th><th></th></tr></thead><tbody>
  ${sources.map((s) => `<tr><td><b>${esc(s.name)}</b><br><span class="mono small muted">${esc(s.id)}</span></td><td>${esc(s.kind)}</td><td>${esc(s.os || "-")}</td><td>${badge(s.status, s.status.replace("_", " "))}</td>
    <td class="small">${fmt(s.last_heartbeat)}</td><td class="small">${fmt(s.last_seen)}</td><td class="mono">${s.events_received}</td><td class="mono">${s.events_processed}</td><td class="mono">${s.errors}${s.last_error ? `<br><span class="small warn">${esc(s.last_error)}</span>` : ""}</td>
    <td class="small">${(s.log_sources || []).map((l) => `${esc(l.name || l.path || l.channel)} ${l.ok === false ? "⚠" : ""}`).join("<br>") || "-"}</td>
    <td>${can("sources_write") ? `<button class="btn small" data-rot="${esc(s.id)}">Rotate token</button> <button class="btn small" data-dis="${esc(s.id)}" data-en="${s.enabled ? 0 : 1}">${s.enabled ? "Disable" : "Enable"}</button>` : ""}</td></tr>`).join("") || `<tr><td colspan="11" class="muted">No sources enrolled — live monitoring is <b>not connected</b>.</td></tr>`}</tbody></table></div>
  <div class="grid-half"><div class="panel"><div class="panel-h">Setup instructions</div><div class="panel-b small">
    <p><b>Linux</b> (needs read access to /var/log/auth.log or /var/log/secure):</p><pre>python3 socshield_agent.py --server ${esc(origin)} --token &lt;TOKEN&gt; \\
  --file /var/log/auth.log --file /var/log/kern.log</pre>
    <p><b>Windows</b> (elevated PowerShell; reads Security, System and Sysmon via wevtutil):</p><pre>python socshield_agent.py --server ${esc(origin)} --token &lt;TOKEN&gt; \`
  --windows-channel Security --windows-channel System \`
  --windows-channel "Microsoft-Windows-Sysmon/Operational"</pre>
    <p>The agent is <span class="mono">scripts/collector/socshield_agent.py</span> (stdlib only). Over the internet use HTTPS (reverse proxy).</p>
    <p><b>Wazuh</b>: create a <i>Wazuh integration</i> source and point an ossec.conf integration at <span class="mono">${esc(origin)}/api/ingest/wazuh?token=&lt;TOKEN&gt;</span> (see docs/DEPLOYMENT.md).</p></div></div>
  <div class="panel"><div class="panel-h">Ingestion errors</div><div class="panel-b small">${errors.map((e) => `<div class="fact"><span class="muted">${fmt(e.ts)}</span> ${esc(e.source_id || e.import_id || "")}: ${esc(e.error)}</div>`).join("") || `<span class="muted">No ingestion errors.</span>`}</div></div></div>`;
  const add = $("#s-add", v);
  if (add) add.addEventListener("click", () => guard(add, async () => {
    const r = await api("/api/sources", { method: "POST", body: { name: $("#s-name", v).value, os: $("#s-os", v).value, kind: $("#s-kind", v).value, criticality: $("#s-crit", v).value } });
    modal(`<h2>Source ${esc(r.id)} created</h2><div class="notice warn">${esc(r.note)}</div><pre>${esc(r.token)}</pre>`); viewHosts(v);
  }));
  $$("[data-rot]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => { if (!confirm("Rotate token? The old token stops working immediately.")) return; const r = await api(`/api/sources/${b.dataset.rot}/rotate`, { method: "POST" }); modal(`<h2>New token</h2><pre>${esc(r.token)}</pre>`); })));
  $$("[data-dis]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => { await api(`/api/sources/${b.dataset.dis}`, { method: "PATCH", body: { enabled: b.dataset.en === "1" } }); viewHosts(v); })));
}

// ------------------------------------------------------------------------- reports & metrics
async function viewReports(v) {
  const [m, cov, inc] = await Promise.all([api("/api/metrics"), api("/api/coverage"), api("/api/incidents?limit=20")]);
  v.innerHTML = `<h1>Reports &amp; Metrics</h1><p class="sub">${esc(m.note)}</p>
  <div class="tiles"><div class="tile"><div class="k">MTTD</div><div class="v">${dur(m.mttd_seconds)}</div><div class="d">${esc(m.definitions.mttd)} · n=${m.samples.mttd}</div></div>
    <div class="tile"><div class="k">MTTA</div><div class="v">${dur(m.mtta_seconds)}</div><div class="d">${esc(m.definitions.mtta)} · n=${m.samples.mtta}</div></div>
    <div class="tile"><div class="k">MTTR</div><div class="v">${dur(m.mttr_seconds)}</div><div class="d">${esc(m.definitions.mttr)} · n=${m.samples.mttr}</div></div></div>
  <div class="grid-half"><div class="panel"><div class="panel-h">Detection performance</div><table><thead><tr><th>Rule</th><th>Incidents</th><th>Closed</th><th>True pos.</th><th>False pos.</th><th>FP rate</th></tr></thead><tbody>
    ${m.rules.map((r) => `<tr><td class="mono">${esc(r.rule_id)}</td><td>${r.incidents || 0}</td><td>${r.closed || 0}</td><td>${r.true_positive || 0}</td><td>${r.false_positive || 0}</td><td>${r.fp_rate ?? "-"}</td></tr>`).join("") || `<tr><td colspan="6" class="muted">No data.</td></tr>`}</tbody></table></div>
  <div class="panel"><div class="panel-h">Playbook outcomes</div><div class="panel-b">${hbars(m.playbook_outcomes)}</div></div></div>
  <div class="grid-half"><div class="panel"><div class="panel-h">Processing volume (14 days)</div><table><thead><tr><th>Date</th><th>Events</th><th>Errors</th></tr></thead><tbody>${m.volume.filter((d) => d.events || d.errors).map((d) => `<tr><td class="mono">${esc(d.date)}</td><td class="mono">${d.events}</td><td class="mono">${d.errors}</td></tr>`).join("") || `<tr><td colspan="3" class="muted">No events yet.</td></tr>`}</tbody></table></div>
  <div class="panel"><div class="panel-h">False-positive review</div><div class="panel-b small">${m.false_positives.map((f) => `<div class="fact"><a href="#/incidents/${esc(f.id)}">${esc(f.id)}</a> ${esc(f.rule_id)} — ${esc(f.closure_reason)}</div>`).join("") || `<span class="muted">No incidents closed as false positive.</span>`}</div></div></div>
  <div class="grid-half"><div class="panel"><div class="panel-h">MITRE ATT&amp;CK <span class="spacer"></span><a class="btn small" href="/api/navigator/layer">Download Navigator layer</a></div><div class="panel-b small">
    <p><b>Observed</b> (fired in incidents): <span class="mono">${esc(cov.observed.join(", ") || "none")}</span></p><p class="muted"><b>Rule coverage</b> (can be emitted, tested with synthetic data only): <span class="mono">${esc(cov.rule_coverage.join(", "))}</span></p><p class="muted">${esc(cov.note)}</p></div></div>
  <div class="panel"><div class="panel-h">Incident reports</div><table><tbody>${inc.items.map((i) => `<tr><td class="mono"><a href="#/incidents/${esc(i.id)}">${esc(i.id)}</a></td><td>${sev(i.severity)}</td><td class="small">${esc(i.title)}</td><td><a href="/api/incidents/${esc(i.id)}/report" target="_blank">PDF</a></td></tr>`).join("") || `<tr><td class="muted">No incidents.</td></tr>`}</tbody></table>
    <div class="panel-b small muted">PDFs exist for incidents that reached the alerting threshold or where a report was generated manually.</div></div></div>`;
  applyWidths(v);
}

// ------------------------------------------------------------------------- settings
async function viewSettings(v) {
  const s = await api("/api/settings"); const V = s.values; const admin = can("settings_write");
  const users = can("users_write") ? await api("/api/users") : [];
  const lines = (a) => esc((a || []).join("\n"));
  v.innerHTML = `<h1>Settings</h1><p class="sub">${esc(s.secrets_note)}</p>
  <div class="grid-half"><div class="panel"><div class="panel-h">Organisation &amp; context</div><div class="panel-b">
    <label>Organisation name<input id="o-name" value="${esc(V.org_name)}" ${admin ? "" : "disabled"}></label>
    <label>Asset criticality (one per line: host=low|medium|high|critical)<textarea id="o-crit" rows="4" ${admin ? "" : "disabled"}>${esc(Object.entries(V.asset_criticality).map(([k, x]) => `${k}=${x}`).join("\n"))}</textarea></label>
    <label>Indicator blocklist (known-bad IPs, domains, URLs — one per line)<textarea id="o-ioc" rows="4" ${admin ? "" : "disabled"}>${lines(V.ioc_blocklist)}</textarea></label>
    <label>Expected administrators (their routine sudo is not flagged)<textarea id="o-priv" rows="3" ${admin ? "" : "disabled"}>${lines(V.privileged_users)}</textarea></label>
    <label>Scanner allowlist (authorised scanner IPs)<textarea id="o-scan" rows="2" ${admin ? "" : "disabled"}>${lines(V.scanner_allowlist)}</textarea></label>
    <div class="row"><label>Alert (notify + report) at severity ≥<select id="o-alert" ${admin ? "" : "disabled"}>${["low", "medium", "high", "critical"].map((x) => `<option ${V.alerting.min_severity === x ? "selected" : ""}>${x}</option>`).join("")}</select></label>
    <label>Event retention (days)<input id="o-ret" value="${V.retention_days}" size="5" ${admin ? "" : "disabled"}></label></div>
    ${admin ? `<button class="btn primary" id="o-save">Save settings</button>` : ""}</div></div>
  <div><div class="panel"><div class="panel-h">Integrations (from environment)</div><div class="panel-b"><div class="kv">${Object.entries(s.integrations).map(([k, x]) => `<div>${esc(k.replace(/_/g, " "))}</div><div>${badge(String(x).startsWith("live") || x === "configured" || x === "webhook" || x === "jira" ? "live" : String(x).startsWith("mock") ? "mock" : "pending", x)}</div>`).join("")}</div></div></div>
  <div class="panel"><div class="panel-h">Response policy &amp; auth</div><div class="panel-b"><div class="kv"><div>Response adapter</div><div>${badge(s.response_policy.adapter)}</div><div>Never-block allowlist</div><div class="mono small">${esc(s.response_policy.allowlist.join(", "))}</div>
    <div>Default playbook mode</div><div>${esc(s.response_policy.default_playbook_mode)}</div><div>Approver roles</div><div>${esc(s.auth.approver_roles.join(", "))}</div><div>Session lifetime</div><div>${s.auth.session_hours} h</div><div>Secure cookie</div><div>${s.auth.cookie_secure}</div></div>
    <p class="small muted">Per-playbook approval and auto-containment policies: Playbooks → Configure.</p></div></div>
  ${can("users_write") ? `<div class="panel"><div class="panel-h">Users &amp; roles</div><table><tbody>${users.map((u) => `<tr><td><b>${esc(u.username)}</b></td><td><select data-role="${u.id}">${["viewer", "analyst", "admin"].map((r) => `<option ${u.role === r ? "selected" : ""}>${r}</option>`).join("")}</select></td><td>${u.active ? "active" : "disabled"}</td><td class="small muted">${fmt(u.last_login)}</td><td><button class="btn small" data-act="${u.id}" data-on="${u.active ? 0 : 1}">${u.active ? "Disable" : "Enable"}</button></td></tr>`).join("")}</tbody></table>
    <div class="panel-b row"><input id="u-name" placeholder="username" aria-label="New username" autocomplete="off"><input id="u-pw" type="password" placeholder="password (12+ chars)" aria-label="New user password" autocomplete="new-password"><select id="u-role" aria-label="New user role"><option>analyst</option><option>viewer</option><option>admin</option></select><button class="btn" id="u-add">Add user</button></div></div>` : ""}
  ${can("data_reset") ? `<div class="panel"><div class="panel-h">Demo reset</div><div class="panel-b small"><p>Deletes events, incidents, imports, playbook runs, actions and approvals. Keeps users, settings, rules, sources and the audit log.</p><button class="btn danger" id="reset">Reset demo data…</button></div></div>` : ""}</div></div>`;
  const save = $("#o-save", v);
  if (save) save.addEventListener("click", () => guard(save, async () => {
    const split = (id) => $(id, v).value.split("\n").map((x) => x.trim()).filter(Boolean);
    const crit = {}; split("#o-crit").forEach((l) => { const [h, c] = l.split("="); if (h && c) crit[h.trim()] = c.trim(); });
    await api("/api/settings", { method: "PUT", body: { org_name: $("#o-name", v).value, asset_criticality: crit, ioc_blocklist: split("#o-ioc"), privileged_users: split("#o-priv"), scanner_allowlist: split("#o-scan"), alerting: { min_severity: $("#o-alert", v).value }, retention_days: +$("#o-ret", v).value } });
    toast("Settings saved (audited)");
  }));
  $$("[data-role]", v).forEach((sel) => sel.addEventListener("change", () => guard(null, async () => { await api(`/api/users/${sel.dataset.role}`, { method: "PATCH", body: { role: sel.value } }); toast("Role updated"); })));
  $$("[data-act]", v).forEach((b) => b.addEventListener("click", () => guard(b, async () => { await api(`/api/users/${b.dataset.act}`, { method: "PATCH", body: { active: b.dataset.on === "1" } }); viewSettings(v); })));
  const ua = $("#u-add", v); if (ua) ua.addEventListener("click", () => guard(ua, async () => { await api("/api/users", { method: "POST", body: { username: $("#u-name", v).value, password: $("#u-pw", v).value, role: $("#u-role", v).value } }); toast("User created"); viewSettings(v); }));
  const rs = $("#reset", v); if (rs) rs.addEventListener("click", () => guard(rs, async () => { if (prompt('Type RESET to delete demo data') !== "RESET") return; await api("/api/admin/reset-demo", { method: "POST", body: { confirm: "RESET" } }); toast("Demo data reset"); }));
}

// ------------------------------------------------------------------------- audit
async function viewAudit(v) {
  const rows = await api("/api/audit?limit=300");
  v.innerHTML = `<h1>Audit Log</h1><p class="sub">Append-only record of logins, privileged changes, incident transitions, approvals, response actions, imports and playbook runs.</p>
  <div class="filters"><label>Filter action<input id="a-f" placeholder="e.g. response, approval, rule"></label></div>
  <div class="panel"><table><thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Details</th></tr></thead><tbody id="a-rows"></tbody></table></div>`;
  const render = () => { const f = $("#a-f", v).value.toLowerCase(); $("#a-rows", v).innerHTML = rows.filter((r) => !f || r.action.includes(f)).map((r) => `<tr><td class="small mono">${fmt(r.ts)}</td><td>${esc(r.actor)}</td><td class="mono small">${esc(r.action)}</td><td class="mono small">${esc(r.target_type)} ${esc(r.target_id)}</td><td class="small mono">${esc(JSON.stringify(r.details)).slice(0, 220)}</td></tr>`).join(""); };
  $("#a-f", v).addEventListener("input", render); render();
}

boot();

// keyboard access for clickable cards and rows (Enter / Space behave like a click)
document.addEventListener("keydown", (e) => {
  if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches("[data-go], tr.click[tabindex], #drop")) { e.preventDefault(); e.target.click(); }
  if (e.key === "Escape" && !$("#modal").classList.contains("hidden")) closeModal();
});
