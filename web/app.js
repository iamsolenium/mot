// MoT web UI: plain ES modules, no build step.
import { lineChart, columnChart, barList, hideTooltip } from "./charts.js";
import { esc, fmtBytes, fmtNum, fmtDur, fmtTime, relTime, registrable } from "./format.js";

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const ui = {
  status: null,
  machines: [],
  current: localStorage.getItem("mot.current") || "",
  sub: localStorage.getItem("mot.sub") || "overview",
  flowState: "all",
  flowQuery: "",
  destQuery: "",
  paused: false,
  tableView: {},
  stats: null,
  rules: [],
  peers: [],
  peerFocus: 0,
};

// ------------------------------------------------------------------ API

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {} };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  const res = await fetch(path, init);
  if (!res.ok) {
    let msg = res.statusText;
    try { msg = (await res.json()).error || msg; } catch { /* not JSON */ }
    throw new Error(msg);
  }
  if (res.status === 204) return null;
  return res.json();
}

function toast(msg, kind = "") {
  const el = document.createElement("div");
  el.className = "toast " + kind;
  el.textContent = msg;
  $("#toasts").append(el);
  setTimeout(() => el.remove(), kind === "error" ? 6000 : 3500);
}

async function act(fn, okMsg) {
  try {
    const r = await fn();
    if (okMsg) toast(typeof okMsg === "function" ? okMsg(r) : okMsg);
    return r;
  } catch (e) {
    toast(e.message, "error");
    return undefined;
  }
}

function confirmModal(title, body, okLabel = "Confirm") {
  return new Promise((resolve) => {
    const m = $("#modal");
    $("#modal-title").textContent = title;
    $("#modal-body").textContent = body;
    $('[data-modal="ok"]', m).textContent = okLabel;
    m.hidden = false;
    $('[data-modal="ok"]', m).focus();
    const done = (v) => { m.hidden = true; m.onclick = null; document.removeEventListener("keydown", onKey); resolve(v); };
    const onKey = (e) => { if (e.key === "Escape") done(false); };
    document.addEventListener("keydown", onKey);
    m.onclick = (e) => {
      const b = e.target.closest("[data-modal]");
      if (b) done(b.dataset.modal === "ok");
      else if (e.target === m) done(false);
    };
  });
}

// ------------------------------------------------------------------ icons

const ICONS = {
  kill: '<svg viewBox="0 0 16 16" class="icon"><circle cx="8" cy="8" r="6"/><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4"/></svg>',
  more: '<svg viewBox="0 0 16 16" class="icon"><circle cx="3.5" cy="8" r=".6"/><circle cx="8" cy="8" r=".6"/><circle cx="12.5" cy="8" r=".6"/></svg>',
  block: '<svg viewBox="0 0 16 16" class="icon"><circle cx="8" cy="8" r="6"/><path d="M3.8 12.2l8.4-8.4"/></svg>',
  allow: '<svg viewBox="0 0 16 16" class="icon"><path d="M3 8.5l3 3 7-7"/></svg>',
  trash: '<svg viewBox="0 0 16 16" class="icon"><path d="M3 4.5h10M6.5 4.5V3h3v1.5M4.5 4.5l.6 8.5h5.8l.6-8.5"/></svg>',
  close: '<svg viewBox="0 0 16 16" class="icon"><path d="M4 4l8 8M12 4l-8 8"/></svg>',
  download: '<svg viewBox="0 0 16 16" class="icon"><path d="M8 2.5v8m0 0l-3-3m3 3l3-3M3 13.5h10"/></svg>',
  pause: '<svg viewBox="0 0 16 16" class="icon"><path d="M5.5 3.5v9M10.5 3.5v9"/></svg>',
  play: '<svg viewBox="0 0 16 16" class="icon"><path d="M5 3.5l7 4.5-7 4.5z"/></svg>',
  info: '<svg viewBox="0 0 20 20" class="icon finding-icon info"><circle cx="10" cy="10" r="7.5"/><path d="M10 9v5M10 6.2v.1"/></svg>',
  warning: '<svg viewBox="0 0 20 20" class="icon finding-icon warning"><path d="M10 2.8l7.6 13.4H2.4z"/><path d="M10 8v3.8M10 14v.1"/></svg>',
  serious: '<svg viewBox="0 0 20 20" class="icon finding-icon serious"><path d="M7 2.5h6L17.5 7v6L13 17.5H7L2.5 13V7z"/><path d="M10 6.5v4.5M10 13.5v.1"/></svg>',
  alert: '<svg viewBox="0 0 16 16" class="icon"><path d="M8 2l6.5 11.5h-13z"/><path d="M8 6.5v3M8 11.5v.1"/></svg>',
  radar: '<svg viewBox="0 0 64 64" class="empty-art" fill="none" stroke="currentColor" stroke-width="2"><circle cx="32" cy="32" r="26" opacity=".35"/><circle cx="32" cy="32" r="17" opacity=".55"/><circle cx="32" cy="32" r="8"/><path d="M32 32L50 14" stroke-linecap="round"/><circle cx="44" cy="40" r="2.5" fill="currentColor"/><circle cx="20" cy="22" r="2" fill="currentColor"/></svg>',
};

const SEV_LABEL = { info: "Info", warning: "Warning", serious: "Serious" };

// ------------------------------------------------------------------ top bar

function renderStatus() {
  const s = ui.status;
  const el = $("#exit-status");
  if (!s) { el.innerHTML = '<span class="dot"></span> Connecting…'; return; }
  if (s.tailscaleError || !s.self) {
    el.innerHTML = `<span class="dot bad"></span> Tailscale unreachable`;
    el.title = s.tailscaleError || "";
    return;
  }
  const running = s.backendState === "Running";
  const ip = (s.self.ips || [])[0] || "";
  el.title = s.self.dnsName || "";
  el.innerHTML = `<span class="dot ${running ? "good" : "warn"}"></span>
    <b>${esc(s.self.name)}</b><span class="mono muted">${esc(ip)}</span>
    <span class="muted">${running ? "exit node" : esc(s.backendState)}</span>`;
}

async function refreshStatus() {
  try { ui.status = await api("/api/status"); } catch { ui.status = null; }
  renderStatus();
}

// add-machine popover
function renderPeers() {
  const q = $("#peer-search").value.trim().toLowerCase();
  const list = ui.peers.filter((p) =>
    !q || [p.name, p.dnsName, p.os, p.user, ...(p.ips || [])].join(" ").toLowerCase().includes(q));
  list.sort((a, b) => (b.usingExit - a.usingExit) || (b.online - a.online) || a.name.localeCompare(b.name));
  ui.peerList = list;
  ui.peerFocus = Math.min(ui.peerFocus, Math.max(0, list.length - 1));
  const box = $("#peer-list");
  if (!list.length) {
    box.innerHTML = `<div class="empty-list">${ui.peers.length ? "No machine matches." : "No tailnet machines found. Is Tailscale running?"}</div>`;
    return;
  }
  box.innerHTML = list.map((p, i) => `
    <div class="peer ${i === ui.peerFocus ? "focused" : ""}" role="option" data-peer="${esc(p.id)}"
         aria-disabled="${p.added}" aria-selected="${i === ui.peerFocus}">
      <span class="dot ${p.online ? "good" : ""}" title="${p.online ? "Online" : "Offline"}"></span>
      <span class="peer-name">${esc(p.name)}</span>
      <span>${p.added ? '<span class="badge">Added</span>' : p.usingExit ? '<span class="badge accent"><span class="dot live"></span>Using MoT</span>' : ""}</span>
      <span class="peer-meta">${esc([p.os, p.user, (p.ips || [])[0]].filter(Boolean).join(" · "))}</span>
    </div>`).join("");
}

async function openPeers() {
  $("#add-popover").hidden = false;
  $("#add-btn").setAttribute("aria-expanded", "true");
  $("#peer-search").value = "";
  ui.peerFocus = 0;
  $("#peer-list").innerHTML = '<div class="empty-list">Loading…</div>';
  $("#peer-search").focus();
  try { ui.peers = await api("/api/peers") || []; } catch (e) { ui.peers = []; toast(e.message, "error"); }
  renderPeers();
}

function closePeers() {
  $("#add-popover").hidden = true;
  $("#add-btn").setAttribute("aria-expanded", "false");
}

async function addPeer(id) {
  const p = ui.peers.find((x) => x.id === id);
  if (!p || p.added) return;
  closePeers();
  const m = await act(() => api("/api/machines", { method: "POST", body: { id } }), `${p.name} added. Select MoT as its exit node to start capturing.`);
  if (m) {
    ui.current = m.id;
    localStorage.setItem("mot.current", m.id);
    await refreshMachines();
    renderMachine();
  }
}

// ------------------------------------------------------------------ tabs

function machineDot(m) {
  if (m.live) return '<span class="dot live" title="Traffic in the last 30 s"></span>';
  return `<span class="dot ${m.online ? "" : "bad"}" title="${m.online ? "Online, no recent traffic" : "Offline"}"></span>`;
}

function renderTabs() {
  const tabs = $("#tabs");
  tabs.hidden = ui.machines.length === 0;
  tabs.innerHTML = ui.machines.map((m) => `
    <button class="tab" role="tab" data-tab="${esc(m.id)}" aria-selected="${m.id === ui.current}">
      ${machineDot(m)}
      <span>${esc(m.name)}</span>
      <span class="count">${m.active ? fmtNum(m.active) : ""}</span>
      <span class="tab-close" data-remove="${esc(m.id)}" title="Stop monitoring ${esc(m.name)}" role="button" aria-label="Remove ${esc(m.name)}">${ICONS.close}</span>
    </button>`).join("");
}

async function refreshMachines() {
  try { ui.machines = await api("/api/machines"); } catch { return; }
  if (!ui.machines.some((m) => m.id === ui.current)) {
    ui.current = ui.machines[0]?.id || "";
  }
  renderTabs();
}

const currentMachine = () => ui.machines.find((m) => m.id === ui.current);

async function removeMachine(id) {
  const m = ui.machines.find((x) => x.id === id);
  if (!m) return;
  const ok = await confirmModal(`Stop monitoring ${m.name}?`,
    "Its captured connections and its machine rules are deleted. Global rules are kept. Its traffic keeps flowing through the exit node without inspection.", "Remove");
  if (!ok) return;
  await act(() => api(`/api/machines/${encodeURIComponent(id)}`, { method: "DELETE" }), `${m.name} removed`);
  await refreshMachines();
  renderMachine();
}

// ------------------------------------------------------------------ machine view

function renderEmpty() {
  $("#view").innerHTML = `
    <div class="empty-state">
      ${ICONS.radar}
      <h2>No machine monitored yet</h2>
      <p>MoT only inspects the machines you add. Everything else passes through the exit node untouched.</p>
      <div class="steps">
        <div class="step"><b>1</b><span>Click <strong>Add machine</strong> and pick a device from your tailnet.</span></div>
        <div class="step"><b>2</b><span>On that device, select <strong>${esc(ui.status?.self?.name || "this exit node")}</strong> as its Tailscale exit node.</span></div>
        <div class="step"><b>3</b><span>Watch its connections live, then block, allow or kill them.</span></div>
      </div>
    </div>`;
}

function renderMachine() {
  hideTooltip();
  const m = currentMachine();
  if (!m) { renderEmpty(); return; }
  const modes = [["observe", "Observe", "Record only, nothing is blocked"],
    ["blocklist", "Blocklist", "Allow everything except block rules"],
    ["allowlist", "Allowlist", "Block everything except allow rules"]];
  const subs = [["overview", "Overview"], ["connections", "Connections"], ["destinations", "Destinations"], ["rules", "Rules"]];
  $("#view").innerHTML = `
    <div class="machine-head">
      <div>
        <div class="machine-title">${machineDot(m)}<h1>${esc(m.name)}</h1><span id="mh-state"></span></div>
        <div class="machine-meta">
          ${m.dnsName ? `<span>${esc(m.dnsName)}</span>` : ""}
          <span class="mono">${esc((m.ips || []).join("  "))}</span>
          ${m.os ? `<span>${esc(m.os)}</span>` : ""}
          ${m.user ? `<span>${esc(m.user)}</span>` : ""}
        </div>
      </div>
      <div class="machine-controls">
        <div class="control-group">
          <span class="control-label">Mode</span>
          <div class="seg" role="group" aria-label="Filtering mode">
            ${modes.map(([v, l, t]) => `<button data-mode="${v}" title="${t}" aria-pressed="${m.mode === v}">${l}</button>`).join("")}
          </div>
        </div>
        <label class="switch" title="Drop UDP/443 so apps fall back to TLS over TCP, where hostnames are visible">
          <input type="checkbox" data-toggle="blockQuic" ${m.blockQuic ? "checked" : ""}> Block QUIC</label>
        <label class="switch" title="Block DNS over TLS/HTTPS so lookups stay visible">
          <input type="checkbox" data-toggle="blockEncDns" ${m.blockEncDns ? "checked" : ""}> Block encrypted DNS</label>
        <div class="menu-wrap">
          <button class="btn btn-icon" data-menu="machine" aria-label="More actions" title="More actions">${ICONS.more}</button>
          <div class="menu" id="machine-menu" hidden>
            <button data-export="csv">${ICONS.download} Export connections (CSV)</button>
            <button data-export="json">${ICONS.download} Export session (JSON)</button>
            <hr>
            <button data-clear>${ICONS.trash} Clear captured data</button>
            <button class="danger" data-remove="${esc(m.id)}">${ICONS.close} Stop monitoring</button>
          </div>
        </div>
      </div>
    </div>
    <div id="mode-banner"></div>
    <div class="subnav" role="tablist">
      ${subs.map(([v, l]) => `<button role="tab" data-sub="${v}" aria-selected="${ui.sub === v}">${l}<span class="count" id="count-${v}"></span></button>`).join("")}
    </div>
    <div id="sub"></div>`;
  renderModeBanner();
  renderSubShell();
  refreshSub();
}

function renderModeBanner() {
  const m = currentMachine();
  const el = $("#mode-banner");
  if (!m || !el) return;
  const allows = ui.rules.filter((r) => r.action === "allow" && (r.scope === m.id || r.scope === "global")).length;
  let msg = "";
  if (m.mode === "allowlist") {
    msg = allows === 0
      ? "Allowlist mode with no allow rule: every new connection from this machine is blocked."
      : `Allowlist mode: only destinations matching the ${allows} allow rule${allows > 1 ? "s" : ""} are reachable.`;
  } else if (!m.live && m.flows === 0) {
    msg = `No traffic captured yet. Select ${ui.status?.self?.name || "MoT"} as the exit node on ${m.name}.`;
  }
  el.innerHTML = msg ? `<div class="banner ${m.mode === "allowlist" ? "warn" : ""}">${ICONS.alert}<span>${esc(msg)}</span></div>` : "";
}

// ------------------------------------------------------------------ sub views

function renderSubShell() {
  const el = $("#sub");
  if (!el) return;
  switch (ui.sub) {
    case "overview":
      el.innerHTML = `
        <div class="grid grid-kpi" id="kpis"></div>
        <div class="grid grid-2">
          ${card("traffic", "Traffic", "Throughput per interval", `<div class="legend"><span><i class="key-line bg-series-1"></i>Download</span><span><i class="key-line bg-series-2"></i>Upload</span></div>`)}
          ${card("conns", "New connections", "Per interval", `<div class="legend"><span><i class="key-box bg-series-1"></i>Allowed</span><span><i class="key-box bg-critical"></i>Blocked</span></div>`)}
        </div>
        <div class="grid grid-2">
          ${card("domains", "Top domains", "By connections")}
          ${card("services", "Protocols & services", "By connections")}
        </div>
        <div class="card"><div class="card-head"><span class="card-title">Findings</span><span class="card-sub">Patterns worth a closer look</span></div>
          <div class="findings" id="findings"></div></div>`;
      break;
    case "connections":
      el.innerHTML = `
        <div class="toolbar">
          <input class="input search" id="flow-q" type="search" placeholder="Filter by host, IP, port, service…" value="${esc(ui.flowQuery)}" aria-label="Filter connections">
          <div class="seg" role="group" aria-label="State filter">
            ${[["all", "All"], ["active", "Active"], ["blocked", "Blocked"]].map(([v, l]) => `<button data-fstate="${v}" aria-pressed="${ui.flowState === v}">${l}</button>`).join("")}
          </div>
          <span class="spacer"></span>
          <button class="btn" id="pause-btn">${ui.paused ? ICONS.play + " Resume" : ICONS.pause + " Pause"}</button>
        </div>
        <div class="table-wrap" id="flows"></div>`;
      break;
    case "destinations":
      el.innerHTML = `
        <div class="toolbar">
          <input class="input search" id="dest-q" type="search" placeholder="Filter destinations…" value="${esc(ui.destQuery)}" aria-label="Filter destinations">
          <span class="spacer"></span>
          <span class="muted">Every host or IP this machine talked to, aggregated.</span>
        </div>
        <div class="table-wrap" id="dests"></div>`;
      break;
    case "rules":
      el.innerHTML = rulesShell();
      break;
  }
}

function card(id, title, sub, extra = "") {
  return `<div class="card" id="card-${id}">
    <div class="card-head"><span class="card-title">${title}</span><span class="card-sub">${sub}</span>
      <span class="spacer"></span>${extra}
      <button class="btn btn-ghost btn-sm" data-tableview="${id}" aria-pressed="${!!ui.tableView[id]}" title="Show the data as a table">${ui.tableView[id] ? "Chart" : "Table"}</button>
    </div>
    <div class="card-body"><div class="chart" id="chart-${id}"></div></div></div>`;
}

async function refreshSub() {
  const m = currentMachine();
  if (!m) return;
  const id = encodeURIComponent(m.id);
  try {
    if (ui.sub === "overview") {
      ui.stats = await api(`/api/machines/${id}/stats`);
      renderOverview();
    } else if (ui.sub === "connections") {
      if (ui.paused) return;
      const q = new URLSearchParams({ state: ui.flowState, q: ui.flowQuery, limit: "500" });
      renderFlows(await api(`/api/machines/${id}/flows?${q}`));
    } else if (ui.sub === "destinations") {
      renderDests(await api(`/api/machines/${id}/destinations`));
    }
    const counts = $("#count-connections");
    if (counts) counts.textContent = m.flows ? fmtNum(m.flows) : "";
  } catch (e) {
    console.warn(e);
  }
}

// overview -----------------------------------------------------------

function renderOverview() {
  const s = ui.stats;
  if (!s || !$("#kpis")) return;
  const k = s.kpis;
  const tiles = [
    ["Connections", fmtNum(k.connections), `${fmtNum(k.active)} active now`],
    ["Domains", fmtNum(k.domains), `${fmtNum(k.ips)} distinct IPs`],
    ["Downloaded", fmtBytes(k.bytesIn), "Received by the machine"],
    ["Uploaded", fmtBytes(k.bytesOut), "Sent by the machine"],
    ["Blocked", fmtNum(k.blocked), k.connections ? `${((k.blocked / k.connections) * 100).toFixed(1)}% of attempts` : "No attempts yet"],
    ["DNS lookups", fmtNum(k.dnsQueries), k.dnsQueries ? `${fmtNum(k.dnsFailed)} failed` : "Plain DNS seen on the wire"],
  ];
  $("#kpis").innerHTML = tiles.map(([l, v, f]) => `<div class="card tile"><div class="tile-label">${l}</div><div class="tile-value">${v}</div><div class="tile-foot">${f}</div></div>`).join("");
  $("#mh-state").innerHTML = k.lastActivity ? `<span class="badge">last activity ${relTime(k.lastActivity)}</span>` : "";

  const tl = s.timeline;
  drawCard("traffic", () => lineChart($("#chart-traffic"), tl.points, tl.step), () => trafficTable(tl));
  drawCard("conns", () => columnChart($("#chart-conns"), tl.points, tl.step), () => connsTable(tl));
  drawCard("domains", () => barList($("#chart-domains"), s.topDomains, { empty: "No destinations yet", onClick: (name) => filterTo(name) }), () => rankTable(s.topDomains, "Domain"));
  drawCard("services", () => barList($("#chart-services"), s.services, { empty: "No traffic yet" }), () => rankTable(s.services, "Service"));
  renderFindings(s.findings);
}

function drawCard(id, chart, table) {
  const el = $(`#chart-${id}`);
  if (!el) return;
  if (ui.tableView[id]) el.innerHTML = table();
  else chart();
}

function filterTo(q) {
  ui.flowQuery = q;
  setSub("connections");
}

function trafficTable(tl) {
  const rows = tl.points.filter((p) => p.in || p.out).slice(-60).reverse();
  if (!rows.length) return '<div class="chart-empty">No traffic yet</div>';
  return `<table class="data"><thead><tr><th>Interval start</th><th class="num">Download</th><th class="num">Upload</th></tr></thead><tbody>
    ${rows.map((p) => `<tr><td class="mono">${fmtTime(p.t * 1000)}</td><td class="num">${fmtBytes(p.in)}</td><td class="num">${fmtBytes(p.out)}</td></tr>`).join("")}</tbody></table>`;
}

function connsTable(tl) {
  const rows = tl.points.filter((p) => p.conns).slice(-60).reverse();
  if (!rows.length) return '<div class="chart-empty">No connections yet</div>';
  return `<table class="data"><thead><tr><th>Interval start</th><th class="num">Allowed</th><th class="num">Blocked</th></tr></thead><tbody>
    ${rows.map((p) => `<tr><td class="mono">${fmtTime(p.t * 1000)}</td><td class="num">${fmtNum(p.conns - p.blocked)}</td><td class="num">${fmtNum(p.blocked)}</td></tr>`).join("")}</tbody></table>`;
}

function rankTable(items, label) {
  if (!items?.length) return '<div class="chart-empty">No data yet</div>';
  return `<table class="data"><thead><tr><th>${label}</th><th class="num">Connections</th><th class="num">Blocked</th><th class="num">Data</th></tr></thead><tbody>
    ${items.map((r) => `<tr><td>${esc(r.name)}</td><td class="num">${fmtNum(r.conns)}</td><td class="num">${fmtNum(r.blocked)}</td><td class="num">${fmtBytes(r.bytes)}</td></tr>`).join("")}</tbody></table>`;
}

function renderFindings(list) {
  const el = $("#findings");
  if (!el) return;
  if (!list?.length) {
    el.innerHTML = '<div class="no-findings">Nothing notable yet. Findings appear as traffic is captured.</div>';
    return;
  }
  const m = currentMachine();
  el.innerHTML = list.map((f) => {
    let action = "";
    if (f.action === "blockQuic" && !m?.blockQuic) action = '<button class="btn btn-sm" data-finding-toggle="blockQuic">Block QUIC</button>';
    if (f.action === "blockEncDns" && !m?.blockEncDns) action = '<button class="btn btn-sm" data-finding-toggle="blockEncDns">Block encrypted DNS</button>';
    return `<div class="finding">
      ${ICONS[f.severity] || ICONS.info}
      <div class="finding-title">${esc(f.title)}<span class="finding-sev">${SEV_LABEL[f.severity] || f.severity}</span></div>
      <div class="finding-side"><span class="finding-count">${fmtNum(f.count)}</span>${action}</div>
      <div class="finding-detail">${esc(f.detail)}</div>
      ${f.examples?.length ? `<div class="finding-examples">${f.examples.map((x) => `<code>${esc(x)}</code>`).join("")}</div>` : ""}
    </div>`;
  }).join("");
}

// connections --------------------------------------------------------

const STATE_LABEL = {
  pending: ["dot warn", "Inspecting"], active: ["dot good", "Active"], closed: ["dot", "Closed"],
  blocked: ["dot bad", "Blocked"], killed: ["dot bad", "Killed"],
};

function stateCell(f) {
  const [cls, label] = STATE_LABEL[f.state] || ["dot", f.state];
  return `<span class="state"><span class="${cls}"></span>${label}</span>`;
}

function destCell(host, source, ip, ech) {
  const tag = source ? `<span class="src-tag" title="Hostname source">${esc(source === "dns-query" ? "query" : source)}</span>` : "";
  const echTag = ech ? '<span class="src-tag" title="Encrypted Client Hello: real hostname hidden">ECH</span>' : "";
  return `<div class="dest"><span class="dest-host">${host ? esc(host) : '<span class="muted">no hostname</span>'}${tag}${echTag}</span>${ip ? `<span class="dest-ip">${esc(ip)}</span>` : ""}</div>`;
}

let flowCache = new Map();

function renderFlows(data) {
  const el = $("#flows");
  if (!el) return;
  flowCache = new Map(data.flows.map((f) => [String(f.id), f]));
  $("#count-connections").textContent = data.total ? fmtNum(data.total) : "";
  if (!data.flows.length) {
    el.innerHTML = `<div class="empty-table">${ui.flowQuery || ui.flowState !== "all" ? "No connection matches the filter." : "No connections captured yet."}</div>`;
    return;
  }
  const now = Date.now();
  el.innerHTML = `<table class="data">
    <thead><tr><th>Started</th><th>State</th><th>Destination</th><th>Port</th><th>Service</th><th class="num">Down</th><th class="num">Up</th><th class="num">Duration</th><th></th></tr></thead>
    <tbody>${data.flows.map((f) => {
      const end = f.end ? Date.parse(f.end) : now;
      const live = f.state === "active" || f.state === "pending";
      const rowCls = f.state === "blocked" || f.state === "killed" ? "row-blocked" : f.state === "closed" ? "row-closed" : "";
      return `<tr class="${rowCls}">
        <td class="mono">${fmtTime(f.start)}</td>
        <td>${stateCell(f)}${f.reason && !live ? `<div class="reason">${esc(f.reason)}${f.attempts > 1 ? ` · ${f.attempts} attempts` : ""}</div>` : ""}</td>
        <td>${destCell(f.host, f.hostSource, f.dstIp, f.ech)}</td>
        <td class="mono">${f.dstPort || ""}<span class="muted">/${esc(f.proto)}</span></td>
        <td>${esc(f.service || "")}</td>
        <td class="num">${fmtBytes(f.bytesIn)}</td>
        <td class="num">${fmtBytes(f.bytesOut)}</td>
        <td class="num">${fmtDur(end - Date.parse(f.start))}</td>
        <td><div class="row-actions">
          ${live ? `<button class="btn btn-ghost btn-icon btn-sm" data-kill="${f.id}" title="Kill this connection" aria-label="Kill">${ICONS.kill}</button>` : ""}
          <button class="btn btn-ghost btn-icon btn-sm" data-rowmenu="${f.id}" title="Block or allow…" aria-label="Rule actions">${ICONS.more}</button>
        </div></td></tr>`;
    }).join("")}</tbody></table>
    ${data.total > data.flows.length ? `<div class="table-foot">Showing the ${fmtNum(data.flows.length)} most recent of ${fmtNum(data.total)} connections. Narrow the filter or export the session for everything.</div>` : ""}`;
}

// destinations -------------------------------------------------------

let destCache = new Map();

function renderDests(list) {
  const el = $("#dests");
  if (!el) return;
  $("#count-destinations").textContent = list.length ? fmtNum(list.length) : "";
  const q = ui.destQuery.toLowerCase();
  const rows = q ? list.filter((d) => [d.host, d.domain, ...(d.ips || []), ...(d.ports || [])].join(" ").toLowerCase().includes(q)) : list;
  destCache = new Map(rows.map((d, i) => [String(i), d]));
  if (!rows.length) {
    el.innerHTML = `<div class="empty-table">${q ? "No destination matches the filter." : "No destinations yet."}</div>`;
    return;
  }
  el.innerHTML = `<table class="data">
    <thead><tr><th>Destination</th><th>Ports</th><th class="num">Connections</th><th class="num">Active</th><th class="num">Blocked</th><th class="num">Down</th><th class="num">Up</th><th>Last seen</th><th></th></tr></thead>
    <tbody>${rows.map((d, i) => `<tr class="${d.blocked === d.conns ? "row-blocked" : ""}">
      <td>${destCell(d.named ? d.host : "", d.source, (d.ips || []).join(", "))}</td>
      <td class="mono">${esc((d.ports || []).join(" "))}</td>
      <td class="num">${fmtNum(d.conns)}</td>
      <td class="num">${d.active ? fmtNum(d.active) : '<span class="muted">0</span>'}</td>
      <td class="num">${d.blocked ? fmtNum(d.blocked) : '<span class="muted">0</span>'}</td>
      <td class="num">${fmtBytes(d.bytesIn)}</td>
      <td class="num">${fmtBytes(d.bytesOut)}</td>
      <td class="muted">${relTime(d.lastSeen)}</td>
      <td><div class="row-actions"><button class="btn btn-ghost btn-icon btn-sm" data-destmenu="${i}" title="Block or allow…" aria-label="Rule actions">${ICONS.more}</button></div></td>
    </tr>`).join("")}</tbody></table>`;
}

// row action menu (shared floating menu) ------------------------------

function ruleChoices(host, ip) {
  const out = [];
  if (host) {
    const dom = registrable(host);
    out.push(["block", "domain", host, `Block host ${host}`]);
    if (dom && dom !== host) out.push(["block", "domain", dom, `Block domain ${dom} and subdomains`]);
  }
  if (ip) out.push(["block", "ip", ip, `Block IP ${ip}`]);
  if (host) out.push(["allow", "domain", registrable(host) || host, `Allow ${registrable(host) || host}`]);
  if (ip) out.push(["allow", "ip", ip, `Allow IP ${ip}`]);
  return out;
}

function openRowMenu(anchor, host, ip) {
  closeMenus();
  const m = document.createElement("div");
  m.className = "menu";
  m.id = "row-menu";
  const choices = ruleChoices(host, ip);
  m.innerHTML = choices.map((c, i) => `<button data-rule-choice="${i}">${c[0] === "block" ? ICONS.block : ICONS.allow} ${esc(c[3])}</button>`).join("")
    + `<hr><div class="menu-note">Applies to this machine only. Global rules live in the Rules tab.</div>`;
  document.body.append(m);
  const r = anchor.getBoundingClientRect();
  m.style.position = "fixed";
  m.style.top = `${Math.min(r.bottom + 4, window.innerHeight - m.offsetHeight - 8)}px`;
  m.style.left = `${Math.max(8, r.right - m.offsetWidth)}px`;
  m.onclick = async (e) => {
    const b = e.target.closest("[data-rule-choice]");
    if (!b) return;
    const c = choices[Number(b.dataset.ruleChoice)];
    closeMenus();
    if (c) await addRule({ scope: ui.current, action: c[0], type: c[1], value: c[2] });
  };
}

function closeMenus() {
  $("#row-menu")?.remove();
  $$(".menu").forEach((m) => { if (m.id !== "row-menu") m.hidden = true; });
}

async function addRule(rule) {
  const r = await act(() => api("/api/rules", { method: "POST", body: rule }),
    (res) => res.added.length ? `Rule added: ${rule.action} ${rule.value}${res.killed ? ` · ${res.killed} live connection(s) cut` : ""}` : "Rule already exists");
  if (r) { await loadRules(); refreshSub(); }
}

// rules --------------------------------------------------------------

function rulesShell() {
  const m = currentMachine();
  return `
    <div class="card"><div class="card-head"><span class="card-title">Add a rule</span>
      <span class="card-sub">Rules are enforced in Blocklist and Allowlist modes. A machine rule overrides a global one; within a scope, block beats allow.</span></div>
      <div class="card-body">
        <form id="rule-form" class="rule-form" autocomplete="off">
          <select class="input" name="action" aria-label="Action"><option value="block">Block</option><option value="allow">Allow</option></select>
          <select class="input" name="type" aria-label="Type"><option value="domain">Domain</option><option value="ip">IP</option><option value="cidr">CIDR</option><option value="port">Port</option></select>
          <input class="input mono" name="value" placeholder="example.com" required aria-label="Value">
          <select class="input" name="scope" aria-label="Scope"><option value="${esc(m.id)}">This machine</option><option value="global">All machines</option></select>
          <input class="input" name="note" placeholder="Note (optional)" aria-label="Note">
          <button class="btn btn-primary" type="submit">Add rule</button>
        </form>
        <p class="help" id="rule-help">Domain rules match the domain and all its subdomains, using the TLS SNI, HTTP Host or DNS answers.</p>
        <details class="import"><summary>Bulk import (one entry per line, hosts-file format accepted)</summary>
          <div class="import-grid">
            <textarea class="input" id="import-text" rows="7" placeholder="# comments are ignored&#10;doubleclick.net&#10;0.0.0.0 telemetry.example.com"></textarea>
            <div class="stack">
              <select class="input" id="import-action"><option value="block">Block</option><option value="allow">Allow</option></select>
              <select class="input" id="import-type"><option value="domain">Domain</option><option value="ip">IP</option><option value="cidr">CIDR</option><option value="port">Port</option></select>
              <select class="input" id="import-scope"><option value="${esc(m.id)}">This machine</option><option value="global">All machines</option></select>
              <button class="btn" id="import-btn">Import</button>
            </div>
          </div>
        </details>
      </div></div>
    <div class="rule-section-title"><h3>This machine</h3><span class="muted">${esc(m.name)}</span><span class="spacer"></span></div>
    <div class="toolbar"><button class="btn" id="allow-observed">${ICONS.allow} Allow everything observed so far</button>
      <span class="muted">Creates allow rules from the captured destinations. Do this before switching to Allowlist mode.</span></div>
    <div class="table-wrap" id="rules-machine"></div>
    <div class="rule-section-title"><h3>All machines</h3><span class="muted">Global rules</span></div>
    <div class="table-wrap" id="rules-global"></div>`;
}

const RULE_HELP = {
  domain: "Domain rules match the domain and all its subdomains, using the TLS SNI, HTTP Host or DNS answers.",
  ip: "A single IPv4 or IPv6 destination address.",
  cidr: "A destination network, e.g. 203.0.113.0/24.",
  port: "A destination port or range, optionally with a protocol: 853, 6881-6889/tcp, 443/udp.",
};
const RULE_PLACEHOLDER = { domain: "example.com", ip: "203.0.113.7", cidr: "203.0.113.0/24", port: "443/udp" };

async function loadRules() {
  try { ui.rules = await api("/api/rules") || []; } catch { ui.rules = []; }
  const m = currentMachine();
  const n = ui.rules.filter((r) => r.scope === m?.id).length;
  const c = $("#count-rules");
  if (c) c.textContent = n ? fmtNum(n) : "";
  renderModeBanner();
  if (ui.sub === "rules") renderRules();
}

function renderRules() {
  const m = currentMachine();
  if (!m || !$("#rules-machine")) return;
  const table = (list, empty) => list.length ? `<table class="data">
    <thead><tr><th>Action</th><th>Type</th><th>Value</th><th>Note</th><th class="num">Hits</th><th>Created</th><th></th></tr></thead>
    <tbody>${list.map((r) => `<tr>
      <td><span class="action-${r.action}">${r.action === "block" ? "Block" : "Allow"}</span></td>
      <td>${esc(r.type)}</td><td class="mono">${esc(r.value)}</td><td class="secondary">${esc(r.note || "")}</td>
      <td class="num">${fmtNum(r.hits)}</td><td class="muted">${relTime(r.createdAt)}</td>
      <td><div class="row-actions"><button class="btn btn-ghost btn-icon btn-sm" data-delrule="${esc(r.id)}" title="Delete rule" aria-label="Delete rule">${ICONS.trash}</button></div></td>
    </tr>`).join("")}</tbody></table>` : `<div class="empty-table">${empty}</div>`;
  $("#rules-machine").innerHTML = table(ui.rules.filter((r) => r.scope === m.id), "No rule for this machine.");
  $("#rules-global").innerHTML = table(ui.rules.filter((r) => r.scope === "global"), "No global rule.");
}

function parseImport(text, type) {
  const out = [];
  for (let line of text.split(/\r?\n/)) {
    line = line.replace(/#.*/, "").trim();
    if (!line) continue;
    const parts = line.split(/\s+/);
    let v = parts[parts.length - 1];
    if (type === "domain" && ["localhost", "0.0.0.0", "127.0.0.1", "::1", "::"].includes(v)) continue;
    out.push(v);
  }
  return [...new Set(out)];
}

// ------------------------------------------------------------------ navigation & events

function setSub(sub) {
  ui.sub = sub;
  localStorage.setItem("mot.sub", sub);
  $$("[data-sub]").forEach((b) => b.setAttribute("aria-selected", String(b.dataset.sub === sub)));
  hideTooltip();
  renderSubShell();
  if (sub === "rules") renderRules();
  refreshSub();
}

async function patchMachine(patch) {
  const m = currentMachine();
  const r = await act(() => api(`/api/machines/${encodeURIComponent(m.id)}`, { method: "PATCH", body: patch }),
    (res) => res.killed ? `Saved · ${res.killed} live connection(s) cut` : "Saved");
  await refreshMachines();
  if (r) renderMachine();
}

document.addEventListener("click", async (e) => {
  const t = e.target;
  if (!t.closest(".menu") && !t.closest("[data-menu]") && !t.closest("[data-rowmenu]") && !t.closest("[data-destmenu]")) closeMenus();
  if (!t.closest(".add-machine")) closePeers();

  let b;
  if ((b = t.closest("[data-remove]"))) { e.stopPropagation(); closeMenus(); return removeMachine(b.dataset.remove); }
  if ((b = t.closest("[data-tab]"))) {
    ui.current = b.dataset.tab;
    localStorage.setItem("mot.current", ui.current);
    renderTabs();
    await loadRules();
    return renderMachine();
  }
  if ((b = t.closest("[data-peer]"))) return addPeer(b.dataset.peer);
  if ((b = t.closest("[data-sub]"))) return setSub(b.dataset.sub);
  if ((b = t.closest("[data-mode]"))) {
    if (b.dataset.mode === currentMachine()?.mode) return;
    if (b.dataset.mode === "allowlist") {
      const allows = ui.rules.filter((r) => r.action === "allow" && (r.scope === ui.current || r.scope === "global")).length;
      const ok = await confirmModal("Switch to Allowlist mode?",
        allows ? `Only destinations matching the ${allows} allow rule(s) stay reachable. Live connections to anything else are cut.`
          : "There is no allow rule yet: every connection from this machine will be blocked. Tip: use \"Allow everything observed so far\" in the Rules tab first.", "Switch");
      if (!ok) return;
    }
    return patchMachine({ mode: b.dataset.mode });
  }
  if ((b = t.closest("[data-finding-toggle]"))) return patchMachine({ [b.dataset.findingToggle]: true });
  if ((b = t.closest("[data-menu]"))) { const menu = $("#machine-menu"); menu.hidden = !menu.hidden; return; }
  if ((b = t.closest("[data-export]"))) {
    closeMenus();
    const a = document.createElement("a");
    a.href = `/api/machines/${encodeURIComponent(ui.current)}/export?format=${b.dataset.export}`;
    a.download = "";
    a.click();
    return;
  }
  if ((b = t.closest("[data-clear]"))) {
    closeMenus();
    if (await confirmModal("Clear captured data?", "All captured connections and statistics for this machine are deleted. Rules and settings are kept.", "Clear")) {
      await act(() => api(`/api/machines/${encodeURIComponent(ui.current)}/clear`, { method: "POST" }), "Data cleared");
      refreshSub();
    }
    return;
  }
  if ((b = t.closest("[data-tableview]"))) {
    const id = b.dataset.tableview;
    ui.tableView[id] = !ui.tableView[id];
    b.textContent = ui.tableView[id] ? "Chart" : "Table";
    b.setAttribute("aria-pressed", String(ui.tableView[id]));
    return renderOverview();
  }
  if ((b = t.closest("[data-fstate]"))) {
    ui.flowState = b.dataset.fstate;
    $$("[data-fstate]").forEach((x) => x.setAttribute("aria-pressed", String(x === b)));
    return refreshSub();
  }
  if ((b = t.closest("#pause-btn"))) {
    ui.paused = !ui.paused;
    b.innerHTML = ui.paused ? ICONS.play + " Resume" : ICONS.pause + " Pause";
    if (!ui.paused) refreshSub();
    return;
  }
  if ((b = t.closest("[data-kill]"))) {
    await act(() => api(`/api/flows/${b.dataset.kill}/kill`, { method: "POST" }), "Connection killed");
    return refreshSub();
  }
  if ((b = t.closest("[data-rowmenu]"))) {
    const f = flowCache.get(b.dataset.rowmenu);
    if (f) openRowMenu(b, f.host, f.dstIp);
    return;
  }
  if ((b = t.closest("[data-destmenu]"))) {
    const d = destCache.get(b.dataset.destmenu);
    if (d) openRowMenu(b, d.named ? d.host : "", d.named ? "" : d.host);
    return;
  }
  if ((b = t.closest("[data-delrule]"))) {
    await act(() => api(`/api/rules/${b.dataset.delrule}`, { method: "DELETE" }), "Rule deleted");
    return loadRules();
  }
  if ((b = t.closest("#allow-observed"))) {
    const r = await act(() => api(`/api/machines/${encodeURIComponent(ui.current)}/allowlist-from-observed`, { method: "POST" }),
      (res) => `${res.added} allow rule(s) created`);
    if (r) loadRules();
    return;
  }
  if ((b = t.closest("#import-btn"))) {
    const type = $("#import-type").value;
    const values = parseImport($("#import-text").value, type);
    if (!values.length) return toast("Nothing to import", "error");
    const rules = values.map((value) => ({ scope: $("#import-scope").value, action: $("#import-action").value, type, value, note: "imported" }));
    const r = await act(() => api("/api/rules", { method: "POST", body: { rules } }), (res) => `${res.added.length} rule(s) imported`);
    if (r) { $("#import-text").value = ""; loadRules(); }
  }
});

document.addEventListener("change", (e) => {
  const t = e.target;
  if (t.matches("[data-toggle]")) patchMachine({ [t.dataset.toggle]: t.checked });
  if (t.matches('#rule-form [name="type"]')) {
    $("#rule-help").textContent = RULE_HELP[t.value];
    $('#rule-form [name="value"]').placeholder = RULE_PLACEHOLDER[t.value];
  }
});

let inputTimer;
document.addEventListener("input", (e) => {
  const t = e.target;
  if (t.id === "peer-search") { ui.peerFocus = 0; renderPeers(); }
  if (t.id === "flow-q" || t.id === "dest-q") {
    clearTimeout(inputTimer);
    inputTimer = setTimeout(() => {
      if (t.id === "flow-q") ui.flowQuery = t.value; else ui.destQuery = t.value;
      refreshSub();
    }, 200);
  }
});

document.addEventListener("submit", async (e) => {
  if (e.target.id !== "rule-form") return;
  e.preventDefault();
  const fd = new FormData(e.target);
  const rule = Object.fromEntries(fd.entries());
  const r = await act(() => api("/api/rules", { method: "POST", body: rule }),
    (res) => res.added.length ? `Rule added${res.killed ? ` · ${res.killed} live connection(s) cut` : ""}` : "Rule already exists");
  if (r) { e.target.value.value = ""; e.target.note.value = ""; loadRules(); }
});

$("#add-btn").addEventListener("click", (e) => {
  e.stopPropagation();
  if ($("#add-popover").hidden) openPeers(); else closePeers();
});

$("#peer-search").addEventListener("keydown", (e) => {
  const list = ui.peerList || [];
  if (e.key === "ArrowDown") { ui.peerFocus = Math.min(ui.peerFocus + 1, list.length - 1); renderPeers(); e.preventDefault(); }
  else if (e.key === "ArrowUp") { ui.peerFocus = Math.max(ui.peerFocus - 1, 0); renderPeers(); e.preventDefault(); }
  else if (e.key === "Enter") { const p = list[ui.peerFocus]; if (p) addPeer(p.id); e.preventDefault(); }
  else if (e.key === "Escape") { closePeers(); $("#add-btn").focus(); }
});

document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenus(); });

// theme
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem("mot.theme", t);
}
applyTheme(localStorage.getItem("mot.theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
$("#theme-btn").addEventListener("click", () => {
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  if (ui.sub === "overview") renderOverview();
});

// redraw charts on resize
let resizeTimer;
new ResizeObserver(() => {
  clearTimeout(resizeTimer);
  resizeTimer = setTimeout(() => { if (ui.sub === "overview") renderOverview(); }, 120);
}).observe($("#view"));

// ------------------------------------------------------------------ polling

async function tick() {
  if (document.hidden) return;
  const before = currentMachine();
  await refreshMachines();
  const now = currentMachine();
  if (!now) { if (before || !$("#view").children.length || !$(".empty-state")) renderEmpty(); return; }
  if (!before || before.id !== now.id) { await loadRules(); renderMachine(); return; }
  // Refresh header state cheaply (live dot) without rebuilding controls.
  const dot = $(".machine-title .dot");
  if (dot) dot.outerHTML = machineDot(now);
  renderModeBanner();
  if (ui.sub !== "rules") refreshSub();
}

async function init() {
  await refreshStatus();
  await refreshMachines();
  await loadRules();
  renderMachine();
  setInterval(tick, 2000);
  setInterval(refreshStatus, 10000);
  setInterval(() => { if (ui.sub === "rules" && !document.hidden) loadRules(); }, 10000);
}

init();
