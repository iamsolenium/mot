// Hand-built SVG charts. Mark specs: 2px lines, 10% area washes, columns
// <= 24px with a 4px rounded data end and a square baseline, 2px surface gap
// between stacked segments, >= 8px markers with a 2px surface ring,
// hairline solid gridlines, one y-axis. Every chart has a hover layer.
import { esc, fmtBytes, fmtRate, fmtNum, fmtClock, fmtTime } from "./format.js";

const NS = "http://www.w3.org/2000/svg";
const tip = () => document.getElementById("tooltip");

export function hideTooltip() {
  const t = tip();
  if (t) t.hidden = true;
}

function showTooltip(html, x, y) {
  const t = tip();
  t.innerHTML = html;
  t.hidden = false;
  const w = t.offsetWidth, h = t.offsetHeight;
  let left = x + 14, top = y + 14;
  if (left + w > window.innerWidth - 8) left = x - w - 14;
  if (top + h > window.innerHeight - 8) top = y - h - 14;
  t.style.left = `${Math.max(8, left)}px`;
  t.style.top = `${Math.max(8, top)}px`;
}

const row = (key, label, value) => `<div class="tt-row"><span class="tt-key">${key}${label}</span><b>${value}</b></div>`;
const keyLine = (cls) => `<i class="key-line ${cls}"></i>`;
const keyBox = (cls) => `<i class="key-box ${cls}"></i>`;

// "nice" axis maximum and ticks.
function niceTicks(max, count = 4) {
  if (!(max > 0)) return { max: 1, ticks: [0, 1] };
  const raw = max / count;
  const mag = 10 ** Math.floor(Math.log10(raw));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * mag).find((s) => s >= raw);
  const top = Math.ceil(max / step) * step;
  const ticks = [];
  for (let v = 0; v <= top + step / 2; v += step) ticks.push(v);
  return { max: top, ticks };
}

function timeTicks(t0, t1, width) {
  const n = Math.max(2, Math.min(6, Math.floor(width / 110)));
  const span = t1 - t0;
  const steps = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600].map((s) => s * 1000);
  const step = steps.find((s) => span / s <= n) || steps[steps.length - 1];
  const out = [];
  for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) out.push(t);
  return out;
}

function svgEl(w, h) {
  const svg = document.createElementNS(NS, "svg");
  svg.setAttribute("viewBox", `0 0 ${w} ${h}`);
  svg.setAttribute("height", h);
  svg.setAttribute("role", "img");
  return svg;
}

function frame(el, { yTicks, fmtY, t0, t1, w, h, pad }) {
  const ih = h - pad.t - pad.b, iw = w - pad.l - pad.r;
  const y = (v) => pad.t + ih - (v / yTicks.max) * ih;
  let s = "";
  for (const v of yTicks.ticks) {
    const yy = Math.round(y(v)) + 0.5;
    s += v === 0 ? "" : `<line class="gridline" x1="${pad.l}" x2="${w - pad.r}" y1="${yy}" y2="${yy}"/>`;
    s += `<text class="tick" x="${pad.l - 8}" y="${yy + 4}" text-anchor="end">${esc(fmtY(v))}</text>`;
  }
  const x = (t) => pad.l + ((t - t0) / (t1 - t0 || 1)) * iw;
  for (const t of timeTicks(t0, t1, iw)) {
    s += `<text class="tick" x="${x(t)}" y="${h - 6}" text-anchor="middle">${esc(fmtClock(t))}</text>`;
  }
  s += `<line class="baseline" x1="${pad.l}" x2="${w - pad.r}" y1="${pad.t + ih + 0.5}" y2="${pad.t + ih + 0.5}"/>`;
  return { grid: s, x, y, iw, ih };
}

// Traffic: download and upload rates over time (same unit, one axis).
export function lineChart(el, points, step) {
  const w = Math.max(320, el.clientWidth), h = 210;
  const pad = { t: 10, r: 14, b: 24, l: 64 };
  const pts = points.map((p) => ({ t: p.t * 1000, down: p.in / step, up: p.out / step, inB: p.in, outB: p.out }));
  const maxV = Math.max(0, ...pts.map((p) => Math.max(p.down, p.up)));
  if (!pts.length) { el.innerHTML = '<div class="chart-empty">No traffic yet</div>'; return; }
  const t0 = pts[0].t, t1 = pts[pts.length - 1].t + step * 1000;
  const yTicks = niceTicks(maxV);
  const f = frame(el, { yTicks, fmtY: (v) => fmtRate(v), t0, t1, w, h, pad });
  const cx = (p) => f.x(p.t + (step * 1000) / 2);
  const line = (k) => pts.map((p, i) => `${i ? "L" : "M"}${cx(p).toFixed(1)},${f.y(p[k]).toFixed(1)}`).join("");
  const area = (k) => `${line(k)}L${cx(pts[pts.length - 1]).toFixed(1)},${f.y(0)}L${cx(pts[0]).toFixed(1)},${f.y(0)}Z`;

  const svg = svgEl(w, h);
  svg.setAttribute("aria-label", "Download and upload throughput over time");
  svg.innerHTML = `${f.grid}
    <path class="s1-area" d="${area("down")}"/><path class="s2-area" d="${area("up")}"/>
    <path class="s1-line" d="${line("down")}"/><path class="s2-line" d="${line("up")}"/>
    <g class="hover" visibility="hidden">
      <line class="crosshair" y1="${pad.t}" y2="${pad.t + f.ih}"/>
      <circle class="marker s1" r="4"/><circle class="marker s2" r="4"/>
    </g>
    <rect class="hit" x="${pad.l}" y="${pad.t}" width="${f.iw}" height="${f.ih}"/>`;
  el.replaceChildren(svg);

  const g = svg.querySelector(".hover"), [c1, c2] = g.querySelectorAll("circle"), ch = g.querySelector("line");
  const hit = svg.querySelector(".hit");
  hit.addEventListener("mousemove", (e) => {
    const r = svg.getBoundingClientRect();
    const mx = ((e.clientX - r.left) / r.width) * w;
    let best = 0, bd = Infinity;
    pts.forEach((p, i) => { const d = Math.abs(cx(p) - mx); if (d < bd) { bd = d; best = i; } });
    const p = pts[best], xx = cx(p);
    g.setAttribute("visibility", "visible");
    ch.setAttribute("x1", xx); ch.setAttribute("x2", xx);
    c1.setAttribute("cx", xx); c1.setAttribute("cy", f.y(p.down));
    c2.setAttribute("cx", xx); c2.setAttribute("cy", f.y(p.up));
    showTooltip(`<div class="tt-title">${fmtTime(p.t)} – ${fmtTime(p.t + step * 1000)}</div>
      ${row(keyLine("bg-series-1"), "Download", `${fmtRate(p.down)} · ${fmtBytes(p.inB)}`)}
      ${row(keyLine("bg-series-2"), "Upload", `${fmtRate(p.up)} · ${fmtBytes(p.outB)}`)}`, e.clientX, e.clientY);
  });
  hit.addEventListener("mouseleave", () => { g.setAttribute("visibility", "hidden"); hideTooltip(); });
}

// Rounded-top column segment, square at the bottom.
function colPath(x, y, w, h, round) {
  if (h <= 0) return "";
  const r = round ? Math.min(4, w / 2, h) : 0;
  return `M${x},${y + h}V${y + r}${r ? `Q${x},${y} ${x + r},${y}` : ""}H${x + w - r}${r ? `Q${x + w},${y} ${x + w},${y + r}` : ""}V${y + h}Z`;
}

// New connections per interval, stacked allowed / blocked.
export function columnChart(el, points, step) {
  const w = Math.max(320, el.clientWidth), h = 210;
  const pad = { t: 10, r: 14, b: 24, l: 44 };
  if (!points.length) { el.innerHTML = '<div class="chart-empty">No connections yet</div>'; return; }
  const t0 = points[0].t * 1000, t1 = (points[points.length - 1].t + step) * 1000;
  const maxV = Math.max(0, ...points.map((p) => p.conns));
  const yTicks = niceTicks(Math.max(maxV, 4));
  const f = frame(el, { yTicks, fmtY: (v) => fmtNum(v), t0, t1, w, h, pad });
  const slot = f.iw / points.length;
  const bw = Math.max(1, Math.min(24, slot * 0.72));
  const gap = 2;
  let marks = "", hits = "";
  points.forEach((p, i) => {
    const x = pad.l + i * slot + (slot - bw) / 2;
    const allowed = Math.max(0, p.conns - p.blocked);
    const yA = f.y(allowed), hA = f.y(0) - yA;
    const hB = f.y(0) - f.y(p.blocked);
    if (allowed) marks += `<path class="s1-fill" d="${colPath(x, yA, bw, hA, !p.blocked)}"/>`;
    if (p.blocked) {
      const yB = yA - (allowed ? gap : 0) - hB;
      marks += `<path class="crit-fill" d="${colPath(x, yB, bw, hB, true)}"/>`;
    }
    hits += `<rect class="hit" data-i="${i}" x="${pad.l + i * slot}" y="${pad.t}" width="${slot}" height="${f.ih}"/>`;
  });
  const svg = svgEl(w, h);
  svg.setAttribute("aria-label", "New connections per interval, allowed and blocked");
  svg.innerHTML = `${f.grid}<rect class="col-hover" visibility="hidden" y="${pad.t}" height="${f.ih}"/>${marks}${hits}`;
  el.replaceChildren(svg);
  const wash = svg.querySelector(".col-hover");
  svg.addEventListener("mousemove", (e) => {
    const r = e.target.closest?.(".hit");
    if (!r) return;
    const p = points[Number(r.dataset.i)];
    wash.setAttribute("x", r.getAttribute("x")); wash.setAttribute("width", r.getAttribute("width"));
    wash.setAttribute("visibility", "visible");
    showTooltip(`<div class="tt-title">${fmtTime(p.t * 1000)} – ${fmtTime((p.t + step) * 1000)}</div>
      ${row(keyBox("bg-series-1"), "Allowed", fmtNum(p.conns - p.blocked))}
      ${row(keyBox("bg-critical"), "Blocked", fmtNum(p.blocked))}`, e.clientX, e.clientY);
  });
  svg.addEventListener("mouseleave", () => { wash.setAttribute("visibility", "hidden"); hideTooltip(); });
}

// Horizontal ranked bars (HTML): label | bar | value at the tip.
export function barList(el, items, { empty = "No data", onClick } = {}) {
  if (!items?.length) { el.innerHTML = `<div class="chart-empty">${esc(empty)}</div>`; return; }
  const max = Math.max(...items.map((i) => i.conns), 1);
  const anyBlocked = items.some((i) => i.blocked);
  el.innerHTML = `<div class="bars" role="list">${items.map((it, i) => `
      <div class="bar-item ${onClick ? "clickable" : ""}" role="listitem" data-i="${i}">
        <span class="bar-label" title="${esc(it.name)}">${esc(it.name)}</span>
        <span class="bar-track"><span class="bar-seg s1${it.blocked ? " joined" : ""}" data-w="${(Math.max(0, it.conns - it.blocked) / max) * 100}"></span>${it.blocked ? `<span class="bar-seg crit" data-w="${(it.blocked / max) * 100}"></span>` : ""}<span class="bar-value">${fmtNum(it.conns)}</span></span>
      </div>`).join("")}</div>
    ${anyBlocked ? '<div class="legend bars-legend"><span><i class="key-box bg-series-1"></i>Allowed</span><span><i class="key-box bg-critical"></i>Blocked</span></div>' : ""}`;
  el.querySelectorAll(".bar-seg").forEach((s) => { s.style.width = `calc(${s.dataset.w}% * var(--bar-scale))`; });
  el.querySelectorAll(".bar-item").forEach((r) => {
    const it = items[Number(r.dataset.i)];
    r.addEventListener("mousemove", (e) => showTooltip(`<div class="tt-title">${esc(it.name)}</div>
      ${row(keyBox("bg-series-1"), "Connections", fmtNum(it.conns))}
      ${it.blocked ? row(keyBox("bg-critical"), "Blocked", fmtNum(it.blocked)) : ""}
      ${row("", "Data", fmtBytes(it.bytes))}
      ${it.hosts ? row("", "Hosts", fmtNum(it.hosts)) : ""}
      ${onClick ? '<div class="tt-row"><span>Click to filter connections</span></div>' : ""}`, e.clientX, e.clientY));
    r.addEventListener("mouseleave", hideTooltip);
    if (onClick) r.addEventListener("click", () => { hideTooltip(); onClick(it.name); });
  });
}
