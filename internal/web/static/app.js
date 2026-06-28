"use strict";

const $ = (id) => document.getElementById(id);
const win = () => $("window").value;

async function api(path) {
  const r = await fetch(path);
  if (!r.ok) throw new Error(await r.text());
  return r.json();
}

function fmt(n) {
  return (n ?? 0).toLocaleString();
}

async function loadSummary() {
  const d = await api(`/api/summary?window=${win()}`);
  const s = d.summary;
  $("stat-total").textContent = fmt(s.total);
  $("stat-blocked").textContent = fmt(s.blocked);
  $("stat-pct").textContent = s.blocked_pct.toFixed(1) + "%";
  $("stat-cached").textContent = fmt(s.cached);
  $("stat-clients").textContent = fmt(s.clients);
  $("stat-domains").textContent = fmt(d.domains_blocked);
  if (d.last_sync) {
    const t = new Date(d.last_sync);
    $("lastsync").textContent = "lists synced " + t.toLocaleString();
  }
}

function renderBars(elId, rows, blocked) {
  const el = $(elId);
  el.innerHTML = "";
  const max = rows.length ? rows[0].count : 1;
  for (const row of rows) {
    const pct = Math.max(4, (row.count / max) * 100);
    const div = document.createElement("div");
    div.className = "bar-row";
    div.innerHTML =
      `<div class="bar-track"><div class="bar-fill ${blocked ? "block" : ""}" style="width:${pct}%"></div>` +
      `<span class="bar-label mono">${escapeHtml(row.domain)}</span></div>` +
      `<span class="bar-count">${fmt(row.count)}</span>`;
    el.appendChild(div);
  }
  if (!rows.length) el.innerHTML = '<div class="muted">No data yet.</div>';
}

async function loadTopBlocked() {
  renderBars("top-blocked", await api(`/api/top-blocked?window=${win()}`), true);
}
async function loadTopAllowed() {
  renderBars("top-allowed", await api(`/api/top-allowed?window=${win()}`), false);
}

async function loadClients() {
  const rows = await api(`/api/clients?window=${win()}`);
  const tb = $("clients").querySelector("tbody");
  tb.innerHTML = rows.map(c =>
    `<tr><td class="mono">${escapeHtml(c.client)}</td><td>${fmt(c.count)}</td>` +
    `<td class="status-blocked">${fmt(c.blocked)}</td></tr>`).join("")
    || '<tr><td colspan="3" class="muted">No data yet.</td></tr>';
}

async function loadLists() {
  const rows = await api("/api/lists");
  const tb = $("lists").querySelector("tbody");
  tb.innerHTML = rows.map(l =>
    `<tr><td>${escapeHtml(l.name)}</td><td>${fmt(l.count)}</td>` +
    `<td><input type="checkbox" data-name="${escapeHtml(l.name)}" ${l.enabled ? "checked" : ""}></td>` +
    `<td class="muted">${l.format}</td></tr>`).join("");
  tb.querySelectorAll("input[type=checkbox]").forEach(cb => {
    cb.addEventListener("change", async () => {
      await fetch("/api/lists/toggle", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name: cb.dataset.name, enabled: cb.checked }),
      });
      setTimeout(() => { loadLists(); loadSummary(); }, 1500);
    });
  });
}

async function loadRecent() {
  const rows = await api("/api/recent");
  const tb = $("recent").querySelector("tbody");
  tb.innerHTML = rows.map(q => {
    const t = new Date(q.Time).toLocaleTimeString();
    return `<tr><td>${t}</td><td class="mono">${escapeHtml(q.ClientIP)}</td>` +
      `<td class="mono">${escapeHtml(q.Domain)}</td><td>${q.QType}</td>` +
      `<td class="status-${q.Status}">${q.Status}</td>` +
      `<td class="muted">${escapeHtml(q.List || "")}</td>` +
      `<td>${q.UpstreamMS || ""}</td></tr>`;
  }).join("") || '<tr><td colspan="7" class="muted">No queries yet.</td></tr>';
}

async function loadTimeline() {
  const rows = await api(`/api/timeline?window=${win()}`);
  drawTimeline(rows);
}

function drawTimeline(rows) {
  const cv = $("timeline");
  const ctx = cv.getContext("2d");
  const W = cv.width = cv.clientWidth;
  const H = cv.height;
  ctx.clearRect(0, 0, W, H);
  if (!rows.length) return;
  const max = Math.max(...rows.map(r => r.total), 1);
  const bw = W / rows.length;
  rows.forEach((r, i) => {
    const x = i * bw;
    const th = (r.total / max) * (H - 4);
    const bh = (r.blocked / max) * (H - 4);
    ctx.fillStyle = "#2f4a6b";
    ctx.fillRect(x + 1, H - th, bw - 2, th);
    ctx.fillStyle = "#f35b5b";
    ctx.fillRect(x + 1, H - bh, bw - 2, bh);
  });
}

async function checkDomain() {
  const dom = $("check-input").value.trim();
  if (!dom) return;
  const r = await api(`/api/check?domain=${encodeURIComponent(dom)}`);
  const el = $("check-result");
  if (r.blocked) {
    el.innerHTML = `<span class="pill block">BLOCKED</span> by <b>${escapeHtml(r.reason)}</b>` +
      (r.list ? ` (${escapeHtml(r.list)})` : "");
  } else {
    el.innerHTML = `<span class="pill allow">ALLOWED</span> <span class="muted">${escapeHtml(r.reason)}</span>`;
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, c =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

function refreshAll() {
  loadSummary().catch(console.error);
  loadTopBlocked().catch(console.error);
  loadTopAllowed().catch(console.error);
  loadClients().catch(console.error);
  loadTimeline().catch(console.error);
  loadLists().catch(console.error);
}

$("window").addEventListener("change", refreshAll);
$("check-btn").addEventListener("click", checkDomain);
$("check-input").addEventListener("keydown", e => { if (e.key === "Enter") checkDomain(); });
$("update-btn").addEventListener("click", async () => {
  await fetch("/api/lists/update", { method: "POST" });
  $("update-btn").textContent = "Updating…";
  setTimeout(() => { $("update-btn").textContent = "Force update all"; loadLists(); loadSummary(); }, 4000);
});

refreshAll();
loadRecent();
setInterval(loadRecent, 3000);
setInterval(refreshAll, 15000);
