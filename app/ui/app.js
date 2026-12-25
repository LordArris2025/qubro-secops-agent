const $ = (id) => document.getElementById(id);
const STAGES = ["ingest", "redact", "vision", "overlay", "ground", "verify", "draft"];
let current = null;

function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(body.error || r.statusText);
  return body;
}

async function showStatus() {
  try {
    const h = await api("/healthz");
    if (h.public_demo) document.querySelectorAll(".upload").forEach((el) => { el.hidden = true; });
    $("mode").textContent = h.public_demo
      ? `${h.version} | public demo | ${h.mode === "live" ? `live runs today ${h.live_runs_today} of ${h.live_daily_limit}` : "replay mode"} | GitHub writes disabled`
      : `${h.version} | ${h.mode} mode | dry-run ${h.dry_run ? "ON" : "OFF"} | Composio live: ${h.composio_live_wired ? (h.composio_live_tested ? "tested once (test account)" : "wired, untested") : "not wired"}`;
  } catch (e) { $("mode").textContent = "backend unreachable"; }
}

async function init() {
  await showStatus();
  try {
    const list = await api("/api/v1/fixtures");
    const sel = $("fixture");
    list.forEach((f) => { const o = document.createElement("option"); o.value = f.id; o.textContent = `${f.id} - ${f.title}`; sel.appendChild(o); });
  } catch (e) { /* no manifest */ }
}

function renderTicker(done) {
  $("ticker").innerHTML = STAGES.map((s) => `<span class="stage ${done.includes(s) ? "on" : ""}">${s}</span>`).join("");
}

let busyTimer = null;

// The request returns only when the whole pipeline is done, so show that work is in progress.
function setBusy(on) {
  clearInterval(busyTimer);
  $("busy").hidden = !on;
  $("runFixture").disabled = $("runUpload").disabled = on;
  if (!on) return;
  const start = Date.now();
  $("busyTime").textContent = "0 s";
  busyTimer = setInterval(() => { $("busyTime").textContent = `${Math.floor((Date.now() - start) / 1000)} s`; }, 250);
}

async function run(form) {
  $("notice").textContent = "";
  $("replayBanner").hidden = true;
  $("actionOut").textContent = "";
  renderTicker([]);
  let data;
  setBusy(true);
  try {
    data = await api("/api/v1/incidents", { method: "POST", body: form });
  } catch (e) { $("notice").innerHTML = `<span class="err">${esc(e.message)}</span>`; return; } finally { setBusy(false); showStatus(); }
  current = data;
  const seen = [];
  const es = new EventSource(`/api/v1/incidents/${data.incident_id}/events`);
  es.addEventListener("stage", (ev) => { seen.push(JSON.parse(ev.data).stage); renderTicker(seen); });
  es.addEventListener("done", () => { es.close(); render(data); });
  es.onerror = () => { es.close(); renderTicker(STAGES); render(data); };
}

function render(d) {
  $("replayBanner").hidden = d.mode !== "replay";
  $("replayBanner").textContent = "REPLAY: placeholder recorded answer, not a live model answer." +
    (d.demo_fallback ? ` Shown because ${d.demo_fallback}.` : "");
  const warns = [...(d.warnings || [])];
  if (d.injection_flags.length) warns.push(`${d.injection_flags.length} prompt-injection pattern(s) flagged in evidence and ignored`);
  if (d.overlay_dropped.length) warns.push(`${d.overlay_dropped.length} invalid bounding box(es) dropped`);
  if (!d.triage.topology.nodes.length) warns.push("no topology diagram in this evidence, so no blast radius");
  else if (d.blast_dropped_assets.length) warns.push(`ungrounded assets removed: ${d.blast_dropped_assets.join(", ")}`);
  $("notice").innerHTML = `${esc(d.mode)} mode, model ${esc(d.model_meta.model || "n/a")} (${esc(d.model_meta.provenance || d.model_meta.mode || "")}). ` +
    warns.map((w) => `<span class="warn">${esc(w)}</span>`).join(" | ");

  const sev = d.triage.severity;
  $("sev").innerHTML = sev ? `<b>${esc(sev.label.toUpperCase())}</b> ${sev.score}/100<div class="muted">${esc(sev.rationale)}</div>` : "-";

  // image + overlay
  if (d.has_image) {
    $("imgArea").innerHTML = `<div class="imgwrap" id="wrap"><img id="img" src="/api/v1/incidents/${d.incident_id}/image"></div>`;
    d.overlay_boxes.forEach((b, i) => {
      const el = document.createElement("div");
      el.className = "box"; el.dataset.i = i; el.title = b.description;
      el.style.left = b.bbox[0] * 100 + "%"; el.style.top = b.bbox[1] * 100 + "%";
      el.style.width = b.bbox[2] * 100 + "%"; el.style.height = b.bbox[3] * 100 + "%";
      $("wrap").appendChild(el);
    });
  } else { $("imgArea").textContent = "No image in this evidence set."; }

  // IOC table. A box is linked to an IOC when evidence_ref names it (e.g. img:box[0]).
  const cveIds = (s) => String(s).toUpperCase().match(/CVE-\d{4}-\d{4,7}/g) || [];
  const okCves = new Set(d.claims.filter((c) => c.kind === "cve" && c.verdict === "verified").flatMap((c) => cveIds(c.needle)));
  const rows = d.triage.iocs.map((i, n) => {
    const unver = cveIds(i.value).some((id) => !okCves.has(id)) ? ' <span class="badge unverified">unverified</span>' : "";
    const onImage = (d.ioc_locations?.[n] || []).length > 0;
    const m = /box\[(\d+)\]/.exec(i.evidence_ref || "");
    return `<tr class="ioc" data-n="${n}" data-box="${m ? m[1] : ""}"><td>${esc(i.type)}</td><td><code>${esc(i.value)}</code>${unver}</td><td>${(i.confidence * 100).toFixed(0)}%</td><td class="muted">${esc(i.evidence_ref)}${onImage ? ' <span class="onimg">on image</span>' : ""}</td></tr>`;
  }).join("");
  $("iocs").innerHTML = rows ? `<table><tr><th>type</th><th>value</th><th>conf</th><th>ref</th></tr>${rows}</table>` : "none";
  document.querySelectorAll("tr.ioc").forEach((tr) => tr.addEventListener("click", () => {
    document.querySelectorAll(".box").forEach((b) => b.classList.remove("hot"));
    document.querySelectorAll(".found").forEach((f) => f.remove());
    const spots = d.ioc_locations?.[Number(tr.dataset.n)] || [];
    spots.forEach((s) => {
      const el = document.createElement("div");
      el.className = "found";
      el.style.left = s[0] * 100 + "%"; el.style.top = s[1] * 100 + "%";
      el.style.width = s[2] * 100 + "%"; el.style.height = s[3] * 100 + "%";
      $("wrap").appendChild(el);
    });
    if (spots.length) { $("imgArea").scrollIntoView({ behavior: "smooth", block: "nearest" }); return; }
    const idx = tr.dataset.box;
    if (idx !== "") { const b = document.querySelector(`.box[data-i="${idx}"]`); if (b) b.classList.add("hot"); }
  }));
  document.querySelectorAll(".box").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll(".box").forEach((x) => x.classList.remove("hot")); b.classList.add("hot");
  }));

  // claims
  $("claims").innerHTML = d.claims.length ? `<table>${d.claims.map((c) =>
    `<tr><td><span class="badge ${c.verdict}">${c.verdict}</span></td><td>${esc(c.text)}<div class="muted"><code>${esc(c.needle)}</code> ${c.citation.url ? "- " + esc(c.citation.url) : "- no supporting source"}</div></td></tr>`).join("")}</table>` : "none";

  renderTopology(d);

  $("expertFile").innerHTML = d.claims.some((c) => c.verdict !== "verified")
    ? `<a href="/api/v1/incidents/${d.incident_id}/expert-claims.jsonl" style="color:inherit">Download unverified claims for expert review</a>` : "";

  // payload
  if (d.action_payload) {
    $("payload").innerHTML = `<div class="muted">repo <code>${esc(d.action_payload.repo || "(none set)")}</code> | sha256 <code>${esc(d.payload_sha256.slice(0, 16))}...</code></div><pre>${esc(d.action_payload.title + "\n\n" + d.action_payload.body_md)}</pre>`;
  } else { $("payload").textContent = "Nothing to propose: no verified claims or actions."; }
  $("approve").disabled = !d.action_payload;
  $("execute").disabled = true;
  $("audit").disabled = false;
}

function renderTopology(d) {
  const t = d.triage.topology;
  if (!t.nodes.length) { $("topo").textContent = "No topology extracted."; return; }
  const W = 520, H = 280, cx = W / 2, cy = H / 2, R = Math.min(W, H) / 2 - 40;
  const pos = {}; t.nodes.forEach((n, i) => { const a = (2 * Math.PI * i) / t.nodes.length - Math.PI / 2; pos[n] = [cx + R * 1.5 * Math.cos(a), cy + R * Math.sin(a)]; });
  const blast = new Set(d.triage.blast_radius.assets), bad = new Set(t.compromised);
  const edges = t.edges.filter(([a, b]) => pos[a] && pos[b]).map(([a, b]) =>
    `<line x1="${pos[a][0]}" y1="${pos[a][1]}" x2="${pos[b][0]}" y2="${pos[b][1]}" stroke="${blast.has(a) && blast.has(b) ? "#e5594b" : "#6b5a24"}" stroke-width="${blast.has(a) && blast.has(b) ? 2.5 : 1}"/>`).join("");
  const nodes = t.nodes.map((n) => {
    const [x, y] = pos[n]; const fill = bad.has(n) ? "#e5594b" : blast.has(n) ? "#ff8c32" : "#3a2f10";
    return `<g><circle cx="${x}" cy="${y}" r="15" fill="${fill}" stroke="#b89a2e"/><text x="${x}" y="${y + 28}" text-anchor="middle">${esc(n)}</text></g>`;
  }).join("");
  const plan = d.triage.blast_radius.isolation_plan;
  $("topo").innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%">${edges}${nodes}</svg><div class="muted">Red: compromised. Amber: within blast radius (${[...blast].length} assets).</div>` +
    (plan ? `<div style="margin-top:6px"><b>Draft isolation plan (never executed):</b> ${esc(plan)}</div>` : "");
}

$("runFixture").onclick = () => { const f = $("fixture").value; if (!f) return; const fd = new FormData(); fd.append("fixture", f); run(fd); };
$("runUpload").onclick = () => { const fs = $("files").files; if (!fs.length) return; const fd = new FormData(); [...fs].forEach((f) => fd.append("files", f)); run(fd); };
$("approve").onclick = async () => {
  try {
    const tok = await api(`/api/v1/incidents/${current.incident_id}/approve`, { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ payload_sha256: current.payload_sha256, approver: $("approver").value }) });
    $("actionOut").innerHTML = `<span style="color:var(--green)">Approved. Token expires ${new Date(tok.expires_at * 1000).toLocaleTimeString()}.</span>`;
    $("execute").disabled = false;
  } catch (e) { $("actionOut").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
};
$("execute").onclick = async () => {
  try {
    const out = await api(`/api/v1/incidents/${current.incident_id}/execute`, { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    $("actionOut").innerHTML = `<pre>${esc(JSON.stringify(out, null, 2))}</pre>`;
    $("execute").disabled = true;
    if (out.live_composio_call) {  // one real issue per incident
      $("approve").disabled = true;
      $("actionOut").insertAdjacentHTML("afterbegin", '<div style="color:var(--green)">Published. This incident cannot be published again.</div>');
    }
  } catch (e) { $("actionOut").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
};
$("audit").onclick = async () => {
  const a = await api(`/api/v1/audit/${current.incident_id}`);
  $("actionOut").innerHTML = a.chain_ok ? `<span style="color:var(--green)">Audit chain verified (${a.entries.length} entries for this incident).</span>` : `<span class="err">Audit chain BROKEN at entry ${a.first_bad_seq}</span>`;
};

$("expert").onclick = async () => {
  $("expertOut").textContent = "Loading...";
  try {
    const r = await api("/api/v1/expert-review");
    if (!r.configured) { $("expertOut").textContent = "Toloka is not configured."; return; }
    const rows = r.rows.map((x) => `<tr><td>${esc(x.verdict || "waiting")}</td><td>${esc(x.content || x.item_id)}<div class="muted">${esc(x.explanation)}</div></td></tr>`).join("");
    $("expertOut").innerHTML = `<div>Run ${esc(r.status)} | ${esc(r.done)} of ${esc(r.total)} done | spent $${esc(r.spent_usd)}</div>` + (rows ? `<table>${rows}</table>` : "");
  } catch (e) { $("expertOut").innerHTML = `<span class="err">${esc(e.message)}</span>`; }
};

renderTicker([]);
init();
