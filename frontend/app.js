"use strict";

const state = { view: "catalog", exercise: null, range: null, competition: null };
let hmiTimer = null;  // poll handle for the OT process (HMI) readout
let bfTimer = null;   // poll handle for the battlefield operational picture
let socTimer = null;  // poll handle for the SOC stack (SOAR/NDR/IOC)
let notifTimer = null;  // poll handle for the notification unread badge
const session = { token: null, username: null, role: null, display: null, permissions: [] };

const TOKEN_KEY = "cr_token";

function can(permission) { return session.permissions.includes(permission); }

async function api(method, path, body) {
  const headers = { "Content-Type": "application/json" };
  if (session.token) headers["Authorization"] = "Bearer " + session.token;
  const opts = { method, headers };
  if (body !== undefined) opts.body = JSON.stringify(body);
  const res = await fetch("/api" + path, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && session.token) {
    // Session expired or revoked - force re-login.
    clearSession();
    showLogin("Your session expired. Please sign in again.");
    throw new Error(data.error || "session expired");
  }
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

function toast(msg, kind = "ok") {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.className = `toast show ${kind}`;
  setTimeout(() => { el.className = "toast"; }, 3200);
}

function el(html) {
  const t = document.createElement("template");
  t.innerHTML = html.trim();
  return t.content.firstElementChild;
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"]/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
}

const $main = () => document.getElementById("main");

// ---------------- Catalog view ----------------
async function viewCatalog() {
  const m = $main();
  const guide = can("range:create") ? `
    <div class="guide">
      <div class="steps">
        <span><span class="num">1</span><strong>Pick a scenario</strong> below</span><span class="arrow">→</span>
        <span><span class="num">2</span>Prepare the range</span><span class="arrow">→</span>
        <span><span class="num">3</span>Start the exercise</span><span class="arrow">→</span>
        <span><span class="num">4</span>Run techniques &amp; watch detections</span>
      </div>
    </div>` : `
    <div class="guide"><div class="steps">
      <span>Signed in as <strong>${esc(session.role)}</strong>. Browse what the lab can run here,
      then go to <strong>Exercise</strong> once an instructor starts one.</span>
    </div></div>`;

  m.innerHTML = guide + `
    <div class="toolbar">
      <input id="q" placeholder="Search scenarios…" style="min-width:220px" />
      <select id="f-diff"><option value="">Any difficulty</option>
        <option>introductory</option><option>intermediate</option><option>advanced</option></select>
      <select id="f-plat"><option value="">Any platform</option>
        <option>windows</option><option>linux</option><option>docker</option></select>
      <button class="ghost" id="btn-search">Filter</button>
      ${can("scenario:author") ? `<button class="act" id="btn-new-scenario">✎ New scenario</button>` : ""}
      <span class="faint" id="scenario-count" style="margin-left:auto;font-size:12.5px"></span>
    </div>
    <div id="author-panel"></div>
    <div class="grid" id="scenarios"></div>

    <details class="panel" id="modules-panel" style="margin-top:var(--s6)">
      <summary style="cursor:pointer;font-weight:650;font-size:14px">
        TTP behaviour modules
        <span class="faint" style="font-weight:400">— the individual techniques scenarios are built from</span>
      </summary>
      <div style="margin-top:var(--s4)">
        <div class="toolbar">
          <input id="m-q" placeholder="Search modules by name, ID or technique…" style="min-width:240px;flex:1" />
          <select id="m-plat"><option value="">Any platform</option>
            <option>windows</option><option>linux</option><option>docker</option>
            <option>macos</option><option>containers</option></select>
          <select id="m-safe"><option value="">Any safety class</option>
            <option>S0</option><option>S1</option><option>S2</option></select>
          <select id="m-exec"><option value="">Any execution</option>
            <option value="real">⚡ Real exec</option><option value="sim">◦ Simulated</option></select>
          <select id="m-sign"><option value="">Signed &amp; imported</option>
            <option value="signed">Signed only</option><option value="unsigned">⚠ Imported (unsigned)</option></select>
          <button class="ghost" id="btn-msearch">Filter</button>
        </div>
        <div id="m-count" class="faint" style="font-size:12px;margin-bottom:var(--s2)"></div>
        <div class="grid" id="modules"></div>
        <div id="m-more" style="margin-top:var(--s3)"></div>
      </div>
    </details>`;

  async function loadScenarios() {
    const p = new URLSearchParams();
    const q = document.getElementById("q").value;
    const diff = document.getElementById("f-diff").value;
    const plat = document.getElementById("f-plat").value;
    if (q) p.set("q", q);
    if (diff) p.set("difficulty", diff);
    if (plat) p.set("platform", plat);
    const scenarios = await api("GET", "/scenarios?" + p.toString());
    const wrap = document.getElementById("scenarios");
    wrap.innerHTML = "";
    scenarios.forEach((s) => wrap.appendChild(scenarioCard(s)));
    document.getElementById("scenario-count").textContent =
      `${scenarios.length} scenario${scenarios.length === 1 ? "" : "s"}`;
    if (!scenarios.length) {
      wrap.style.display = "block";
      wrap.innerHTML = emptyState("🔍", "No scenarios match",
        "Try a different difficulty or platform, or clear the search box.");
    } else {
      wrap.style.display = "";
    }
  }

  // The catalog can hold thousands of modules once content is imported, so the
  // grid renders a bounded page and the filters/search do the narrowing.
  const MODULE_PAGE = 120;
  let moduleShown = MODULE_PAGE;

  async function loadModules(resetPage = true) {
    if (resetPage) moduleShown = MODULE_PAGE;
    const p = new URLSearchParams();
    const plat = document.getElementById("m-plat").value;
    const safe = document.getElementById("m-safe").value;
    if (plat) p.set("platform", plat);
    if (safe) p.set("safety_class", safe);
    let mods = await api("GET", "/modules?" + p.toString());

    const exec = document.getElementById("m-exec").value;
    if (exec === "real") mods = mods.filter(moduleIsRealCapable);
    else if (exec === "sim") mods = mods.filter((m) => !moduleIsRealCapable(m));

    const sign = document.getElementById("m-sign").value;
    if (sign === "signed") mods = mods.filter((m) => m.signed !== false);
    else if (sign === "unsigned") mods = mods.filter((m) => m.signed === false);

    const q = document.getElementById("m-q").value.trim().toLowerCase();
    if (q) {
      mods = mods.filter((m) =>
        (m.name || "").toLowerCase().includes(q) ||
        (m.id || "").toLowerCase().includes(q) ||
        (m.technique_ids || []).some((t) => t.toLowerCase().includes(q)));
    }

    const wrap = document.getElementById("modules");
    const countEl = document.getElementById("m-count");
    const moreEl = document.getElementById("m-more");
    wrap.innerHTML = "";
    moreEl.innerHTML = "";

    if (!mods.length) {
      wrap.style.display = "block";
      wrap.innerHTML = emptyState("🔍", "No modules match", "Clear a filter or the search box to see more.");
      countEl.textContent = "";
      return;
    }
    wrap.style.display = "";
    const page = mods.slice(0, moduleShown);
    page.forEach((mm) => wrap.appendChild(moduleCard(mm)));
    countEl.innerHTML = mods.length > page.length
      ? `Showing <strong>${page.length}</strong> of <strong>${mods.length}</strong> modules — search or filter to narrow.`
      : `<strong>${mods.length}</strong> module${mods.length === 1 ? "" : "s"}`;
    if (mods.length > page.length) {
      const btn = el(`<button class="ghost">Show ${Math.min(MODULE_PAGE, mods.length - page.length)} more</button>`);
      btn.onclick = () => { moduleShown += MODULE_PAGE; loadModules(false); };
      moreEl.appendChild(btn);
    }
  }

  document.getElementById("btn-search").onclick = loadScenarios;
  document.getElementById("btn-msearch").onclick = () => loadModules();
  document.getElementById("q").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); loadScenarios(); }
  });
  {
    const mq = document.getElementById("m-q");
    let t;
    mq.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => loadModules(), 200); });
    ["m-plat", "m-safe", "m-exec", "m-sign"].forEach((id) =>
      document.getElementById(id).addEventListener("change", () => loadModules()));
  }
  // Modules are secondary: load them only when the section is first opened.
  const panel = document.getElementById("modules-panel");
  panel.addEventListener("toggle", () => {
    if (panel.open && !panel.dataset.loaded) { panel.dataset.loaded = "1"; loadModules(); }
  }, { once: false });

  if (can("scenario:author")) {
    bind("btn-new-scenario", () => toggleAuthorForm(loadScenarios));
  }
  await loadScenarios();
}

// ---------------- In-product scenario authoring (path B) ----------------
async function toggleAuthorForm(onCreated) {
  const host = document.getElementById("author-panel");
  if (host.dataset.open === "1") { host.innerHTML = ""; host.dataset.open = "0"; return; }
  host.dataset.open = "1";

  // Only signed modules can be composed; the server enforces this too.
  const mods = (await api("GET", "/modules")).filter((m) => m.signed !== false);
  const opts = mods
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((m) => `<option value="${esc(m.id)}">${esc(m.name)} · ${esc(m.safety_class)}/${esc(m.platform)}</option>`)
    .join("");

  host.innerHTML = `
    <div class="panel" style="border-left:3px solid var(--accent)">
      <div class="phead">✎ New scenario</div>
      <div class="phelp">Compose a scenario from signed modules. Technique coverage,
        topology and safety class are derived; objectives default by mode. It appears
        in the catalog immediately, marked Custom.</div>
      <div class="split" style="gap:var(--s3)">
        <label class="lbl">Name<input id="as-name" placeholder="e.g. Linux web-to-root" /></label>
        <label class="lbl">Mode
          <select id="as-mode"><option value="red-blue">red-blue</option>
            <option value="solo">solo</option><option value="purple">purple</option></select></label>
        <label class="lbl">Difficulty
          <select id="as-diff"><option>introductory</option>
            <option selected>intermediate</option><option>advanced</option></select></label>
      </div>
      <label class="lbl" style="margin-top:var(--s3)">Modules (pick one or more)
        <select id="as-mods" multiple size="8" style="font-family:var(--mono);font-size:12px">${opts}</select></label>
      <div class="row" style="margin-top:var(--s3)">
        <button class="act" id="as-submit">Create scenario</button>
        <button class="ghost" id="as-cancel">Cancel</button>
        <span id="as-err" class="faint" style="color:var(--danger);font-size:12.5px"></span>
      </div>
    </div>`;

  bind("as-cancel", () => { host.innerHTML = ""; host.dataset.open = "0"; });
  bind("as-submit", async () => {
    const picked = [...document.getElementById("as-mods").selectedOptions].map((o) => o.value);
    const name = document.getElementById("as-name").value.trim();
    const errEl = document.getElementById("as-err");
    if (!name) { errEl.textContent = "Name is required."; return; }
    if (!picked.length) { errEl.textContent = "Pick at least one module."; return; }
    try {
      const s = await api("POST", "/scenarios", {
        name, mode: document.getElementById("as-mode").value,
        difficulty: document.getElementById("as-diff").value, modules: picked,
      });
      toast(`Created ${s.id}`);
      host.innerHTML = ""; host.dataset.open = "0";
      if (onCreated) await onCreated();
    } catch (e) { errEl.textContent = e.message; }
  });
}

function scenarioCard(s) {
  const techs = (s.technique_ids || []).map((t) => `<span class="tag tech">${t}</span>`).join(" ");
  const dur = (s.duration_min || []).join("–");
  const cta = can("range:create")
    ? `<button class="act" data-launch="${esc(s.id)}">Launch range →</button>`
    : `<span class="faint" style="font-size:12px">Instructor-launched</span>`;
  const customBadge = s.custom
    ? `<span class="tag" style="background:var(--accent-soft);color:var(--accent)" title="Authored from a TTP config">✎ Custom</span> `
    : "";
  return el(`<div class="card mode-${esc(s.mode)}">
    <div class="row" style="justify-content:space-between">
      <h4>${esc(s.name)}</h4><span>${customBadge}<span class="tag mode">${esc(s.mode)}</span></span>
    </div>
    <p class="mono faint" style="font-size:11.5px">${esc(s.id)} · ${esc(s.difficulty)} · ${dur} min</p>
    <p>${esc(s.team_objective)}</p>
    <div class="row">${techs}</div>
    <div class="row" style="margin-top:14px;justify-content:space-between">
      ${cta}
      <span class="faint" style="font-size:11.5px">${(s.module_ids || []).length} modules</span>
    </div>
  </div>`);
}

function execBadge(m) {
  // Windows modules always simulate; Linux/Docker modules with a spec run for
  // real when Docker is up. The badge states the capability, not the live state,
  // so it is stable regardless of whether Docker happens to be connected.
  return moduleIsRealCapable(m)
    ? `<span class="exec-badge real" title="Executes a real command in an isolated container when Docker is connected">⚡ Real exec</span>`
    : `<span class="exec-badge sim" title="Emits declared telemetry; ${esc(m.platform)} behaviour needs the VM tier to run for real">◦ Simulated</span>`;
}

function moduleCard(m) {
  const sc = (m.safety_class || "").toLowerCase();
  const techs = (m.technique_ids || []).map((t) => `<span class="tag tech">${t}</span>`).join(" ");
  // Imported content is signed: false - it is listed but cannot run until a
  // reviewer signs it. Make that unmissable, and show where it came from.
  const unsigned = m.signed === false;
  const imp = m._import || null;
  const unsignedBadge = unsigned
    ? `<span class="exec-badge unsigned" title="Imported${imp ? " from " + esc(imp.source) : ""} — review and sign before it can run">⚠ Unsigned</span>`
    : "";
  const riskRow = (imp && imp.risk_flags && imp.risk_flags.length)
    ? `<p class="faint" style="font-size:11.5px;margin:2px 0 0">Review flags: ${imp.risk_flags.map((f) => `<span class="tag">${esc(f)}</span>`).join(" ")}</p>`
    : "";
  return el(`<div class="card${unsigned ? " unsigned" : ""}">
    <div class="row" style="justify-content:space-between">
      <h4>${esc(m.name)}</h4>
      <span class="tag ${sc}">${esc(m.safety_class)}</span>
    </div>
    <p class="mono muted">${esc(m.id)} · <span class="tag ${esc(m.platform)}">${esc(m.platform)}</span></p>
    <div class="row" style="margin:6px 0">${unsignedBadge}${execBadge(m)}${techs}</div>
    <p>${esc(m.detection_notes || "")}</p>
    ${riskRow}
    <p class="muted">Cleanup: ${esc(m.cleanup || "-")}</p>
  </div>`);
}

// ---------------- Ranges view ----------------
async function viewRanges() {
  const m = $main();
  const canManage = can("range:lifecycle");
  const creator = can("range:create") ? `
    <div class="toolbar">
      <select id="new-scenario" style="min-width:220px"></select>
      <button class="act" id="btn-create">+ Create range</button>
      <button class="ghost" id="btn-refresh">↻ Refresh</button>
    </div>` : `<div class="toolbar"><button class="ghost" id="btn-refresh">↻ Refresh</button></div>`;

  m.innerHTML = `${creator}
    <div class="table-wrap">
      <table><thead><tr>
        <th>Range</th><th>Lifecycle</th><th style="width:40%">Next step</th>
      </tr></thead><tbody id="range-rows"></tbody></table>
    </div>`;

  if (can("range:create")) {
    const scenarios = await api("GET", "/scenarios");
    const sel = document.getElementById("new-scenario");
    scenarios.forEach((s) => sel.appendChild(el(`<option value="${esc(s.id)}">${esc(s.name)}</option>`)));
    document.getElementById("btn-create").onclick = async () => {
      try {
        const r = await api("POST", "/ranges", { scenario_id: sel.value });
        toast(`Created ${r.id}`);
        await loadRanges();
      } catch (e) { toast(e.message, "err"); }
    };
  }
  // Wrapped, not passed bare: a click handler receives the event as its first
  // argument, and loadRanges must never take a permission from a caller.
  document.getElementById("btn-refresh").onclick = () => loadRanges();
  await loadRanges();
}

// Milestones shown in the lifecycle stepper, mapped from raw states.
const MILESTONES = ["Requested", "Prepared", "Running", "Complete"];
function milestoneIndex(state) {
  if (["REQUESTED", "PREFLIGHT", "PROVISIONING", "SEEDING"].includes(state)) return 0;
  if (state === "READY") return 1;
  if (["RUNNING", "PAUSED"].includes(state)) return 2;
  if (["COMPLETING", "EVIDENCE_LOCKED", "ARCHIVED", "DESTROYED"].includes(state)) return 3;
  return -1; // QUARANTINED
}
function stepperHtml(state) {
  if (state === "QUARANTINED") return `<span class="badge QUARANTINED">QUARANTINED</span>`;
  const cur = milestoneIndex(state);
  return `<div class="stepper">` + MILESTONES.map((label, i) => {
    const cls = i < cur ? "done" : (i === cur ? "current" : "");
    const line = i > 0 ? `<span class="step-line ${i <= cur ? "done" : ""}"></span>` : "";
    return `${line}<span class="step ${cls}"><span class="dot"></span><span class="lbl">${label}</span></span>`;
  }).join("") + `</div>`;
}

async function loadRanges() {
  // Always derived here. This used to be a defaulted parameter, and binding the
  // function straight to a click handler passed the PointerEvent in as that
  // parameter - truthy - so one press of Refresh showed every lifecycle control
  // to roles that hold none of those permissions.
  const canManage = can("range:lifecycle");
  const ranges = await api("GET", "/ranges");
  const tb = document.getElementById("range-rows");
  tb.innerHTML = "";
  ranges.forEach((r) => {
    const targets = (r.meta && r.meta.targets) ? r.meta.targets : null;
    const targetHtml = targets
      ? `<div class="faint" style="font-size:11px;margin-top:4px">🎯 targets: ${targets.map(t => `<span class="mono">${esc(t.hostname)}</span>`).join(", ")}</div>`
      : "";
    const row = el(`<tr>
      <td><div><strong class="mono" style="font-size:12px">${esc(r.id)}</strong></div>
        <div class="faint" style="font-size:11.5px">${esc(r.scenario_id)}</div></td>
      <td>${stepperHtml(r.state)}<div class="faint mono" style="font-size:10.5px;margin-top:5px">${esc(r.state)}</div>${targetHtml}</td>
      <td class="row"></td></tr>`);
    const actions = row.querySelector("td.row");
    const idx = milestoneIndex(r.state);

    if (!canManage) {
      actions.innerHTML = `<span class="faint" style="font-size:12px">read-only</span>`;
    } else if (r.state === "QUARANTINED") {
      const d = el(`<button class="ghost danger">Destroy</button>`);
      d.onclick = () => advance(r.id, "destroy");
      actions.appendChild(d);
    } else if (idx === 0) {
      const prep = el(`<button class="act">⚡ Prepare range</button>`);
      prep.onclick = () => prepareRange(r.id);
      actions.appendChild(prep);
      actions.appendChild(hint("Provisions the VMs and networks, then seeds identities (≈ 4 steps, one click)."));
    } else if (r.state === "READY") {
      const b = el(`<button class="act">▶ Start exercise</button>`);
      b.onclick = () => startExercise(r.id);
      actions.appendChild(b);
    } else if (["RUNNING", "PAUSED"].includes(r.state)) {
      const b = el(`<button class="ghost">Open exercise →</button>`);
      b.onclick = () => { switchView("exercise"); };
      actions.appendChild(b);
    } else {
      actions.innerHTML = `<span class="faint" style="font-size:12px">${esc(r.state.toLowerCase())}</span>`;
    }
    if (canManage && ["READY", "RUNNING", "PAUSED"].includes(r.state)) {
      const rs = el(`<button class="ghost" title="Recycle the range targets to a clean state">↻ Reset</button>`);
      rs.onclick = () => advance(r.id, "reset");
      actions.appendChild(rs);
    }
    if (canManage && !["DESTROYED", "ARCHIVED", "QUARANTINED"].includes(r.state) && idx >= 0) {
      const q = el(`<button class="ghost danger" title="Isolate this range">⚠</button>`);
      q.onclick = () => advance(r.id, "quarantine");
      actions.appendChild(q);
    }
    tb.appendChild(row);
  });
  if (!ranges.length) {
    tb.innerHTML = `<tr><td colspan="3"><div class="empty">
      <span class="ico">🖥️</span><h4>No ranges yet</h4>
      <p>${can("range:create")
        ? "Pick a scenario above and hit <strong>Create range</strong> to spin up an isolated environment."
        : "An instructor hasn't created any ranges yet."}</p></div></td></tr>`;
  }
}

function hint(text) {
  return el(`<span class="faint" style="font-size:11px;flex-basis:100%;margin-top:2px">${esc(text)}</span>`);
}

async function prepareRange(rid) {
  const steps = ["preflight", "provision", "seed", "ready"];
  try {
    toast("Preparing range…");
    for (const s of steps) await api("POST", `/ranges/${rid}/actions`, { action: s });
    toast("Range ready - you can start the exercise", "ok");
    await loadRanges();
  } catch (e) { toast(e.message, "err"); await loadRanges(); }
}

async function advance(rid, action) {
  try {
    const r = await api("POST", `/ranges/${rid}/actions`, { action });
    toast(`${rid} → ${r.state}`);
    await loadRanges();
  } catch (e) { toast(e.message, "err"); }
}

async function startExercise(rid) {
  try {
    const ex = await api("POST", "/exercises", { range_id: rid });
    state.exercise = ex.id;
    toast(`Exercise ${ex.id} started`);
    switchView("exercise");
  } catch (e) { toast(e.message, "err"); }
}

// ---------------- Exercise view ----------------
function _clearExerciseTimers() {
  for (const t of [hmiTimer, bfTimer, socTimer]) if (t) clearInterval(t);
  hmiTimer = bfTimer = socTimer = null;
}

async function viewExercise() {
  _clearExerciseTimers();
  const m = $main();
  const exercises = await api("GET", "/exercises");
  if (!exercises.length) {
    m.innerHTML = `<div class="empty"><span class="ico">🎯</span>
      <h4>No exercises running</h4>
      <p>${can("range:create")
        ? "Head to <strong>Ranges</strong>, prepare a range, and press <strong>Start exercise</strong>."
        : "Once an instructor starts an exercise, it appears here for you to join."}</p></div>`;
    return;
  }
  if (!state.exercise || !exercises.some((e) => e.id === state.exercise)) {
    state.exercise = exercises[0].id;
  }

  const isBlue = session.role === "blue";

  // Role-aware action panels.
  const panels = [];
  panels.push(missionBrief());
  if (can("module:execute")) panels.push(`
    <div class="panel">
      <div class="phead">① Attack console <span class="tag tech">red</span></div>
      <div class="phelp">Pick a technique and launch it. <strong>⚡ Real</strong> modules execute a real command in an isolated container; <strong>◦ sim</strong> modules (all Windows behaviour) emit declared telemetry. The output becomes the logs blue has to find.</div>
      <div id="exec-mode-note"></div>
      <div class="row"><select id="mod-select" style="flex:1"></select>
        <button class="act" id="btn-run-mod">▶ Launch attack</button></div>
      <div id="attack-result" style="margin-top:10px"></div>
      <div class="phelp" style="margin-top:14px"><strong>Adversary emulation.</strong> Run a named threat actor's campaign, or fire a random set of TTPs.</div>
      <div class="row" style="gap:8px;flex-wrap:wrap">
        <select id="apt-select" style="flex:1;min-width:180px"></select>
        <button class="ghost" id="btn-apt-run">▶ Run campaign</button>
        <input id="apt-rand-n" type="number" min="1" max="8" value="3" style="width:56px" title="How many random TTPs" />
        <button class="ghost" id="btn-apt-rand">🎲 Randomize TTP</button>
      </div>
      <div id="apt-result" style="margin-top:10px"></div>
    </div>`);
  if (can("exercise:inject")) panels.push(`
    <div class="panel">
      <div class="phead">Instructor inject</div>
      <div class="phelp">Publish an event (user report, escalation, hint) onto the shared timeline.</div>
      <div class="row"><input id="inject-text" placeholder="e.g. User reports a suspicious email" style="flex:1" />
        <button class="ghost" id="btn-inject">Inject</button></div>
    </div>`);
  // Red and blue both record evidence, but they are recording opposite things:
  // blue proves what it caught, red documents what it did. The report compares
  // the two, which is where ATT&CK coverage comes from - so the panel has to
  // speak in the language of whoever is looking at it.
  if (can("exercise:submit_evidence")) {
    const ev = isBlue ? {
      head: "③ Raise a finding",
      help: "When a log line proves malicious activity, hit <strong>Use as evidence</strong> on it in the search results, or type your finding here. Each item is hashed for integrity.",
      hint: "e.g. Binary written to /tmp and executed as root on host:victim",
    } : session.role === "red" ? {
      head: "Log your attack path",
      help: "Record what you did and what it got you. This is not defender work: the after-action report compares your declared path against what blue actually detected, and that gap is the coverage finding. Each item is hashed for integrity.",
      hint: "e.g. Wrote /tmp/payload.sh and executed it as root on victim",
    } : {
      head: "Record evidence",
      help: "You run both sides, so log the attack steps you take and the findings you make. Each item is hashed for integrity.",
      hint: "e.g. Executed payload as root, then alerted on the nested shell",
    };
    panels.push(`
    <div class="panel">
      <div class="phead">${ev.head} <span class="tag role">${esc(session.role)}</span></div>
      <div class="phelp">${ev.help}</div>
      <div class="row"><input id="ev-text" placeholder="${esc(ev.hint)}" style="flex:1" />
        <button class="ghost" id="btn-ev">Submit</button></div>
    </div>`);
  }
  panels.push(`
    <div class="panel">
      <div class="phead">${isBlue ? "④ Attribute the technique" : "Detection"}</div>
      <div class="phelp">${isBlue
        ? "Alerts fire <strong>automatically</strong> from detection rules. Once you have worked out which ATT&amp;CK technique the activity maps to, record your verdict here."
        : "Rules fire <strong>automatically</strong> when a module runs. Add a manual verdict only if needed."}</div>
      <div class="row">
        <input id="det-tech" placeholder="T1059" style="width:88px" />
        <select id="det-verdict"><option>detected</option><option>missed</option><option>false_positive</option></select>
        <button class="ghost" id="btn-det">Record</button>
      </div>
    </div>`);
  if (can("scoring:read")) panels.push(`
    <div class="panel">
      <div class="phead">Score</div>
      <div class="phelp">Detection &amp; red-execution are computed from the timeline. Set the rubric dimensions and compute.</div>
      <div id="score-panel"></div>
    </div>`);

  // Defensive roles get the response/NDR/IOC stack (Phase 5) in their column.
  const canSoc = can("soar:respond") || can("scoring:read");
  if (canSoc) panels.push(`
    <div class="panel">
      <div class="phead">SOC stack <span class="tag tech">SOAR · NDR · IOC</span></div>
      <div class="phelp">Automated response, network-detection &amp; response, and indicator hunting - computed live from this exercise's timeline.</div>
      <div id="soc-stack"><div class="faint" style="font-size:12px">Loading…</div></div>
    </div>`);

  const canEnd = can("range:lifecycle");
  m.innerHTML = `
    <div class="toolbar">
      <select id="ex-select" style="min-width:230px"></select>
      <button class="ghost" id="btn-report">📄 Report</button>
      ${canEnd ? '<button class="ghost" id="btn-end">■ End exercise</button>' : ""}
    </div>
    <div id="battlefield-wrap"></div>
    <div class="split">
      <div>
        <div class="panel" id="ex-meta"></div>
        <div id="hmi-readout"></div>
        ${panels.join("")}
      </div>
      <div>
        ${isBlue ? socConsole() : `
        <div class="row" style="justify-content:space-between;align-items:baseline">
          <h3 style="margin:0">Live timeline <span class="faint">(UTC)</span></h3>
          <button class="ghost" id="btn-tl-refresh" style="padding:5px 10px">↻</button>
        </div>
        <div class="legend">
          <span><span class="tag s0">real</span> genuine container output</span>
          <span><span class="tag" style="opacity:.6">sim</span> simulated telemetry</span>
          <span><span style="color:var(--amber)">◈</span> detection fired</span>
        </div>
        <ul class="timeline" id="timeline"></ul>`}
      </div>
    </div>`;

  const sel = document.getElementById("ex-select");
  exercises.forEach((e) =>
    sel.appendChild(el(`<option value="${esc(e.id)}" ${e.id === state.exercise ? "selected" : ""}>${esc(e.id)} · ${esc(e.status)}</option>`)));
  sel.onchange = () => { state.exercise = sel.value; viewExercise(); };

  const scenario = await loadExerciseMeta();
  await initHmi();
  await initBattlefield();
  if (canSoc) await initSocStack();
  if (can("module:execute")) { await loadModuleSelect(scenario); await initAptPanel(); }
  if (can("scoring:read")) await buildScorePanel();
  if (isBlue) { await initSocConsole(); } else { await loadTimeline(); }

  bind("btn-run-mod", runModule);
  bind("btn-inject", doInject);
  bind("btn-ev", doEvidence);
  bind("btn-det", doDetection);
  bind("btn-report", showReport);
  bind("btn-end", endExercise);
  bind("btn-tl-refresh", loadTimeline);
}

// ---------------- Mission brief (what am I supposed to do?) --------------
const BRIEFS = {
  red: {
    title: "You are RED (attacker)",
    goal: "Compromise the target and complete the scenario's techniques.",
    steps: ["Pick a technique in the <strong>Attack console</strong> and launch it.",
            "Read the result: it shows what actually ran on the target host.",
            "Chain the next technique. Your actions generate the real logs blue must find."],
  },
  blue: {
    title: "You are BLUE (defender)",
    goal: "Detect what the attacker did, prove it with evidence, and attribute the technique.",
    steps: ["Open <strong>Alerts</strong> in the SOC console. That is your lead, not your answer.",
            "Switch to <strong>All activity</strong> and hunt the raw logs around it (try <span class='mono'>root</span>, <span class='mono'>/tmp</span>, <span class='mono'>shell</span>).",
            "Hit <strong>Use as evidence</strong> on a damning line, then attribute the ATT&amp;CK technique."],
  },
  purple: {
    title: "You are PURPLE (detection engineering)",
    goal: "Replay attacker behaviour and improve detection coverage.",
    steps: ["Launch a technique from the attack console.",
            "Check which rules fired and which did not (coverage gaps).",
            "Tune, replay, and compare before/after in the report."],
  },
  yellow: {
    title: "You are YELLOW (builder)",
    goal: "Stand up and harden the environment the other teams exercise in.",
    steps: ["Provision ranges and author or adjust scenarios.",
            "Harden the build; record what you changed as evidence.",
            "Hand a clean, documented environment to red and blue."],
  },
  green: {
    title: "You are GREEN (detection / automation)",
    goal: "Turn blue's findings into durable detections and automation.",
    steps: ["Replay a technique from the attack console.",
            "Build or tune a detection so it fires reliably.",
            "Compare coverage before/after in the report with purple."],
  },
  instructor: {
    title: "You are the INSTRUCTOR",
    goal: "Run the exercise, inject events, and grade the outcome.",
    steps: ["Launch techniques yourself, or let red drive.",
            "Use <strong>Inject</strong> to push a user report or escalation.",
            "End the exercise, then open the <strong>Report</strong> to score and export."],
  },
};

function missionBrief() {
  const b = BRIEFS[session.role] || BRIEFS.instructor;
  return `<div class="panel" style="border-color:rgba(76,159,255,.35)">
    <div class="phead">${esc(b.title)}</div>
    <div class="phelp"><strong>Goal:</strong> ${b.goal}</div>
    <ol style="margin:8px 0 0;padding-left:20px;font-size:12.5px;color:var(--muted);line-height:1.7">
      ${b.steps.map((s) => `<li>${s}</li>`).join("")}
    </ol></div>`;
}

// ---------------- Blue SOC console (log search) --------------------------
/* Each hunt says what it finds, so the buttons teach the investigation rather
   than just pasting a string into the box. */
const HUNTS = [
  ["root", "Processes running as uid 0"],
  ["/tmp", "Files dropped in a world-writable directory"],
  ["shell", "A shell spawned inside a service"],
  ["payload", "Suspicious file names"],
  ["secret", "Credential and secret access"],
  ["curl", "Download or exfiltration attempts"],
];

function socConsole() {
  return `
    <div class="row" style="justify-content:space-between;align-items:baseline">
      <h3 style="margin:0">② SOC console <span class="faint">log search</span></h3>
      <button class="ghost" id="btn-log-search" style="padding:5px 10px">↻ Refresh</button>
    </div>
    <div class="phelp" style="margin:2px 0 12px">
      This is the telemetry the environment produced. The attacker's own tooling
      is hidden, so work it out from the evidence, like a real SOC.
    </div>

    <div class="scope-bar" id="log-scope">
      <button class="chip" data-scope="detection">
        <span class="chip-dot warn"></span>Alerts<span class="chip-n" id="n-alerts">–</span>
      </button>
      <button class="chip active" data-scope="">
        <span class="chip-dot"></span>All activity<span class="chip-n" id="n-all">–</span>
      </button>
      <span class="faint" style="font-size:11.5px;margin-left:auto">Start with alerts, then widen</span>
    </div>

    <div class="search-row">
      <span class="search-ico" aria-hidden="true">⌕</span>
      <input id="log-q" placeholder="Search log text, host or event type…" autocomplete="off" />
      <button class="search-clear" id="log-clear" hidden aria-label="Clear search">×</button>
    </div>

    <div class="toolbar" style="margin:8px 0 10px">
      <select id="log-kind" style="max-width:170px"><option value="">Any event type</option></select>
      <select id="log-source" style="max-width:170px"><option value="">Any source</option></select>
      <button class="ghost" id="log-reset" hidden style="padding:5px 10px">Reset filters</button>
    </div>

    <div class="hunts">
      <span class="faint" style="font-size:11.5px">Hunt for:</span>
      ${HUNTS.map(([h, why]) =>
        `<button class="hunt" data-hunt="${esc(h)}" title="${esc(why)}">${esc(h)}</button>`).join("")}
    </div>

    <div class="siem">
      <div class="siem-bar">
        <div id="log-count" class="log-count"></div>
        <div class="histo" id="log-histo" title="Events over the exercise timeline"></div>
      </div>
      <div class="pivots" id="log-pivots"></div>
      <div class="loghead">
        <span>Time</span><span>Source</span><span>Event</span><span>Message</span>
      </div>
      <ul class="logtable" id="log-results"></ul>
    </div>`;
}

async function initSocConsole() {
  const q = document.getElementById("log-q");
  const kindSel = document.getElementById("log-kind");
  const srcSel = document.getElementById("log-source");

  try {
    const meta = await api("GET", `/exercises/${state.exercise}/log-sources`);
    (meta.kinds || []).forEach((k) => kindSel.appendChild(el(`<option value="${esc(k)}">${esc(k)}</option>`)));
    (meta.sources || []).forEach((s) => srcSel.appendChild(el(`<option value="${esc(s)}">${esc(s)}</option>`)));
  } catch (e) { /* meta is best-effort */ }

  kindSel.onchange = () => { syncScopeChips(); runLogSearch(); };
  srcSel.onchange = runLogSearch;

  let t;
  q.oninput = () => { clearTimeout(t); t = setTimeout(runLogSearch, 250); };
  q.onkeydown = (e) => {
    if (e.key === "Enter") { e.preventDefault(); clearTimeout(t); runLogSearch(); }
    if (e.key === "Escape") { q.value = ""; runLogSearch(); }
  };

  document.getElementById("log-clear").onclick = () => { q.value = ""; q.focus(); runLogSearch(); };
  document.getElementById("log-reset").onclick = () => {
    q.value = ""; kindSel.value = ""; srcSel.value = "";
    syncScopeChips(); runLogSearch();
  };

  // The alert / all-activity chips are the primary path; they drive the same
  // kind filter the dropdown does, so there is one source of truth.
  document.querySelectorAll("#log-scope .chip").forEach((c) => {
    c.onclick = () => { kindSel.value = c.dataset.scope; syncScopeChips(); runLogSearch(); };
  });

  document.querySelectorAll(".hunt").forEach((b) => {
    b.onclick = () => { q.value = b.dataset.hunt; runLogSearch(); };
  });
  bind("btn-log-search", async () => { await refreshScopeCounts(); await runLogSearch(); });

  await refreshScopeCounts();
  await runLogSearch();
}

function syncScopeChips() {
  const kind = document.getElementById("log-kind")?.value || "";
  document.querySelectorAll("#log-scope .chip").forEach((c) =>
    c.classList.toggle("active", c.dataset.scope === kind));
}

/* Blue should be able to see at a glance whether anything has fired yet. */
async function refreshScopeCounts() {
  try {
    const [alerts, all] = await Promise.all([
      api("GET", `/exercises/${state.exercise}/logs?kind=detection`),
      api("GET", `/exercises/${state.exercise}/logs`),
    ]);
    const a = document.getElementById("n-alerts");
    const t = document.getElementById("n-all");
    if (a) { a.textContent = alerts.count; a.classList.toggle("hot", alerts.count > 0); }
    if (t) t.textContent = all.count;
  } catch { /* counts are best-effort */ }
}

async function runLogSearch() {
  const p = new URLSearchParams();
  const q = document.getElementById("log-q")?.value.trim();
  const kind = document.getElementById("log-kind")?.value;
  const source = document.getElementById("log-source")?.value;
  if (q) p.set("q", q);
  if (kind) p.set("kind", kind);
  if (source) p.set("source", source);

  const filtered = Boolean(q || kind || source);
  const clearBtn = document.getElementById("log-clear");
  const resetBtn = document.getElementById("log-reset");
  if (clearBtn) clearBtn.hidden = !q;
  if (resetBtn) resetBtn.hidden = !filtered;
  syncScopeChips();

  try {
    const res = await api("GET", `/exercises/${state.exercise}/logs?` + p.toString());
    const ul = document.getElementById("log-results");
    const countEl = document.getElementById("log-count");

    const bits = [];
    if (q) bits.push(`matching <strong>${esc(q)}</strong>`);
    if (kind) bits.push(`of type <strong>${esc(kind)}</strong>`);
    if (source) bits.push(`from <strong>${esc(source)}</strong>`);
    countEl.innerHTML = `<strong>${res.count}</strong> event${res.count === 1 ? "" : "s"}`
      + (bits.length ? ` ${bits.join(", ")}` : "");

    renderHisto(res.results);
    renderPivots(res.results);

    ul.innerHTML = "";
    if (!res.results.length) {
      // Distinguish "your filter is too narrow" from "nothing has happened yet":
      // they need opposite actions from the analyst.
      ul.innerHTML = filtered
        ? `<li class="logempty">${emptyState("⌕", "No events match",
            "Nothing in this exercise matches that filter. Widen it with Reset filters, or try one of the hunts above.")}</li>`
        : `<li class="logempty">${emptyState("◷", "Nothing has happened yet",
            "The attacker has not acted in this exercise. Press Refresh once they do.")}</li>`;
      return;
    }
    res.results.forEach((ev) => ul.appendChild(logRow(ev, q)));
  } catch (e) { toast(e.message, "err"); }
}

/* Events bucketed over the window the results span - the "when did this spike"
   read every SIEM puts above its result list. */
function renderHisto(results) {
  const host = document.getElementById("log-histo");
  if (!host) return;
  if (results.length < 2) { host.innerHTML = ""; return; }
  const ts = results.map((e) => Date.parse(e.ts_utc)).filter(Number.isFinite);
  const min = Math.min(...ts), max = Math.max(...ts);
  const BUCKETS = 28;
  const span = Math.max(max - min, 1);
  const counts = new Array(BUCKETS).fill(0);
  ts.forEach((t) => {
    const i = Math.min(BUCKETS - 1, Math.floor(((t - min) / span) * BUCKETS));
    counts[i] += 1;
  });
  const peak = Math.max(...counts, 1);
  host.innerHTML = counts.map((c) =>
    `<span class="hbar" style="height:${Math.max(2, Math.round((c / peak) * 100))}%"
       title="${c} event${c === 1 ? "" : "s"}"></span>`).join("");
}

/* Clickable field summary: the pivot that turns a list of lines into an
   investigation ("which host is noisiest, what kind of event is this"). */
function renderPivots(results) {
  const host = document.getElementById("log-pivots");
  if (!host) return;
  const tally = (key) => {
    const m = new Map();
    results.forEach((e) => { const v = e[key]; if (v) m.set(v, (m.get(v) || 0) + 1); });
    return [...m.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
  };
  const group = (label, key, rows) => rows.length
    ? `<div class="pivot"><span class="pivot-h">${label}</span>${rows.map(([v, n]) =>
        `<button class="pivot-v" data-field="${key}" data-value="${esc(v)}">
           ${esc(v)}<span class="pivot-n">${n}</span></button>`).join("")}</div>`
    : "";
  host.innerHTML = group("Sources", "source", tally("source"))
                 + group("Event types", "kind", tally("kind"));
  host.querySelectorAll(".pivot-v").forEach((b) => {
    b.onclick = () => {
      const sel = document.getElementById(b.dataset.field === "source" ? "log-source" : "log-kind");
      if (sel) { sel.value = b.dataset.value; runLogSearch(); }
    };
  });
}

/* Highlight the matched term so the analyst can see WHY a line came back,
   rather than re-reading it to find the hit. Escaped first, so the mark is the
   only markup introduced. */
function highlight(text, needle) {
  const safe = esc(text);
  if (!needle) return safe;
  const pattern = esc(needle).replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  try {
    return safe.replace(new RegExp(pattern, "gi"), (hit) => `<mark>${hit}</mark>`);
  } catch { return safe; }
}

function logRow(ev, needle) {
  const p = ev.payload || {};
  const isAlert = ev.kind === "detection";
  const text = p.line || p.stderr || p.title || p.text || ev.kind;
  const sev = (p.severity || "").toLowerCase();
  const msg = isAlert
    ? `<strong class="alert-k">ALERT</strong> ${esc(p.title || "")}
       <span class="tag sev-${esc(sev)}">${esc(sev.toUpperCase())}</span>
       ${p.latency_s !== undefined ? `<span class="faint">MTTD ${esc(p.latency_s)}s</span>` : ""}`
    : `<span class="msg">${highlight(String(text), needle)}</span>`;

  const li = el(`<li class="logrow ${isAlert ? "det" : "out"}">
    <div class="lr">
      <span class="lr-t">${esc(ev.ts_utc.slice(11, 23))}</span>
      <span class="lr-s" title="${esc(ev.source || "")}">${esc(ev.source || "-")}</span>
      <span class="lr-k">${esc(ev.kind)}</span>
      <span class="lr-m">${msg}</span>
    </div>
    <div class="lr-actions">
      <button class="ghost use-ev">Use as evidence</button>
      <button class="ghost lr-expand">Raw event</button>
    </div>
    <pre class="lr-raw" hidden>${esc(JSON.stringify(ev, null, 2))}</pre>
  </li>`);

  const raw = li.querySelector(".lr-raw");
  const exp = li.querySelector(".lr-expand");
  exp.onclick = () => {
    raw.hidden = !raw.hidden;
    exp.textContent = raw.hidden ? "Raw event" : "Hide raw";
  };
  li.querySelector(".use-ev").onclick = async () => {
    const box = document.getElementById("ev-text");
    const desc = `${ev.source}: ${String(text).slice(0, 160)}`;
    if (box) { box.value = desc; box.focus(); }
    toast("Copied to the finding box. Review, then Submit.");
  };
  return li;
}

function bind(id, fn) {
  const el2 = document.getElementById(id);
  if (el2) el2.onclick = fn;
}

async function loadExerciseMeta() {
  const ex = await api("GET", `/exercises/${state.exercise}`);
  state.range = ex.range_id;
  const scenario = await api("GET", `/scenarios/${ex.scenario_id}`);
  const statusCls = ex.status === "running" ? "RUNNING" : "";
  document.getElementById("ex-meta").innerHTML = `
    <div class="row" style="justify-content:space-between;align-items:flex-start">
      <div><div class="phead" style="font-size:15px">${esc(scenario.name)}</div>
        <div class="faint mono" style="font-size:11px">${esc(ex.id)}</div></div>
      <span class="badge ${statusCls}">${esc(ex.status)}</span>
    </div>
    <p style="margin:10px 0 12px">${esc(scenario.team_objective)}</p>
    <div class="kv">
      <dt>Techniques</dt><dd class="row" style="gap:5px">${(scenario.technique_ids || []).map(t => `<span class="tag tech">${esc(t)}</span>`).join("")}</dd>
      <dt>Objectives</dt><dd>${(scenario.objectives || []).map(o => `<span class="tag mode">${esc(o.role)} · ${o.points}pt</span>`).join(" ")}</dd>
    </div>`;
  return scenario;
}

// ---------------- OT process (HMI) readout --------------------------------
// When the virtual-PLC tier is enabled (CR_VPLC_ENABLED) an ICS water range
// runs a persistent soft PLC whose physics evolve in real time. This panel is
// that range's HMI: it polls the live process state and shows the tank level,
// pump/valve state and alarms updating on their own - so an attacker's write is
// visible as a physical consequence, not just a log line. It renders nothing
// (and does not poll) for ranges without a live process.
async function initHmi() {
  const box = document.getElementById("hmi-readout");
  if (!box || !state.range) return;
  async function tick() {
    let p;
    try { p = await api("GET", `/ranges/${state.range}/process`); }
    catch { return; }
    if (!p || !p.live) {
      box.innerHTML = "";
      if (hmiTimer) { clearInterval(hmiTimer); hmiTimer = null; }
      return;
    }
    renderHmi(box, p);
  }
  await tick();
  if (!hmiTimer) hmiTimer = setInterval(tick, 2500);
}

function renderHmi(box, p) {
  const lvl = Math.max(0, Math.min(100, Number(p.tank_level_pct) || 0));
  const sp = Number(p.level_setpoint_pct);
  const alarm = p.high_level_alarm || p.low_level_alarm;
  const barColor = alarm ? "var(--amber, #d97706)"
    : lvl >= 85 ? "var(--amber, #d97706)" : "var(--green, #16a34a)";
  const chip = (on, onTxt, offTxt) =>
    `<span class="tag ${on ? "s0" : ""}" style="${on ? "" : "opacity:.6"}">${on ? onTxt : offTxt}</span>`;
  const alarms = [];
  if (p.high_level_alarm) alarms.push("HIGH LEVEL");
  if (p.low_level_alarm) alarms.push("LOW LEVEL");
  box.innerHTML = `
    <div class="panel" style="${alarm ? "border-color:var(--amber,#d97706)" : ""}">
      <div class="row" style="justify-content:space-between;align-items:baseline">
        <div class="phead">🏭 Live process — HMI <span class="tag mode">${esc(p.sector || "ot")}</span></div>
        <span class="faint mono" style="font-size:11px">${esc(p.protocol || "")} · ${esc(p.endpoint || "")}</span>
      </div>
      <div class="phelp">A real soft PLC is driving this process. Values update on their own; an unauthorized write shows up here as physical motion.</div>
      <div style="margin:10px 0 4px;display:flex;justify-content:space-between;font-size:12px">
        <span>Tank level</span>
        <span class="mono"><strong>${lvl}%</strong>${Number.isFinite(sp) ? ` <span class="faint">/ sp ${sp}%</span>` : ""}</span>
      </div>
      <div style="position:relative;height:16px;border-radius:8px;background:var(--panel-2,#f1f5f9);overflow:hidden;border:1px solid var(--border,#e2e8f0)">
        <div style="height:100%;width:${lvl}%;background:${barColor};transition:width .4s ease"></div>
        ${Number.isFinite(sp) ? `<div style="position:absolute;top:0;bottom:0;left:${Math.max(0, Math.min(100, sp))}%;width:2px;background:var(--text,#334155);opacity:.5"></div>` : ""}
      </div>
      <div class="row" style="gap:6px;margin-top:10px;flex-wrap:wrap">
        ${chip(p.pump_run, "PUMP ON", "pump off")}
        ${chip(p.discharge_valve, "VALVE OPEN", "valve shut")}
        ${Number.isFinite(Number(p.pump_speed_pct)) ? `<span class="tag">speed ${Number(p.pump_speed_pct)}%</span>` : ""}
        ${alarms.length ? `<span class="tag" style="background:var(--amber,#d97706);color:#fff">⚠ ${alarms.join(" · ")}</span>` : `<span class="tag s0">nominal</span>`}
        ${Number.isFinite(Number(p.uptime_s)) ? `<span class="faint mono" style="font-size:11px;margin-left:auto">up ${Number(p.uptime_s)}s</span>` : ""}
      </div>
    </div>`;
}

// ---------------- Battlefield / digital-twin operational picture ----------
// A live 2.5D board of the range topology, laid out by Purdue (and mission)
// zone, with the real exercise feeds overlaid: attack propagation down the
// kill chain, defensive containment, and system impact. Polls the aggregated
// snapshot and redraws. Renders nothing for an exercise with no topology.
const BF_STATUS = {
  adversary:  { fill: "#b91c1c", stroke: "#ef4444", text: "#fff", label: "adversary" },
  contained:  { fill: "#334155", stroke: "#16a34a", text: "#e2e8f0", label: "contained" },
  compromised:{ fill: "#dc2626", stroke: "#f87171", text: "#fff", label: "compromised" },
  recon:      { fill: "#b45309", stroke: "#f59e0b", text: "#fff", label: "recon" },
  degraded:   { fill: "#a16207", stroke: "#eab308", text: "#fff", label: "degraded" },
  offline:    { fill: "#111827", stroke: "#ef4444", text: "#fca5a5", label: "offline" },
  defending:  { fill: "#1d4ed8", stroke: "#60a5fa", text: "#fff", label: "defending" },
  nominal:    { fill: "#1e293b", stroke: "#475569", text: "#cbd5e1", label: "nominal" },
};
const BF_ROLE_ICON = {
  adversary: "☠", controller: "⚙", hmi: "🖥", ops: "🗄", sensor: "🛡", host: "▢",
};

async function initBattlefield() {
  const wrap = document.getElementById("battlefield-wrap");
  if (!wrap || !state.exercise) return;
  async function tick() {
    let bf;
    try { bf = await api("GET", `/exercises/${state.exercise}/battlefield`); }
    catch { return; }
    if (!bf || !bf.nodes || !bf.nodes.length) {
      wrap.innerHTML = "";
      if (bfTimer) { clearInterval(bfTimer); bfTimer = null; }
      return;
    }
    renderBattlefield(wrap, bf);
  }
  await tick();
  if (!bfTimer) bfTimer = setInterval(tick, 3000);
}

function renderBattlefield(wrap, bf) {
  const W = 960, PAD = 16, bandH = 92, labelW = 132;
  const bands = bf.zones || [];
  const H = Math.max(bandH, bands.length * bandH) + PAD * 2;
  const zoneY = {};
  bands.forEach((z, i) => { zoneY[z.zone] = PAD + i * bandH + bandH / 2; });

  // Position nodes within their band.
  const pos = {};
  const byZone = {};
  bf.nodes.forEach((n) => { (byZone[n.zone] = byZone[n.zone] || []).push(n); });
  Object.entries(byZone).forEach(([zone, ns]) => {
    const y = zoneY[zone] != null ? zoneY[zone] : H / 2;
    const usable = W - labelW - PAD * 2;
    ns.forEach((n, i) => {
      const step = usable / (ns.length + 1);
      pos[n.id] = { x: labelW + PAD + step * (i + 1), y };
    });
  });

  const linkSvg = (bf.links || []).map((l) => {
    const a = pos[l.source], b = pos[l.target];
    if (!a || !b) return "";
    const cls = `bf-link bf-${l.state}`;
    return `<line class="${cls}" x1="${a.x}" y1="${a.y}" x2="${b.x}" y2="${b.y}" />`;
  }).join("");

  const nodeSvg = bf.nodes.map((n) => {
    const p = pos[n.id]; if (!p) return "";
    const s = BF_STATUS[n.status] || BF_STATUS.nominal;
    const w = 118, h = 42, x = p.x - w / 2, y = p.y - h / 2;
    const icon = BF_ROLE_ICON[n.role] || "▢";
    const pulse = (n.status === "compromised" || n.status === "offline" || n.status === "adversary");
    return `<g class="bf-node${pulse ? " bf-pulse" : ""}">
      <rect x="${x + 4}" y="${y + 5}" width="${w}" height="${h}" rx="7" fill="#000" opacity="0.18" />
      <rect x="${x}" y="${y}" width="${w}" height="${h}" rx="7" fill="${s.fill}" stroke="${s.stroke}" stroke-width="1.5" />
      <text x="${x + 11}" y="${y + 26}" font-size="16" fill="${s.text}">${icon}</text>
      <text x="${x + 30}" y="${y + 18}" font-size="12" font-weight="600" fill="${s.text}">${esc(n.name).slice(0, 13)}</text>
      <text x="${x + 30}" y="${y + 33}" font-size="9.5" fill="${s.text}" opacity="0.85">${esc(s.label)}${n.detail ? " · " + esc(n.detail).slice(0, 16) : ""}</text>
    </g>`;
  }).join("");

  const bandSvg = bands.map((z) => {
    const y = zoneY[z.zone] - bandH / 2;
    return `<g>
      <rect x="${PAD}" y="${y + 6}" width="${W - PAD * 2}" height="${bandH - 12}" rx="8"
            fill="var(--panel-2,#0f172a)" opacity="0.5" />
      <text x="${PAD + 12}" y="${zoneY[z.zone] + 4}" font-size="11" font-weight="600"
            fill="var(--faint,#94a3b8)">${esc(z.label)}</text>
    </g>`;
  }).join("");

  const sm = bf.summary || {};
  const badge = (txt, kind) => `<span class="tag ${kind}">${txt}</span>`;
  const summary = [
    sm.techniques && sm.techniques.length ? badge(`${sm.techniques.length} technique(s)`, "tech") : "",
    sm.detections ? badge(`${sm.detections} detection(s)`, "s0") : "",
    sm.contained ? badge("SOAR contained", "s0") : "",
    sm.impact ? `<span class="tag" style="background:#dc2626;color:#fff">⚠ system impact</span>`
      : sm.degraded ? `<span class="tag" style="background:#a16207;color:#fff">degraded</span>` : "",
  ].filter(Boolean).join(" ");

  wrap.innerHTML = `
    <div class="panel bf-panel">
      <div class="row" style="justify-content:space-between;align-items:baseline">
        <div class="phead">🗺 Battlefield — digital twin
          <span class="tag mode">${esc(bf.topology_name || "topology")}</span></div>
        <div class="row" style="gap:6px">${summary}</div>
      </div>
      <div class="phelp">Live operational picture: the modelled estate by Purdue zone, with attack
        propagation (red, animated), SOC detections, SOAR containment (green), and system impact overlaid.</div>
      <div class="bf-board">
        <svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="xMidYMid meet" role="img"
             aria-label="Battlefield topology">
          ${bandSvg}${linkSvg}${nodeSvg}
        </svg>
      </div>
      <div class="legend bf-legend">
        <span><i class="bf-sw" style="background:#dc2626"></i> compromised</span>
        <span><i class="bf-sw" style="background:#a16207"></i> degraded</span>
        <span><i class="bf-sw" style="background:#111827;border-color:#ef4444"></i> offline</span>
        <span><i class="bf-sw" style="background:#1d4ed8"></i> defending</span>
        <span><i class="bf-sw" style="background:#334155;border-color:#16a34a"></i> contained</span>
        <span><span class="bf-line-key"></span> attack path</span>
      </div>
    </div>`;
}

// ---------------- SOC stack: SOAR + NDR + IOC hunt (Phase 5) --------------
async function initSocStack() {
  const box = document.getElementById("soc-stack");
  if (!box || !state.exercise) return;
  async function tick() {
    let soar, ndr, hunt;
    try {
      [soar, ndr, hunt] = await Promise.all([
        api("GET", `/exercises/${state.exercise}/soar`),
        api("GET", `/exercises/${state.exercise}/ndr`),
        api("GET", `/exercises/${state.exercise}/ioc-hunt`),
      ]);
    } catch { return; }
    renderSocStack(box, soar, ndr, hunt);
  }
  await tick();
  if (!socTimer) socTimer = setInterval(tick, 4000);
}

function renderSocStack(box, soar, ndr, hunt) {
  const runs = (soar && soar.runs) || [];
  const sm = (soar && soar.summary) || {};
  const nt = (ndr && ndr.totals) || {};
  const anomalies = (ndr && ndr.anomalies) || [];
  const hits = hunt || [];

  const soarHtml = runs.length ? `
    <table class="mini"><thead><tr><th>Playbook</th><th>Sev</th><th>MTTR</th><th>Actions</th></tr></thead>
    <tbody>${runs.slice(0, 6).map((r) => `<tr>
      <td class="mono">${esc(r.playbook_id || "")}</td>
      <td><span class="tag ${r.severity === "high" || r.severity === "critical" ? "" : "s0"}">${esc(r.severity || "")}</span></td>
      <td class="mono">${r.mttr_s != null ? r.mttr_s + "s" : "—"}</td>
      <td class="faint" style="font-size:11px">${esc((r.actions || []).map((a) => typeof a === "string" ? a : (a.label || a.type || "")).join(", ")).slice(0, 48)}</td>
    </tr>`).join("")}</tbody></table>
    <div class="faint" style="font-size:11px;margin-top:4px">${runs.length} run(s)${sm.mttr_avg_s != null ? ` · mean MTTR ${sm.mttr_avg_s}s` : ""}${sm.mttr_best_s != null ? ` · best ${sm.mttr_best_s}s` : ""}</div>`
    : `<div class="faint" style="font-size:12px">No automated responses fired yet.</div>`;

  const ndrHtml = `
    <div class="row" style="gap:6px;flex-wrap:wrap;margin:4px 0">
      <span class="tag">${nt.protocols || 0} protocols</span>
      <span class="tag">${nt.operations || 0} ops</span>
      <span class="tag">${nt.writes || 0} writes</span>
      <span class="tag">${nt.captures || 0} captures</span>
      <span class="tag ${anomalies.length ? "" : "s0"}">${anomalies.length} anomaly(ies)</span>
    </div>
    ${anomalies.length ? `<ul class="mini-list">${anomalies.slice(0, 4).map((a) =>
      `<li><span class="tag" style="background:${a.severity === "high" ? "#dc2626" : "#a16207"};color:#fff">${esc(a.severity || "")}</span> <span class="mono">${esc(a.protocol || "")}</span> ${esc(a.signal || a.technique_id || "")}</li>`).join("")}</ul>` : ""}`;

  const iocHtml = hits.length ? `<ul class="mini-list">${hits.slice(0, 5).map((h) =>
      `<li><span class="mono">${esc(h.ioc ? h.ioc.value : "")}</span>
        <span class="faint">×${h.event_count || 1}</span>
        ${h.ioc && h.ioc.severity ? `<span class="tag ${h.ioc.severity === "high" || h.ioc.severity === "critical" ? "" : "s0"}">${esc(h.ioc.severity)}</span>` : ""}</li>`).join("")}</ul>`
    : `<div class="faint" style="font-size:12px">No known indicators matched the timeline.</div>`;

  box.innerHTML = `
    <div class="soc-sub"><div class="soc-sub-h">⚡ SOAR auto-response</div>${soarHtml}</div>
    <div class="soc-sub"><div class="soc-sub-h">📡 NDR</div>${ndrHtml}</div>
    <div class="soc-sub"><div class="soc-sub-h">🔎 IOC hunt</div>${iocHtml}</div>`;
}

async function loadModuleSelect(scenario) {
  // Only signed modules can be launched; the server refuses the rest. With a
  // large imported catalog, listing thousands of disabled options would bury
  // the runnable ones, so the launch dropdown shows signed modules only. The
  // imported/unsigned content is reviewable in the Catalog.
  const mods = (await api("GET", "/modules")).filter((m) => m.signed !== false);
  const inScenario = new Set(scenario.module_ids || []);
  const sel = document.getElementById("mod-select");
  sel.innerHTML = "";
  mods.sort((a, b) => (inScenario.has(b.id) ? 1 : 0) - (inScenario.has(a.id) ? 1 : 0));
  mods.forEach((mm) => {
    const star = inScenario.has(mm.id) ? "★ " : "";
    // Options are plain text, so the real/sim call is carried in a prefix glyph.
    const run = moduleIsRealCapable(mm) ? "⚡ real" : "◦ sim";
    const label = `${star}${run} · ${esc(mm.name)} [${esc(mm.safety_class)}/${esc(mm.platform)}]`;
    sel.appendChild(el(`<option value="${esc(mm.id)}">${label}</option>`));
  });

  // One live line that reflects whether Docker is actually connected, since a
  // real-capable module still simulates when it is not.
  const note = document.getElementById("exec-mode-note");
  if (note) {
    note.innerHTML = execState.real
      ? `<div class="mode-note ok">⚡ Docker connected — <strong>real</strong> modules execute for real. Windows modules still simulate.</div>`
      : `<div class="mode-note warn">◦ Docker not connected — <strong>every</strong> module will simulate, including the real-capable ones. Start Docker and restart the server for real execution.</div>`;
  }
}

async function runModule() {
  try {
    const mid = document.getElementById("mod-select").value;
    const res = await api("POST", `/exercises/${state.exercise}/modules`, { module_id: mid });
    const how = res.real ? `ran for real via ${res.adapter}` : "simulated";
    const det = res.detections_fired ? `, ${res.detections_fired} detection(s) fired` : "";
    toast(`${res.executed} ${how} → ${res.events_recorded} events${det}`);
    const out = document.getElementById("attack-result");
    if (out) {
      const s = res.summary || {};
      out.innerHTML = `<div class="detline" style="border-left-color:var(--green)">
        <div><strong>${res.real ? "✓ Executed for real" : "✓ Simulated"}</strong>
          ${res.real ? `<span class="tag s0">real</span>` : `<span class="tag">sim</span>`}
          <span class="tag tech">${(res.techniques || []).join(", ")}</span></div>
        <div class="faint" style="font-size:11.5px;margin-top:3px">
          ${res.real ? `Ran on ${esc(s.image || "target")} (exit ${esc(String(s.exit_code))}, ${esc(String(s.duration_s))}s). ` : ""}
          Generated <strong>${res.events_recorded}</strong> log event(s);
          <strong>${res.detections_fired || 0}</strong> detection(s) fired.
          ${res.detections_fired ? "Blue can now see the alert." : "Blue must find this in the raw logs."}
        </div></div>`;
    }
    await loadTimeline();
  } catch (e) { toast(e.message, "err"); }
}

// ---- Adversary (APT) emulation in the attack console --------------------
async function initAptPanel() {
  const sel = document.getElementById("apt-select");
  if (!sel) return;
  try {
    const profs = await api("GET", "/apt-profiles");
    sel.innerHTML = profs.map(p =>
      `<option value="${esc(p.id)}">${esc(p.name)} — ${p.coverage_pct}% · ${p.runnable_modules} steps${p.matrix === "ics" ? " · OT" : ""}</option>`).join("");
  } catch { sel.innerHTML = `<option value="">(profiles unavailable)</option>`; }
  bind("btn-apt-run", runAptCampaign);
  bind("btn-apt-rand", runRandomTtp);
}

async function _runStepsSequentially(steps, label) {
  const out = document.getElementById("apt-result");
  if (!steps.length) { toast("No runnable steps for that selection", "err"); return; }
  let fired = 0;
  for (let i = 0; i < steps.length; i++) {
    const s = steps[i];
    if (out) out.innerHTML = `<div class="detline"><strong>${esc(label)}</strong>
      <div class="faint" style="margin-top:3px">Running ${i + 1}/${steps.length}: ${esc(s.id)} (${esc((s.technique_ids || []).join(", "))})…</div></div>`;
    try {
      const res = await api("POST", `/exercises/${state.exercise}/modules`, { module_id: s.id });
      fired += res.detections_fired || 0;
    } catch (e) { /* keep going; some steps may be gated */ }
  }
  if (out) out.innerHTML = `<div class="detline" style="border-left-color:var(--green)">
    <strong>✓ ${esc(label)} complete</strong>
    <div class="faint" style="margin-top:3px">Ran ${steps.length} step(s); ${fired} detection(s) fired across the campaign.</div></div>`;
  toast(`${label}: ${steps.length} step(s) executed`);
  await loadTimeline();
}

async function runAptCampaign() {
  const pid = document.getElementById("apt-select").value;
  if (!pid) return;
  try {
    const plan = await api("POST", "/apt/campaign", { profile_id: pid });
    if (!confirm(`Run ${plan.profile.name} — ${plan.steps.length} technique(s) in sequence?`)) return;
    await _runStepsSequentially(plan.steps, plan.profile.name + " campaign");
  } catch (e) { toast(e.message, "err"); }
}

async function runRandomTtp() {
  const n = parseInt(document.getElementById("apt-rand-n").value, 10) || 3;
  try {
    const res = await api("POST", "/apt/randomize", { count: n });
    await _runStepsSequentially(res.modules, `Randomized ${res.modules.length}-TTP burst`);
  } catch (e) { toast(e.message, "err"); }
}

async function doInject() {
  try {
    const text = document.getElementById("inject-text").value;
    if (!text) return;
    await api("POST", `/exercises/${state.exercise}/injects`, { text });
    document.getElementById("inject-text").value = "";
    toast("Inject published");
    await loadTimeline();
  } catch (e) { toast(e.message, "err"); }
}

async function doEvidence() {
  try {
    const description = document.getElementById("ev-text").value;
    if (!description) return;
    const r = await api("POST", `/exercises/${state.exercise}/evidence`, { description });
    document.getElementById("ev-text").value = "";
    toast(`Evidence ${r.id} (hash ${r.integrity_hash.slice(0, 10)}…)`);
    await loadTimeline();
  } catch (e) { toast(e.message, "err"); }
}

async function doDetection() {
  try {
    const technique_id = document.getElementById("det-tech").value || "T1059";
    const verdict = document.getElementById("det-verdict").value;
    await api("POST", `/exercises/${state.exercise}/detections`,
      { technique_id, verdict, rule_version: "v1", latency_s: 30 });
    toast(`Detection recorded: ${technique_id} ${verdict}`);
    await loadTimeline();
  } catch (e) { toast(e.message, "err"); }
}

const DERIVED_DIMS = ["red_execution", "detection"];
const MANUAL_DIMS = ["investigation", "response", "collaboration"];

async function buildScorePanel() {
  const p = document.getElementById("score-panel");
  let derived = { detection: 0, red_execution: 0, _detail: {} };
  try { derived = await api("GET", `/exercises/${state.exercise}/derived-scores`); } catch { /* none yet */ }
  const d = derived._detail || {};
  const mttd = d.mean_mttd_s == null ? "-" : `${d.mean_mttd_s}s`;

  const derivedRows = DERIVED_DIMS.map((dim) =>
    `<div class="row" style="justify-content:space-between;margin-bottom:6px">
      <label style="color:var(--muted)">${dim} <span class="tag" style="font-size:10px">auto</span></label>
      <span class="mono" id="scv-${dim}" style="color:var(--green)">${derived[dim] ?? 0}</span></div>`
  ).join("");

  const manualRows = MANUAL_DIMS.map((dim) =>
    `<div class="row" style="justify-content:space-between;margin-bottom:6px">
      <label style="color:var(--muted)">${dim}</label>
      <input type="range" min="0" max="100" value="70" id="sc-${dim}" style="flex:1;margin:0 10px" />
      <span class="mono" id="scv-${dim}">70</span></div>`
  ).join("");

  p.innerHTML = derivedRows +
    `<p class="muted" style="font-size:11px;margin:2px 0 8px">Detection &amp; red-execution are
      derived from the timeline - coverage ${((d.coverage ?? 0) * 100).toFixed(0)}% ·
      log-fidelity ${((d.log_fidelity ?? 0) * 100).toFixed(0)}% · mean MTTD ${mttd}.</p>` +
    manualRows +
    `<button class="act" id="btn-score" style="margin-top:8px">Compute score</button>
     <div id="score-out" style="margin-top:12px"></div>`;
  MANUAL_DIMS.forEach((dim) => {
    const r = document.getElementById(`sc-${dim}`);
    r.oninput = () => { document.getElementById(`scv-${dim}`).textContent = r.value; };
  });
  document.getElementById("btn-score").onclick = computeScore;
}

async function computeScore() {
  try {
    const raw = {};
    MANUAL_DIMS.forEach((dim) => { raw[dim] = Number(document.getElementById(`sc-${dim}`).value); });
    const res = await api("POST", `/exercises/${state.exercise}/score`, { raw_scores: raw });
    const derivedSet = new Set((res.derived || {}).dimensions || []);
    const bars = res.dimensions.map((dd) => {
      const auto = derivedSet.has(dd.dimension) ? '<span class="tag" style="font-size:10px">auto</span>' : "";
      return `<div style="margin:6px 0"><div class="row" style="justify-content:space-between">
        <span class="muted">${dd.dimension} (×${dd.weight}) ${auto}</span><span class="mono">${dd.contribution}</span></div>
       <div class="bar"><span style="width:${dd.raw}%"></span></div></div>`;
    }).join("");
    document.getElementById("score-out").innerHTML =
      `<div class="row" style="justify-content:space-between"><h4>Total: ${res.total}</h4>
       <span class="muted">weighted ${res.weighted_before_penalty}</span></div>${bars}`;
    toast(`Score ${res.total}`);
  } catch (e) { toast(e.message, "err"); }
}

async function loadTimeline() {
  // Blue works from the SOC console instead of the raw timeline; refresh that.
  if (!document.getElementById("timeline")) {
    if (document.getElementById("log-results")) await runLogSearch();
    return;
  }
  const events = await api("GET", `/exercises/${state.exercise}/timeline`);
  const ul = document.getElementById("timeline");
  ul.innerHTML = "";
  events.slice().reverse().forEach((ev) => {
    const p = ev.payload || {};
    const tech = ev.technique_id ? `<span class="tag tech">${esc(ev.technique_id)}</span>` : "";
    const realTag = p.real === true ? '<span class="tag s0">real</span>'
      : (p.real === false ? '<span class="tag" style="opacity:.6">sim</span>' : "");
    let extra = "";
    let kindHtml = `<span class="kind">${esc(ev.kind)}</span>`;
    if (ev.kind === "process-output" && p.line) {
      extra = `<div class="logline">${esc(p.line)}</div>`;
    } else if (ev.kind === "process-stderr" && p.stderr) {
      extra = `<div class="logline" style="color:var(--amber)">${esc(p.stderr)}</div>`;
    } else if (ev.kind === "ttp-exec" && p.image) {
      extra = `<div class="mono muted" style="font-size:11px">${esc(p.image)} · exit ${esc(p.exit_code)} · ${esc(p.duration_s)}s</div>`;
    } else if (ev.kind === "detection") {
      kindHtml = `<span class="kind" style="color:var(--amber)">◈ detection</span>`;
      const sev = (p.severity || "").toUpperCase();
      extra = `<div class="detline"><strong>${esc(p.rule_id)}</strong> · ${esc(p.title)}
        <span class="tag ${p.basis === "log" ? "s0" : ""}">${esc(p.basis)}</span>
        <span class="muted">${esc(sev)} · MTTD ${esc(p.latency_s)}s</span></div>`;
    }
    const liClass = ev.kind === "detection" ? "det"
      : (ev.kind === "process-output" ? "out" : "");
    ul.appendChild(el(`<li class="${liClass}">
      <div class="ts">${esc(ev.ts_utc.slice(11, 23))} · ${esc(ev.source)}</div>
      <div>${kindHtml} ${tech} ${realTag}
        <span class="faint">- ${esc(ev.actor || "")}</span></div>
      ${extra}
    </li>`));
  });
  if (!events.length) ul.innerHTML = `<li class="faint" style="padding-left:0">No activity yet - run a module to populate the timeline.</li>`;
}

async function endExercise() {
  try {
    await api("POST", `/exercises/${state.exercise}/end`, {});
    toast("Exercise ended, evidence locked");
    await viewExercise();
  } catch (e) { toast(e.message, "err"); }
}

async function showReport() {
  try {
    const rep = await api("GET", `/exercises/${state.exercise}/report`);
    const m = $main();
    const cov = rep.coverage;
    const exid = state.exercise;
    m.innerHTML = `<div class="toolbar"><button class="ghost" id="back">← Back</button>
      <h2 style="margin:0;flex:1">After-action report</h2>
      <span class="faint" style="font-size:12px">Export:</span>
      <button class="ghost" data-dl="report.docx">DOCX</button>
      <button class="ghost" data-dl="report.html">PDF/HTML</button>
      <button class="ghost" data-dl="report.csv">CSV</button>
      <button class="ghost" data-dl="report.json">JSON</button></div>
      <div class="card"><h4>${esc(rep.scenario.name)} · ${esc(rep.scenario.mode)}</h4>
        <p class="mono muted">${esc(rep.exercise_id)} · ${esc(rep.status)}</p>
        <div class="kv">
          <dt>Expected techniques</dt><dd>${(cov.expected || []).join(", ") || "-"}</dd>
          <dt>Observed</dt><dd>${(cov.observed || []).join(", ") || "-"}</dd>
          <dt>Detected</dt><dd>${(cov.detected || []).join(", ") || "-"}</dd>
          <dt>Coverage gaps</dt><dd style="color:var(--red)">${(cov.gaps || []).join(", ") || "none"}</dd>
          <dt>Timeline events</dt><dd>${rep.timeline_events}</dd>
          <dt>Evidence items</dt><dd>${rep.evidence_count}</dd>
          <dt>Score</dt><dd>${rep.score ? rep.score.total : "not scored"}</dd>
        </div></div>
      <h3>Framework alignment <span class="faint" style="font-size:11px;text-transform:none">(curated crosswalk from ATT&amp;CK)</span></h3>
      <div class="card">${fwBlock(rep.framework_coverage || {})}</div>
      <h3>Recommendations</h3>
      <div class="card"><ul>${(rep.recommendations || []).map(r => `<li>${esc(r)}</li>`).join("")}</ul></div>
      <h3>Raw report JSON</h3><pre>${esc(JSON.stringify(rep, null, 2))}</pre>`;
    document.getElementById("back").onclick = () => switchView("exercise");
    m.querySelectorAll("[data-dl]").forEach((b) => {
      b.onclick = () => downloadFile(`/exercises/${exid}/${b.dataset.dl}`,
                                     `cyberrange-${b.dataset.dl}`);
    });
  } catch (e) { toast(e.message, "err"); }
}

function fwBlock(fw) {
  const row = (label, items) =>
    `<div style="margin:8px 0"><div class="muted" style="font-size:12px;margin-bottom:4px">${label}</div>
      <div class="row">${(items || []).map(x => `<span class="tag">${esc(x)}</span>`).join("") || '<span class="faint">none</span>'}</div></div>`;
  return row("NIST CSF 2.0 functions", fw.nist_csf) +
         row("NICE work roles", fw.nice) +
         row("CIS Controls v8", fw.cis) +
         row("NSA CAE Knowledge Units", fw.cae);
}

async function downloadFile(path, filename) {
  try {
    const res = await fetch("/api" + path,
      { headers: session.token ? { Authorization: "Bearer " + session.token } : {} });
    if (!res.ok) { toast("Export failed", "err"); return; }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url; a.download = filename;
    document.body.appendChild(a); a.click(); a.remove();
    URL.revokeObjectURL(url);
    toast(`Downloaded ${filename}`);
  } catch (e) { toast(e.message, "err"); }
}

// ---------------- Reference view ----------------
async function viewReference() {
  const m = $main();
  const [ref, tactics, topos, roles, fw] = await Promise.all([
    api("GET", "/reference"), api("GET", "/tactics"), api("GET", "/topologies"),
    api("GET", "/roles"), api("GET", "/frameworks"),
  ]);
  const fwt = fw.techniques || {};
  m.innerHTML = `
    <h3>Roles &amp; permissions - what each role can do</h3>
    <div class="role-matrix">${roles.map(r => `<div class="card">
      <div class="row" style="justify-content:space-between">
        <h4>${esc(r.role)}</h4>
        <span class="tag">${r.permissions.length} permissions</span></div>
      <p>${esc(r.summary)}</p>
      <div class="perm-list">${r.capabilities.map(c => `<span class="tag">${esc(c)}</span>`).join("")}</div>
    </div>`).join("")}</div>
    <h3>ATT&CK coverage (${tactics.length} techniques)</h3>
    <table><thead><tr><th>Tactic</th><th>ATT&CK</th><th>Lab behavior</th><th>Expected evidence</th></tr></thead>
      <tbody>${tactics.map(t => `<tr><td>${esc(t.tactic)}</td><td class="mono">${esc(t.attack)}</td>
        <td>${esc(t.lab_behavior)}</td><td class="muted">${esc(t.expected_evidence)}</td></tr>`).join("")}</tbody></table>
    <h3>Framework alignment <span class="faint" style="font-size:11px;text-transform:none">(curated crosswalk from ATT&amp;CK to ${esc(fw.frameworks.nist_csf.name)}, NICE, CIS v8, NSA CAE)</span></h3>
    <div class="table-wrap"><table><thead><tr><th>ATT&CK</th><th>NIST CSF</th><th>NICE work roles</th><th>CIS Controls</th><th>NSA CAE KUs</th></tr></thead>
      <tbody>${Object.keys(fwt).sort().map(tid => { const e = fwt[tid]; return `<tr>
        <td class="mono">${esc(tid)}</td>
        <td>${(e.nist_csf||[]).map(x=>`<span class="tag">${esc(x)}</span>`).join(" ")}</td>
        <td class="muted">${(e.nice||[]).join(", ")}</td>
        <td class="muted">${(e.cis||[]).join(", ")}</td>
        <td class="muted">${(e.cae||[]).join(", ")}</td></tr>`; }).join("")}</tbody></table></div>
    <p class="faint" style="font-size:11.5px">${esc(fw._note)}</p>
    <h3>Scoring dimensions</h3>
    <table><thead><tr><th>Dimension</th><th>Weight</th><th>Metrics</th></tr></thead>
      <tbody>${ref.scoring_dimensions.map(d => `<tr><td>${esc(d.label)}</td>
        <td class="mono">${(d.weight * 100).toFixed(0)}%</td><td class="muted">${esc(d.metrics)}</td></tr>`).join("")}</tbody></table>
    <h3>Module safety classes</h3>
    <table><thead><tr><th>Class</th><th>Name</th><th>Description</th><th>Approval</th></tr></thead>
      <tbody>${ref.safety_classes.map(s => `<tr><td class="mono">${esc(s.class)}</td><td>${esc(s.name)}</td>
        <td class="muted">${esc(s.description)}</td><td>${esc(s.approval)}</td></tr>`).join("")}</tbody></table>
    <h3>Detection stack (MVP)</h3>
    <table><thead><tr><th>Layer</th><th>Choice</th></tr></thead>
      <tbody>${ref.detection_stack.map(s => `<tr><td>${esc(s.layer)}</td><td class="muted">${esc(s.choice)}</td></tr>`).join("")}</tbody></table>
    <h3>Topology templates</h3>
    <div class="grid">${topos.map(t => `<div class="card"><h4>${esc(t.name)}</h4>
      <p class="mono muted">${esc(t.id)} · egress ${esc(t.egress)}</p><p>${esc(t.description)}</p>
      <p class="muted">VMs: ${t.vms.map(v => v.name).join(", ")}</p></div>`).join("")}</div>
    <h3>Lifecycle states</h3>
    <p class="mono">${ref.lifecycle_states.join("  →  ")}</p>`;
}

// ---------------- Audit view ----------------
async function viewAudit() {
  const m = $main();
  const log = await api("GET", "/audit?limit=200");
  m.innerHTML = `
    <table><thead><tr><th>Time (UTC)</th><th>Actor</th><th>Role</th><th>Action</th><th>Target</th><th>Detail</th></tr></thead>
    <tbody>${log.map(a => `<tr><td class="mono muted">${esc((a.ts_utc || "").slice(11, 23))}</td>
      <td>${esc(a.actor)}</td><td><span class="tag">${esc(a.role)}</span></td>
      <td class="mono">${esc(a.action)}</td><td class="mono muted">${esc(a.target)}</td>
      <td class="muted">${esc(a.detail || "")}</td></tr>`).join("")}</tbody></table>
    ${log.length ? "" : '<p class="muted">No audit entries yet.</p>'}`;
}

// ---------------- Admin panel (user provisioning) ----------------
const ROLE_OPTS = ["red", "blue", "purple", "yellow", "green", "instructor", "solo", "security_leader", "admin"];

async function viewAdmin() {
  const m = $main();
  if (!can("admin:manage_users")) {
    m.innerHTML = `<p class="muted">Your role (${esc(session.role)}) cannot manage users.</p>`;
    return;
  }
  m.innerHTML = `
    <div class="split">
      <div>
        <h3>Provision a user</h3>
        <div class="card">
          <label class="lbl">Username<input id="nu-user" placeholder="e.g. red-op-2" /></label>
          <label class="lbl" style="margin-top:8px">Display name<input id="nu-name" placeholder="Optional" /></label>
          <label class="lbl" style="margin-top:8px">Role
            <select id="nu-role">${ROLE_OPTS.map(r => `<option value="${r}">${r}</option>`).join("")}</select></label>
          <label class="lbl" style="margin-top:8px">Password<input id="nu-pass" type="password" placeholder="min 4 chars" /></label>
          <button class="act" id="btn-create-user" style="margin-top:12px;width:100%">Create user</button>
        </div>
      </div>
      <div>
        <h3>Provisioned users</h3>
        <table><thead><tr><th>User</th><th>Role</th><th>Status</th><th>Created by</th><th></th></tr></thead>
        <tbody id="user-rows"></tbody></table>
      </div>
    </div>`;

  document.getElementById("btn-create-user").onclick = async () => {
    try {
      const body = {
        username: document.getElementById("nu-user").value.trim(),
        display_name: document.getElementById("nu-name").value.trim() || undefined,
        role: document.getElementById("nu-role").value,
        password: document.getElementById("nu-pass").value,
      };
      const u = await api("POST", "/users", body);
      toast(`Provisioned ${u.username} (${u.role})`);
      await loadUsers();
      document.getElementById("nu-user").value = "";
      document.getElementById("nu-name").value = "";
      document.getElementById("nu-pass").value = "";
    } catch (e) { toast(e.message, "err"); }
  };
  await loadUsers();
}

async function loadUsers() {
  const users = await api("GET", "/users");
  const tb = document.getElementById("user-rows");
  tb.innerHTML = "";
  users.forEach((u) => {
    const row = el(`<tr>
      <td><strong>${esc(u.username)}</strong><br><span class="muted">${esc(u.display_name || "")}</span></td>
      <td><span class="tag">${esc(u.role)}</span></td>
      <td>${u.active ? '<span class="tag s0">active</span>' : '<span class="tag s2">disabled</span>'}</td>
      <td class="muted mono">${esc(u.created_by || "")}</td>
      <td></td></tr>`);
    const cell = row.querySelector("td:last-child");
    if (u.username !== session.username) {
      const b = el(`<button class="ghost">${u.active ? "Disable" : "Enable"}</button>`);
      b.onclick = async () => {
        try {
          await api("POST", `/users/${encodeURIComponent(u.username)}/active`, { active: !u.active });
          toast(`${u.username} ${u.active ? "disabled" : "enabled"}`);
          await loadUsers();
        } catch (e) { toast(e.message, "err"); }
      };
      cell.appendChild(b);
    } else {
      cell.innerHTML = '<span class="muted">you</span>';
    }
    tb.appendChild(row);
  });
}

// ---------------- Classes (instructor) ----------------
async function viewClasses() {
  const m = $main();
  m.innerHTML = `
    <div class="toolbar">
      <input id="new-class" placeholder="New class name, e.g. Intro to Cyber - Fall" style="min-width:280px" />
      <button class="act" id="btn-new-class">＋ Create class</button>
    </div>
    <div class="grid" id="class-cards"></div>`;
  document.getElementById("btn-new-class").onclick = async () => {
    const name = document.getElementById("new-class").value.trim();
    if (!name) return;
    try { await api("POST", "/cohorts", { name }); toast("Class created"); viewClasses(); }
    catch (e) { toast(e.message, "err"); }
  };
  const classes = await api("GET", "/cohorts");
  const wrap = document.getElementById("class-cards");
  if (!classes.length) { wrap.innerHTML = `<p class="muted">No classes yet - create one above.</p>`; return; }
  classes.forEach((c) => {
    const card = el(`<div class="card">
      <h4>${esc(c.name)}</h4>
      <p class="muted" style="font-size:12.5px">${c.member_count} students · ${c.assignment_count} lessons assigned</p>
      <button class="act" data-class="${esc(c.id)}" style="margin-top:8px">Open →</button></div>`);
    card.querySelector("[data-class]").onclick = () => openClass(c.id);
    wrap.appendChild(card);
  });
}

async function openClass(cid) {
  const m = $main();
  const [c, scenarios] = await Promise.all([
    api("GET", `/cohorts/${cid}`), api("GET", "/scenarios"),
  ]);
  const lessons = scenarios.filter((s) => s.learning);
  m.innerHTML = `
    <div class="toolbar"><button class="ghost" id="cback">← Classes</button></div>
    <h2>${esc(c.name)}</h2>
    <div class="split">
      <div>
        <div class="panel">
          <div class="phead">Enroll students</div>
          <div class="phelp">Paste a CSV: <span class="mono">username,display name,password</span> (one per line; password optional - we'll generate one).</div>
          <textarea id="roster-csv" rows="4" style="width:100%" placeholder="alice,Alice Ng&#10;bob,Bob Lee,bobpass123"></textarea>
          <button class="ghost" id="btn-import" style="margin-top:8px">Import roster</button>
          <div id="import-out" style="margin-top:8px;font-size:12px"></div>
        </div>
        <div class="panel">
          <div class="phead">Assign a lesson</div>
          <div class="row"><select id="asn-scenario" style="flex:1">
            ${lessons.map(s => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("")}</select>
            <button class="act" id="btn-assign">Assign</button></div>
        </div>
        <div class="panel">
          <div class="phead">Students (${c.members.length})</div>
          <div id="member-list">${c.members.map(mm => `<div class="row" style="justify-content:space-between;padding:4px 0">
            <span>${esc(mm.display_name || mm.username)} <span class="faint mono">${esc(mm.username)}</span></span>
            <span class="tag">${esc(mm.role)}</span></div>`).join("") || '<span class="muted">No students yet.</span>'}</div>
        </div>
      </div>
      <div>
        <div class="row" style="justify-content:space-between;align-items:baseline">
          <h3 style="margin:0">Gradebook</h3>
          <span class="row" style="gap:6px">
            <button class="ghost" id="btn-gb-csv" style="padding:5px 10px">Export CSV</button>
            <button class="ghost" id="btn-gb" style="padding:5px 10px">↻</button></span></div>
        <div id="gradebook"></div>
      </div>
    </div>`;
  document.getElementById("cback").onclick = () => switchView("classes");
  document.getElementById("btn-import").onclick = async () => {
    const csv = document.getElementById("roster-csv").value;
    if (!csv.trim()) return;
    try {
      const r = await api("POST", `/cohorts/${cid}/roster`, { csv });
      const creds = r.credentials.length
        ? "<br>Generated logins:<br>" + r.credentials.map(x => `<span class="mono">${esc(x.username)} / ${esc(x.password)}</span>`).join("<br>")
        : "";
      document.getElementById("import-out").innerHTML =
        `<span style="color:var(--green)">Created ${r.created}, enrolled ${r.enrolled}.</span>${creds}`;
      openClass(cid);
    } catch (e) { toast(e.message, "err"); }
  };
  document.getElementById("btn-assign").onclick = async () => {
    try {
      await api("POST", `/cohorts/${cid}/assignments`, { scenario_id: document.getElementById("asn-scenario").value });
      toast("Lesson assigned"); openClass(cid);
    } catch (e) { toast(e.message, "err"); }
  };
  document.getElementById("btn-gb").onclick = () => loadGradebook(cid);
  document.getElementById("btn-gb-csv").onclick = () =>
    downloadFile(`/cohorts/${cid}/gradebook.csv`, `gradebook-${cid}.csv`);
  await loadGradebook(cid);
}

async function loadGradebook(cid) {
  const gb = await api("GET", `/cohorts/${cid}/gradebook`);
  const box = document.getElementById("gradebook");
  if (!gb.assignments.length) { box.innerHTML = `<p class="muted">Assign a lesson to start tracking progress.</p>`; return; }
  if (!gb.rows.length) { box.innerHTML = `<p class="muted">Enroll students to see the gradebook.</p>`; return; }
  const head = gb.assignments.map(a => `<th title="${esc(a.title)}">${esc((a.title || "").slice(0, 14))}</th>`).join("");
  const rows = gb.rows.map(r => `<tr>
    <td><strong>${esc(r.display_name || r.username)}</strong></td>
    ${gb.assignments.map(a => {
      const c = r.cells[a.id] || {};
      const v = c.status === "completed" ? `<span class="tag s0">${c.score == null ? "done" : c.score + "%"}</span>`
        : (c.status === "in_progress" ? `<span class="tag s1">${c.steps_done ? c.steps_done.length : 0}/${c.total_steps}</span>` : `<span class="faint">-</span>`);
      return `<td>${v}</td>`;
    }).join("")}
    <td>${r.avg_score == null ? "-" : "<strong>" + r.avg_score + "%</strong>"}</td></tr>`).join("");
  box.innerHTML = `<div class="table-wrap"><table>
    <thead><tr><th>Student</th>${head}<th>Avg</th></tr></thead><tbody>${rows}</tbody></table></div>`;
}

// ---------------- Router ----------------
// ---------------- Compete (CTF / competitions / leaderboards) ----------------
const COMPETE_STATUS = {
  draft: "Draft", scheduled: "Scheduled", live: "Live", ended: "Ended",
};

const CATEGORY_LABELS = {
  "hands-on": "Hands-on", detection: "Detection (SOC)", forensics: "Forensics",
  adversary: "Adversary emulation", "threat-intel": "Threat intel",
  recon: "Recon", "initial-access": "Initial access", execution: "Execution",
  privesc: "Privilege esc.", "cred-access": "Credential access",
  lateral: "Lateral movement", exfil: "Exfiltration", misc: "Misc",
};
const catLabel = (c) => CATEGORY_LABELS[c] || c;

function competeSummary(comps) {
  let labs = 0, handsOn = 0;
  const cats = {};
  comps.forEach((c) => {
    labs += c.challenges || 0;
    handsOn += c.hands_on || 0;
    Object.entries(c.categories || {}).forEach(([k, n]) => { cats[k] = (cats[k] || 0) + n; });
  });
  return { labs, handsOn, cats, comps: comps.length };
}

async function viewCompete() {
  const comps = await api("GET", "/competitions");
  const canManage = can("competition:manage");
  const head = el(`<div class="toolbar">
    ${canManage ? '<button class="act" id="comp-new">+ New competition</button>' : ""}
    <button class="ghost" id="comp-refresh">Refresh</button>
  </div>`);
  $main().appendChild(head);
  document.getElementById("comp-refresh").onclick = () => switchView("compete");
  if (canManage) document.getElementById("comp-new").onclick = () => renderCompetitionForm();

  if (!comps.length) {
    $main().appendChild(el(emptyState("🏁", "No competitions yet",
      canManage ? "Create one to run a CTF or team event with a live leaderboard."
                : "Check back when your instructor schedules a competition.")));
    return;
  }

  // ----- library summary across all competitions -----
  const s = competeSummary(comps);
  if (s.labs) {
    const chips = Object.entries(s.cats)
      .sort((a, b) => b[1] - a[1])
      .map(([k, n]) => `<span class="cat-chip"><span class="cat-dot cat-${k}"></span>${esc(catLabel(k))}<span class="cat-n">${n}</span></span>`)
      .join("");
    $main().appendChild(el(`<div class="lab-summary">
      <div class="lab-stats">
        <div class="stat"><span class="stat-n">${s.labs}</span><span class="stat-l">labs</span></div>
        <div class="stat"><span class="stat-n">${s.handsOn}</span><span class="stat-l">hands-on</span></div>
        <div class="stat"><span class="stat-n">${s.comps}</span><span class="stat-l">competition${s.comps === 1 ? "" : "s"}</span></div>
      </div>
      <div class="cat-chips">${chips}</div>
    </div>`));
  }

  const grid = el('<div class="grid"></div>');
  comps.forEach((c) => {
    const catLine = Object.entries(c.categories || {})
      .sort((a, b) => b[1] - a[1])
      .map(([k, n]) => `<span class="cat-chip sm"><span class="cat-dot cat-${k}"></span>${esc(catLabel(k))}<span class="cat-n">${n}</span></span>`)
      .join("");
    const card = el(`<div class="card comp-card">
      <div class="row" style="justify-content:space-between">
        <span class="badge comp-${c.status}">${COMPETE_STATUS[c.status] || c.status}</span>
        <span class="tag mode">${esc(c.mode)}</span>
      </div>
      <h4 style="margin-top:8px">${esc(c.name)}</h4>
      <p>${esc(c.description || "")}</p>
      <div class="kv" style="margin-top:8px">
        <span>Challenges</span><span>${c.challenges}${c.hands_on ? ` <span class="faint">(${c.hands_on} hands-on)</span>` : ""}</span>
        <span>Teams</span><span>${c.teams}</span>
        ${c.start_at ? `<span>Opens</span><span>${fmtWhen(c.start_at)}</span>` : ""}
        ${c.end_at ? `<span>Closes</span><span>${fmtWhen(c.end_at)}</span>` : ""}
      </div>
      ${catLine ? `<div class="cat-chips" style="margin-top:10px">${catLine}</div>` : ""}
    </div>`);
    card.onclick = () => openCompetition(c.id);
    grid.appendChild(card);
  });
  $main().appendChild(grid);
}

function fmtWhen(iso) {
  try { return new Date(iso).toLocaleString(); } catch { return esc(iso); }
}

async function openCompetition(cid) {
  state.competition = cid;
  $main().innerHTML = "";
  const [c, board] = await Promise.all([
    api("GET", `/competitions/${cid}`),
    api("GET", `/competitions/${cid}/leaderboard`),
  ]);
  const canManage = can("competition:manage");
  const canPlay = can("competition:participate");

  const bar = el(`<div class="toolbar">
    <button class="ghost" id="comp-back">← All competitions</button>
    <span class="badge comp-${c.status}">${COMPETE_STATUS[c.status] || c.status}</span>
    <strong style="font-size:17px">${esc(c.name)}</strong>
    <span class="muted" style="font-size:13px">${c.challenges.length} challenges · ${c.total_points} pts</span>
    ${c.scoring === "dynamic" ? '<span class="tag" title="Points decay as more teams solve; all solvers share the current value">⚡ dynamic scoring</span>' : ""}
    ${c.my_team ? `<span class="tag role">Team: ${esc(c.my_team.name)}</span>`
      : (canPlay ? '<button class="act" id="comp-join">Join a team</button>' : "")}
    ${canManage ? '<button class="ghost" id="comp-addc">+ Challenge</button>' : ""}
  </div>`);
  $main().appendChild(bar);
  document.getElementById("comp-back").onclick = () => switchView("compete");
  const joinBtn = document.getElementById("comp-join");
  if (joinBtn) joinBtn.onclick = () => joinTeam(cid);
  const addcBtn = document.getElementById("comp-addc");
  if (addcBtn) addcBtn.onclick = () => renderChallengeForm(cid, c.scoring);

  const split = el('<div class="split"></div>');
  // ----- challenges column -----
  const left = el('<div></div>');
  if (!c.challenges.length) {
    left.appendChild(el(emptyState("🎯", "No challenges yet",
      canManage ? "Add one with + Challenge." : "Nothing here yet.")));
  } else {
    const byCat = {};
    c.challenges.forEach((ch) => { (byCat[ch.category || "misc"] ??= []).push(ch); });
    Object.entries(byCat).forEach(([cat, items]) => {
      const panel = el(`<div class="panel"><div class="phead">${esc(cat)}</div></div>`);
      items.forEach((ch) => panel.appendChild(challengeRow(cid, ch, c.status, c.my_team)));
      left.appendChild(panel);
    });
  }
  split.appendChild(left);

  // ----- leaderboard column -----
  const right = el('<div></div>');
  right.appendChild(leaderboardPanel(board));
  split.appendChild(right);
  $main().appendChild(split);
}

function challengeRow(cid, ch, status, myTeam) {
  const solved = ch.solved;
  const dyn = ch.decay && ch.decay > 0;
  const row = el(`<div class="chal ${solved ? "solved" : ""}">
    <div class="chal-main">
      <div class="row" style="gap:8px">
        <strong>${esc(ch.title)}</strong>
        ${ch.technique_id ? `<span class="tag tech">${esc(ch.technique_id)}</span>` : ""}
        <span class="tag">${esc(ch.difficulty || "")}</span>
        ${ch.first_blood_bonus ? `<span class="tag blood">🩸 +${ch.first_blood_bonus} first blood</span>`
          : (ch.blooded ? '<span class="tag" style="opacity:.7">🩸 claimed</span>' : "")}
      </div>
      ${ch.prompt ? `<p class="muted" style="margin:4px 0 0;font-size:12.5px">${esc(ch.prompt)}</p>` : ""}
    </div>
    <div class="chal-pts">${ch.points}<span>pts</span>${
      dyn ? `<div class="chal-decay" title="decays from ${ch.max_points} toward ${ch.min_points}">↓ ${ch.max_points}→${ch.min_points} · ${ch.solves || 0} solve${ch.solves === 1 ? "" : "s"}</div>` : ""
    }</div>
  </div>`);
  const canPlay = can("competition:participate");
  if (solved) {
    row.appendChild(el('<div class="chal-flag solved-tag">✓ Solved</div>'));
  } else if (status === "live" && canPlay) {
    if (ch.module_id) {
      const runbar = el(`<div class="chal-flag">
        <button class="ghost" type="button">▶ Launch &amp; run</button>
        <span class="tag tech">${esc(ch.module_id)}</span></div>`);
      const out = el('<pre class="lab-out" hidden></pre>');
      runbar.querySelector("button").onclick = () => runLab(cid, ch.id, runbar.querySelector("button"), out);
      row.appendChild(runbar);
      row.appendChild(out);
    }
    const f = el(`<form class="chal-flag"><input placeholder="CR{…} flag…" />
      <button class="act" type="submit">Submit</button></form>`);
    f.onsubmit = (e) => { e.preventDefault(); submitFlag(cid, ch.id, f.querySelector("input")); };
    row.appendChild(f);
  } else if (status !== "live") {
    row.appendChild(el(`<div class="chal-flag muted" style="font-size:12px">${status}</div>`));
  }
  return row;
}

function leaderboardPanel(board) {
  const panel = el(`<div class="panel">
    <div class="phead">Leaderboard</div>
    <div class="phelp">Ranked by points, then earliest to the score.</div>
  </div>`);
  if (!board.standings.length) {
    panel.appendChild(el('<p class="muted" style="font-size:13px">No teams yet.</p>'));
    return panel;
  }
  const anyBlood = board.standings.some((s) => s.bloods);
  const t = el(`<div class="table-wrap"><table>
    <thead><tr><th>#</th><th>Team</th><th>Solves</th>${anyBlood ? "<th>🩸</th>" : ""}<th style="text-align:right">Points</th></tr></thead>
    <tbody></tbody></table></div>`);
  const tb = t.querySelector("tbody");
  board.standings.forEach((s) => {
    const mine = session.username && s.members.includes(session.username);
    tb.appendChild(el(`<tr class="${mine ? "me-row" : ""}">
      <td>${s.rank <= 3 ? ["🥇", "🥈", "🥉"][s.rank - 1] : s.rank}</td>
      <td><strong>${esc(s.team)}</strong>${mine ? ' <span class="tag role">you</span>' : ""}
        <div class="faint" style="font-size:11px">${esc(s.members.join(", "))}</div></td>
      <td>${s.solves}</td>
      ${anyBlood ? `<td>${s.bloods || ""}</td>` : ""}
      <td style="text-align:right;font-variant-numeric:tabular-nums"><strong>${s.points}</strong></td>
    </tr>`));
  });
  panel.appendChild(t);
  return panel;
}

async function runLab(cid, chalId, btn, out) {
  btn.disabled = true; btn.textContent = "Running…";
  try {
    const res = await api("POST", `/competitions/${cid}/challenges/${chalId}/run`, {});
    const lines = res.output || [];
    out.textContent = (lines.join("\n") || "(no output)") +
      (res.note ? `\n\n[${res.note}]` : "");
    out.hidden = false;
    out.classList.toggle("sim", !res.real);
    toast(res.real ? "Executed on isolated target — read the token below"
                   : "Simulated run — token shown below");
  } catch (e) { toast(e.message, "err"); }
  finally { btn.disabled = false; btn.textContent = "▶ Launch & run"; }
}

async function submitFlag(cid, chalId, input) {
  const flag = input.value.trim();
  if (!flag) return;
  try {
    const res = await api("POST", `/competitions/${cid}/submit`,
      { challenge_id: chalId, flag });
    if (res.correct && res.already_solved) toast("Already solved by your team.");
    else if (res.correct) {
      const bonus = res.bonus ? ` (+${res.bonus} bonus)` : "";
      toast(`Correct! +${res.points} pts${bonus}${res.first_blood ? " · 🩸 first blood!" : ""}`);
      openCompetition(cid);
    } else {
      toast("Incorrect flag.", "err");
      input.focus(); input.select();
    }
  } catch (e) { toast(e.message, "err"); }
}

async function joinTeam(cid) {
  const name = prompt("Team name (new or existing):");
  if (!name) return;
  try {
    await api("POST", `/competitions/${cid}/teams`, { team: name.trim() });
    toast(`Joined team ${name.trim()}`);
    openCompetition(cid);
  } catch (e) { toast(e.message, "err"); }
}

function renderCompetitionForm() {
  $main().innerHTML = "";
  const f = el(`<form class="panel" style="max-width:560px">
    <div class="phead">New competition</div>
    <label class="lbl">Name<input id="nc-name" required placeholder="Fall Red/Blue CTF" /></label>
    <label class="lbl">Description<textarea id="nc-desc" placeholder="One line about the event"></textarea></label>
    <div class="row">
      <label class="lbl" style="flex:1">Mode
        <select id="nc-mode"><option value="ctf">CTF (flags)</option><option value="exercise">Exercise</option></select>
      </label>
      <label class="lbl" style="flex:1">Scoring
        <select id="nc-scoring">
          <option value="static">Static (fixed points)</option>
          <option value="dynamic">Dynamic (decays with solves)</option>
        </select>
      </label>
    </div>
    <p class="phelp" id="nc-scoring-note" style="margin:-4px 0 4px">Static: every challenge is worth its fixed points.</p>
    <div class="row">
      <label class="lbl" style="flex:1">Opens<input id="nc-start" type="datetime-local" /></label>
      <label class="lbl" style="flex:1">Closes<input id="nc-end" type="datetime-local" /></label>
      <label class="lbl" style="flex:1">First-blood bonus
        <input id="nc-blood" type="number" min="0" max="100" value="10" /></label>
    </div>
    <p class="phelp" style="margin:-4px 0 4px">First team to solve each challenge earns this % of its value as a locked bonus (0 to disable).</p>
    <label class="lbl" style="flex-direction:row;align-items:center;gap:8px">
      <input id="nc-pub" type="checkbox" checked style="width:auto" /> Publish now (visible to participants)
    </label>
    <div class="row" style="margin-top:8px">
      <button class="act" type="submit">Create</button>
      <button class="ghost" type="button" id="nc-cancel">Cancel</button>
    </div>
  </form>`);
  $main().appendChild(f);
  document.getElementById("nc-cancel").onclick = () => switchView("compete");
  const scoringSel = document.getElementById("nc-scoring");
  scoringSel.onchange = () => {
    document.getElementById("nc-scoring-note").textContent = scoringSel.value === "dynamic"
      ? "Dynamic: a challenge opens at full points and decays toward a floor (≈50%) as more teams solve it; all solvers share its current value — so rarer solves stay worth more."
      : "Static: every challenge is worth its fixed points.";
  };
  f.onsubmit = async (e) => {
    e.preventDefault();
    const toIso = (id) => {
      const v = document.getElementById(id).value;
      return v ? new Date(v).toISOString() : null;
    };
    try {
      const c = await api("POST", "/competitions", {
        name: document.getElementById("nc-name").value.trim(),
        description: document.getElementById("nc-desc").value.trim(),
        mode: document.getElementById("nc-mode").value,
        scoring: scoringSel.value,
        first_blood_bonus_pct: parseInt(document.getElementById("nc-blood").value, 10) || 0,
        start_at: toIso("nc-start"), end_at: toIso("nc-end"),
        published: document.getElementById("nc-pub").checked,
      });
      toast("Competition created");
      openCompetition(c.id);
    } catch (err) { toast(err.message, "err"); }
  };
}

async function renderChallengeForm(cid, scoring) {
  const dynamic = scoring === "dynamic";
  $main().innerHTML = "";
  const f = el(`<form class="panel" style="max-width:560px">
    <div class="phead">Add challenge</div>
    <label class="lbl">Title<input id="ch-title" required placeholder="Pivot through the jump host" /></label>
    <div class="row">
      <label class="lbl" style="flex:1">Category
        <select id="ch-cat">
          <option>recon</option><option>initial-access</option><option>execution</option>
          <option>privesc</option><option>cred-access</option><option>lateral</option>
          <option>exfil</option><option>detection</option><option>forensics</option><option>misc</option>
        </select></label>
      <label class="lbl" style="flex:1">Difficulty
        <select id="ch-diff"><option>easy</option><option selected>medium</option><option>hard</option></select></label>
      <label class="lbl" style="flex:1">${dynamic ? "Starting points" : "Points"}<input id="ch-pts" type="number" value="100" min="1" /></label>
    </div>
    ${dynamic ? `<div class="row">
      <label class="lbl" style="flex:1">Floor (min points)<input id="ch-min" type="number" min="0" placeholder="default 50%" /></label>
      <label class="lbl" style="flex:1">Decay (solves to floor)<input id="ch-decay" type="number" min="1" placeholder="default 20" /></label>
    </div>
    <p class="phelp" style="margin:-4px 0 4px">Dynamic: value falls from starting points toward the floor, reaching it at about this many solves. Leave blank for the defaults (50% / 20).</p>` : ""}
    <label class="lbl">Technique ID (optional)<input id="ch-tech" placeholder="T1021" /></label>
    <label class="lbl">Prompt<textarea id="ch-prompt" placeholder="What the player must do and where the flag is"></textarea></label>
    <label class="lbl">Flag<input id="ch-flag" required placeholder="CR{...}" /></label>
    <label class="lbl">Hint (optional)<input id="ch-hint" /></label>
    <div class="row" style="margin-top:8px">
      <button class="act" type="submit">Add challenge</button>
      <button class="ghost" type="button" id="ch-cancel">Done</button>
    </div>
  </form>`);
  $main().appendChild(f);
  document.getElementById("ch-cancel").onclick = () => openCompetition(cid);
  f.onsubmit = async (e) => {
    e.preventDefault();
    const intOrNull = (id) => {
      const elm = document.getElementById(id);
      if (!elm || elm.value === "") return null;
      const n = parseInt(elm.value, 10);
      return Number.isNaN(n) ? null : n;
    };
    try {
      await api("POST", `/competitions/${cid}/challenges`, {
        title: document.getElementById("ch-title").value.trim(),
        category: document.getElementById("ch-cat").value,
        difficulty: document.getElementById("ch-diff").value,
        points: parseInt(document.getElementById("ch-pts").value, 10) || 100,
        min_points: intOrNull("ch-min"),
        decay: intOrNull("ch-decay"),
        technique_id: document.getElementById("ch-tech").value.trim(),
        prompt: document.getElementById("ch-prompt").value.trim(),
        flag: document.getElementById("ch-flag").value,
        hint: document.getElementById("ch-hint").value.trim(),
      });
      toast("Challenge added");
      f.reset();
      document.getElementById("ch-pts").value = "100";
    } catch (err) { toast(err.message, "err"); }
  };
}

// ---------------- Skills & certificates ----------------
const skillsState = { target: null };

// ---------------- DFIR & malware-analysis labs (Phase 4) ----------------
const DFIR_CAT_LABEL = { "malware-analysis": "🧬 Malware analysis", forensics: "🔬 Forensics" };
async function viewLabs() {
  const m = $main();
  let data;
  try { data = await api("GET", "/dfir-labs"); }
  catch (e) { m.innerHTML = emptyState("⚠", "Could not load labs", esc(e.message)); return; }
  const labs = (data && data.labs) || [];
  const s = (data && data.summary) || {};
  const groups = {};
  labs.forEach((l) => { (groups[l.category] = groups[l.category] || []).push(l); });

  const diffTag = (d) => `<span class="tag ${d === "easy" ? "s0" : ""}">${esc(d)}</span>`;
  const card = (l) => `
    <div class="dfir-card">
      <h4>${esc(l.title)}</h4>
      <div class="phelp" style="margin:0">${esc(l.prompt).replace(/```([\s\S]*?)```/g,
        (_, body) => `</div><pre class="artefact">${body.trim().replace(/^(json|text|sh)\n/, "")}</pre><div class="phelp" style="margin:6px 0 0">`)
        .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
        .replace(/`([^`]+)`/g, '<span class="mono">$1</span>')}</div>
      <div class="dfir-meta">
        ${diffTag(l.difficulty)}
        <span class="tag">${l.points} pts</span>
        ${l.technique_id ? `<span class="tag tech">${esc(l.technique_id)}</span>` : ""}
        ${l.hint ? `<span class="faint" style="font-size:11px">💡 ${esc(l.hint)}</span>` : ""}
      </div>
    </div>`;

  m.innerHTML = `
    <div class="panel" style="margin-bottom:14px">
      <div class="phead">Digital forensics &amp; malware-analysis labs
        <span class="tag mode">${s.total || labs.length} labs</span></div>
      <div class="phelp">Every lab is self-contained and benign — synthetic artefacts only, nothing executes.
      Study the artefact, work the answer, then submit it for score in the
      <strong>Practice Arena</strong> (Compete). Covers static &amp; dynamic malware triage, reverse
      engineering, and disk / memory / network / database / multimedia forensics.</div>
    </div>
    ${Object.entries(groups).map(([cat, ls]) => `
      <h3 style="margin:16px 0 8px">${DFIR_CAT_LABEL[cat] || esc(cat)}
        <span class="faint" style="font-size:13px;font-weight:400">${ls.length}</span></h3>
      <div class="dfir-grid">${ls.map(card).join("")}</div>`).join("")}`;
}

async function viewSkills() {
  const target = skillsState.target || session.username;
  const canManage = can("cohort:manage");

  if (canManage) {
    const bar = el(`<div class="toolbar">
      <label class="lbl" style="flex-direction:row;align-items:center;gap:6px">Learner
        <input id="sk-user" value="${esc(target)}" style="width:140px" /></label>
      <button class="ghost" id="sk-view">View</button>
      <button class="act" id="sk-issue">Issue certificate</button>
    </div>`);
    $main().appendChild(bar);
    document.getElementById("sk-view").onclick = () => {
      skillsState.target = document.getElementById("sk-user").value.trim() || session.username;
      viewSkills();
    };
    document.getElementById("sk-issue").onclick = async () => {
      const u = document.getElementById("sk-user").value.trim() || session.username;
      try { await api("POST", "/certificates", { username: u, kind: "skills" });
            toast(`Certificate issued to ${u}`); skillsState.target = u; viewSkills(); }
      catch (e) { toast(e.message, "err"); }
    };
  }

  let sk;
  try { sk = await api("GET", "/learn/skills" + (target !== session.username ? "/" + encodeURIComponent(target) : "")); }
  catch (e) { $main().appendChild(el(emptyState("⚠", "Could not load skills", esc(e.message)))); return; }

  const st = sk.stats, cov = sk.framework_coverage;
  const self = target === session.username;
  $main().appendChild(el(`<div class="lab-summary">
    <div class="lab-stats">
      <div class="stat"><span class="stat-n">${st.techniques_demonstrated}</span><span class="stat-l">techniques</span></div>
      <div class="stat"><span class="stat-n">${st.labs_solved}</span><span class="stat-l">labs solved</span></div>
      <div class="stat"><span class="stat-n">${st.lessons_completed}</span><span class="stat-l">lessons</span></div>
      <div class="stat"><span class="stat-n">${st.points}</span><span class="stat-l">points</span></div>
    </div>
    <div style="margin-left:auto">
      <strong>${esc(sk.display_name)}</strong>
      ${self ? `<button class="ghost" id="sk-dl" style="margin-left:10px">⬇ Skills report (DOCX)</button>` : ""}
    </div>
  </div>`));
  if (self) document.getElementById("sk-dl").onclick =
    () => downloadFile("/learn/skills.docx", "cyberrange-skills.docx");

  const covRow = (label, items) => items.length
    ? `<div class="cat-chips" style="margin:4px 0"><span class="pivot-h">${label}</span>${
        items.map((x) => `<span class="cat-chip sm">${esc(x)}</span>`).join("")}</div>` : "";
  $main().appendChild(el(`<div class="panel">
    <div class="phead">Framework coverage</div>
    <div class="phelp">Curated, indicative crosswalk from the techniques this learner has demonstrated.</div>
    ${covRow("NICE roles", cov.nice)}
    ${covRow("NIST CSF", cov.nist_csf)}
    ${covRow("CIS", cov.cis)}
    ${covRow("CAE KUs", cov.cae)}
    ${(cov.nice.length || cov.nist_csf.length) ? "" : '<p class="muted" style="font-size:13px">No mapped techniques yet — solve labs or finish lessons to build coverage.</p>'}
  </div>`));

  const techPanel = el(`<div class="panel"><div class="phead">Techniques demonstrated (${sk.techniques.length})</div>
    <div class="cat-chips">${sk.techniques.map((t) => `<span class="tag tech">${esc(t)}</span>`).join("") || '<span class="muted">none yet</span>'}</div></div>`);
  $main().appendChild(techPanel);

  // certificates
  const certs = await api("GET", "/certificates" + (self ? "" : "?username=" + encodeURIComponent(target))).catch(() => []);
  const cp = el(`<div class="panel"><div class="phead">Certificates</div></div>`);
  if (!certs.length) {
    cp.appendChild(el('<p class="muted" style="font-size:13px">No certificates yet.</p>'));
  } else {
    const t = el(`<div class="table-wrap"><table><thead><tr><th>Title</th><th>Issued</th><th>Verify</th><th></th></tr></thead><tbody></tbody></table></div>`);
    const tb = t.querySelector("tbody");
    certs.forEach((c) => {
      const row = el(`<tr><td><strong>${esc(c.title)}</strong>${c.subject_name ? `<div class="faint" style="font-size:11px">${esc(c.subject_name)}</div>` : ""}</td>
        <td>${esc(String(c.issued_at).slice(0, 10))}</td>
        <td><span class="mono">${esc(c.verify_code)}</span></td>
        <td><button class="ghost" data-dl="${esc(c.id)}">⬇ DOCX</button></td></tr>`);
      row.querySelector("[data-dl]").onclick =
        () => downloadFile(`/certificates/${c.id}/cert.docx`, `certificate-${c.id}.docx`);
      tb.appendChild(row);
    });
    cp.appendChild(t);
  }
  $main().appendChild(cp);
}

const VIEWS = {
  catalog: viewCatalog, ranges: viewRanges, exercise: viewExercise,
  reference: viewReference, audit: viewAudit, admin: viewAdmin,
  classes: viewClasses, compete: viewCompete, skills: viewSkills,
  labs: viewLabs,
};

/* Kept short: the page title already names the section, so this line says what
   you do here, not what it is called. */
const VIEW_HELP = {
  classes: "Create a class, enrol students, assign lessons, and track progress in the gradebook.",
  compete: "Scheduled CTF and team competitions. Join a team, submit flags, and climb the live leaderboard.",
  skills: "Your demonstrated ATT&amp;CK skills and framework coverage, and the certificates earned from them.",
  labs: "Self-contained digital-forensics &amp; malware-analysis labs. Study the artefact, then play for score in the Practice Arena under Compete.",
  catalog: "Browse what the lab can run. Launch a scenario to create an isolated range.",
  ranges: "Prepare a range through its lifecycle, then start the exercise. Every range is isolated, with no internet access.",
  exercise: "The live lab. Your panels follow your role: red launches attacks, blue hunts the logs they leave behind.",
  reference: "ATT&amp;CK coverage, the scoring model, safety classes, the detection stack, topologies, and what each role can do.",
  audit: "An append-only ledger of every action, attributed to a user and a role.",
  admin: "Provision user accounts and assign each one a role.",
};

const VIEW_TITLES = {
  classes: "Classes", catalog: "Catalog", ranges: "Ranges", exercise: "Exercise",
  reference: "Reference", audit: "Audit", admin: "Admin", compete: "Compete", skills: "Skills",
  labs: "DFIR Labs",
};

function switchView(name) {
  _clearExerciseTimers();
  state.view = name;
  document.querySelectorAll(".tab").forEach((t) =>
    t.classList.toggle("active", t.dataset.view === name));
  document.getElementById("view-title").textContent = VIEW_TITLES[name] || name;
  document.getElementById("view-help").innerHTML = VIEW_HELP[name] || "";
  $main().innerHTML = "";
  VIEWS[name]().catch((e) => {
    $main().innerHTML = emptyState("⚠", "Could not load this view", esc(e.message));
  });
}

/* The view a user lands on should be the one their role actually works in:
   launchers start in the catalog, participants in the live exercise, and
   read-only oversight in the reference material. */
function defaultView() {
  if (can("range:create")) return "catalog";
  if (can("exercise:participate")) return "exercise";
  return "reference";
}

function emptyState(icon, title, body, action = "") {
  return `<div class="empty">
    <span class="ico">${icon}</span>
    <strong>${title}</strong>
    <p>${body}</p>
    ${action}
  </div>`;
}

// ---------------- Theme ----------------
const THEME_KEY = "cr_theme";

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  try { localStorage.setItem(THEME_KEY, theme); } catch { /* private mode */ }
}

function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem(THEME_KEY); } catch { /* private mode */ }
  applyTheme(saved || "dark");
  document.getElementById("btn-theme").addEventListener("click", () => {
    applyTheme(document.documentElement.dataset.theme === "light" ? "dark" : "light");
  });
}

// Whether live execution is currently available. A module runs for real only
// when it carries an execution spec AND a Docker daemon is reachable; otherwise
// it falls back to simulation. The catalog and the attack console read this so
// an operator knows which it will get before launching.
const execState = { real: false, mode: "simulated" };

function moduleIsRealCapable(m) {
  // Only Linux/Docker modules ship an execution spec; Windows modules never do.
  return Boolean(m.execution);
}
function moduleWillRunReal(m) {
  return moduleIsRealCapable(m) && execState.real;
}

async function checkHealth() {
  const pill = document.getElementById("health");
  try {
    const h = await api("GET", "/health");
    execState.real = Boolean(h.execution && h.execution.real);
    execState.mode = (h.execution && h.execution.mode) || "simulated";
    pill.textContent = "● online"; pill.className = "pill ok";
  } catch {
    pill.textContent = "● offline"; pill.className = "pill bad";
  }
}

// ---------------- Session / login ----------------
function applySession(s) {
  session.token = s.token || session.token;
  session.username = s.username;
  session.role = s.role;
  session.display = s.display_name || s.username;
  session.permissions = s.permissions || [];
  if (session.token) localStorage.setItem(TOKEN_KEY, session.token);
  document.getElementById("who-name").textContent = session.display;
  const roleTag = document.getElementById("who-role");
  roleTag.textContent = session.role;
  document.getElementById("tab-admin").hidden = !can("admin:manage_users");
  document.getElementById("tab-classes").hidden = !can("cohort:manage");
  document.getElementById("tab-compete").hidden = !can("competition:read");
  // The ledger names the modules red executed, so it must not be an exit from
  // the defender's redacted view. NOTE: GET /api/audit does not yet enforce
  // admin:audit server-side (see docs/TESTING.md) - hiding the tab is not the
  // fix, only the correct UI behaviour alongside it.
  document.getElementById("tab-audit").hidden = !can("admin:audit");
  document.getElementById("btn-notif").hidden = false;
}

function clearSession() {
  session.token = null; session.username = null; session.role = null;
  session.display = null; session.permissions = [];
  localStorage.removeItem(TOKEN_KEY);
}

function showLogin(message) {
  document.getElementById("login").hidden = false;
  document.getElementById("li-err").textContent = message || "";
  document.getElementById("li-pass").value = "";
  document.getElementById("li-user").focus();
  revealSsoIfEnabled();
}

async function revealSsoIfEnabled() {
  try {
    const h = await (await fetch("/api/health")).json();
    if (h && (h.oidc || h.saml)) {
      const btn = document.getElementById("btn-sso");
      // One SSO button. Prefer OIDC when both are configured; otherwise SAML.
      btn.href = h.oidc ? "/api/auth/oidc/login" : "/api/auth/saml/login";
      btn.hidden = false;
      document.getElementById("sso-sep").hidden = false;
    }
  } catch { /* health unreachable — leave SSO hidden */ }
}

// Complete an SSO round-trip: the callback redirects to /#sso=<one-time-code>
// (or /#sso_error=...). Redeem the code for a real session, keeping the token
// out of query strings, referrers, and the server's logs.
async function handleSsoRedirect() {
  const hash = location.hash || "";
  const ok = hash.match(/[#&]sso=([^&]+)/);
  const err = hash.match(/[#&]sso_error=([^&]+)/);
  if (ok) {
    history.replaceState(null, "", location.pathname + location.search);
    try {
      const s = await api("POST", "/auth/oidc/exchange", { code: decodeURIComponent(ok[1]) });
      applySession(s); hideLogin();
      toast(`Signed in as ${s.username} (${s.role})`);
      switchView(defaultView()); checkHealth(); setInterval(checkHealth, 15000);
      startNotificationsPoll();
    } catch (e) { showLogin("SSO sign-in failed: " + e.message); }
    return true;
  }
  if (err) {
    history.replaceState(null, "", location.pathname + location.search);
    showLogin("SSO: " + decodeURIComponent(err[1]));
    return true;
  }
  return false;
}

function hideLogin() { document.getElementById("login").hidden = true; }

async function doLogin(evt) {
  evt.preventDefault();
  const username = document.getElementById("li-user").value.trim();
  const password = document.getElementById("li-pass").value;
  const mfa_code = document.getElementById("li-mfa").value.trim();
  try {
    const s = await api("POST", "/login", { username, password, mfa_code });
    applySession(s);
    hideLogin();
    document.getElementById("li-mfa-wrap").hidden = true;
    document.getElementById("li-mfa").value = "";
    toast(`Signed in as ${s.username} (${s.role})`);
    switchView(defaultView());
    checkHealth();
    startNotificationsPoll();
  } catch (e) {
    if (e.message === "mfa_required") {
      // Second factor needed: reveal the code field and let them resubmit.
      document.getElementById("li-mfa-wrap").hidden = false;
      document.getElementById("li-mfa").focus();
      document.getElementById("li-err").textContent =
        "Enter the 6-digit code from your authenticator app (or a backup code).";
    } else {
      document.getElementById("li-err").textContent = e.message;
    }
  }
}

function openChangePassword() {
  const ov = el(`<div class="login-overlay">
    <form class="login-card" style="max-width:360px">
      <div class="login-brand"><h2 style="font-size:18px">Change password</h2>
        <p>Signed in as ${esc(session.username)}</p></div>
      <label class="lbl">Current password<input id="cp-old" type="password" autocomplete="current-password" /></label>
      <label class="lbl">New password<input id="cp-new" type="password" autocomplete="new-password" placeholder="at least 8 characters" /></label>
      <button class="act lg" type="submit">Update password</button>
      <p id="cp-err" class="login-err"></p>
      <button class="ghost" type="button" id="cp-cancel">Cancel</button>
    </form></div>`);
  document.body.appendChild(ov);
  const close = () => ov.remove();
  ov.querySelector("#cp-cancel").onclick = close;
  document.getElementById("cp-old").focus();
  ov.querySelector("form").onsubmit = async (e) => {
    e.preventDefault();
    const old_password = document.getElementById("cp-old").value;
    const new_password = document.getElementById("cp-new").value;
    try {
      await api("POST", "/me/password", { old_password, new_password });
      close();
      toast("Password changed — please sign in again");
      clearSession();
      showLogin("Password updated. Sign in with your new password.");
    } catch (err) { document.getElementById("cp-err").textContent = err.message; }
  };
}

async function doLogout() {
  try { await api("POST", "/logout", {}); } catch { /* ignore */ }
  if (notifTimer) { clearInterval(notifTimer); notifTimer = null; }
  clearSession();
  showLogin("Signed out.");
}

// ---------------- Notifications & participant communication ----------------
function startNotificationsPoll() {
  if (notifTimer) clearInterval(notifTimer);
  refreshNotifBadge();
  notifTimer = setInterval(refreshNotifBadge, 20000);
}

async function refreshNotifBadge() {
  try {
    const { unread } = await api("GET", "/notifications/unread");
    const badge = document.getElementById("notif-badge");
    if (!badge) return;
    badge.textContent = unread > 99 ? "99+" : String(unread);
    badge.hidden = !unread;
  } catch { /* ignore transient errors */ }
}

async function openNotifications() {
  let feed = [];
  try { feed = await api("GET", "/notifications"); } catch (e) { toast(e.message, "err"); }
  const canSend = can("notify:send");
  const compose = canSend ? `
    <form id="nf-compose" class="panel" style="margin-top:12px">
      <div class="phead">Send a notification</div>
      <div class="row" style="gap:8px;flex-wrap:wrap">
        <select id="nf-scope">
          <option value="broadcast">Everyone</option>
          <option value="role">A role…</option>
          <option value="exercise">An exercise…</option>
        </select>
        <select id="nf-kind">
          <option value="announcement">Announcement</option>
          <option value="alert">Alert</option>
          <option value="scenario-update">Scenario update</option>
          <option value="instructor-message">Instructor message</option>
        </select>
        <input id="nf-audience" placeholder="role / exercise id" style="flex:1;min-width:130px" hidden />
      </div>
      <div class="row" style="margin-top:8px">
        <input id="nf-body" placeholder="Message…" style="flex:1" />
        <button class="act" type="submit">Send</button>
      </div>
    </form>` : `
    <form id="nf-msg" class="panel" style="margin-top:12px">
      <div class="phead">Message the instructors</div>
      <div class="row"><input id="nf-msg-body" placeholder="Ask a question or report a blocker…" style="flex:1" />
        <button class="act" type="submit">Send</button></div>
    </form>`;
  const KIND_ICON = { announcement: "📣", alert: "⚠️", "scenario-update": "✏️",
    "instructor-message": "💬", message: "✉️", event: "◈" };
  const list = feed.length ? feed.map(n => `
    <div class="detline" style="${n.read ? "opacity:.6" : ""};border-left-color:${n.read ? "var(--border)" : "var(--amber,#d97706)"}">
      <div><strong>${KIND_ICON[n.kind] || "•"} ${esc(n.title || n.kind)}</strong>
        <span class="tag">${esc(n.kind)}</span>
        ${n.scope !== "broadcast" ? `<span class="tag mode">${esc(n.scope)}${n.audience ? ":" + esc(n.audience) : ""}</span>` : ""}</div>
      <div style="margin-top:3px">${esc(n.body)}</div>
      <div class="faint mono" style="font-size:11px;margin-top:3px">${esc(n.from_user || "system")} · ${esc((n.ts_utc || "").replace("T", " ").slice(0, 16))} UTC</div>
    </div>`).join("") : `<p class="muted">No notifications yet.</p>`;
  const ov = el(`<div class="login-overlay">
    <div class="login-card" style="max-width:560px;max-height:82vh;overflow:auto;text-align:left">
      <div class="row" style="justify-content:space-between;align-items:center">
        <h2 style="font-size:18px;margin:0">Notifications</h2>
        <div class="row" style="gap:6px">
          <button class="ghost" id="nf-readall" style="padding:5px 10px">Mark all read</button>
          <button class="ghost" id="nf-close" style="padding:5px 10px">Close</button>
        </div>
      </div>
      <div style="margin-top:10px">${list}</div>
      ${compose}
    </div></div>`);
  document.body.appendChild(ov);
  const close = () => { ov.remove(); refreshNotifBadge(); };
  ov.querySelector("#nf-close").onclick = close;
  ov.querySelector("#nf-readall").onclick = async () => {
    try { await api("POST", "/notifications/read-all", {}); } catch {}
    close();
  };
  // mark everything shown as read on open
  (async () => { try { await api("POST", "/notifications/read-all", {}); } catch {} refreshNotifBadge(); })();
  const scopeSel = ov.querySelector("#nf-scope");
  if (scopeSel) {
    const aud = ov.querySelector("#nf-audience");
    scopeSel.onchange = () => {
      aud.hidden = scopeSel.value === "broadcast";
      aud.placeholder = scopeSel.value === "role" ? "role (e.g. blue)" : "exercise id";
    };
    ov.querySelector("#nf-compose").onsubmit = async (e) => {
      e.preventDefault();
      try {
        await api("POST", "/notifications", {
          scope: scopeSel.value, kind: ov.querySelector("#nf-kind").value,
          audience: aud.value.trim(), body: ov.querySelector("#nf-body").value });
        toast("Notification sent"); close();
      } catch (err) { toast(err.message, "err"); }
    };
  }
  const msgForm = ov.querySelector("#nf-msg");
  if (msgForm) msgForm.onsubmit = async (e) => {
    e.preventDefault();
    try {
      await api("POST", "/messages", { body: ov.querySelector("#nf-msg-body").value });
      toast("Message sent to instructors"); close();
    } catch (err) { toast(err.message, "err"); }
  };
}

// ---------------- Security: multi-factor authentication --------------------
async function openSecurity() {
  let st = { enabled: false };
  try { st = await api("GET", "/me/mfa"); } catch (e) { toast(e.message, "err"); }
  const ov = el(`<div class="login-overlay"><div class="login-card" style="max-width:420px;text-align:left">
    <div class="row" style="justify-content:space-between;align-items:center">
      <h2 style="font-size:18px;margin:0">Security · MFA</h2>
      <button class="ghost" id="mfa-close" style="padding:5px 10px">Close</button>
    </div>
    <div id="mfa-body" style="margin-top:12px"></div>
  </div></div>`);
  document.body.appendChild(ov);
  ov.querySelector("#mfa-close").onclick = () => ov.remove();
  const body = ov.querySelector("#mfa-body");

  function renderStatus(s) {
    if (s.enabled) {
      body.innerHTML = `
        <div class="detline" style="border-left-color:var(--green,#16a34a)">
          <strong>✓ Two-factor authentication is on.</strong>
          <div class="faint" style="margin-top:4px">${s.backup_codes_remaining} backup codes remaining.</div>
        </div>
        <label class="lbl" style="margin-top:12px">Enter a code to turn it off
          <input id="mfa-dis" inputmode="numeric" placeholder="6-digit or backup code" /></label>
        <button class="ghost" id="mfa-disable" style="margin-top:8px">Disable MFA</button>`;
      ov.querySelector("#mfa-disable").onclick = async () => {
        try {
          await api("POST", "/me/mfa/disable", { code: ov.querySelector("#mfa-dis").value.trim() });
          toast("MFA disabled"); renderStatus({ enabled: false });
        } catch (e) { toast(e.message, "err"); }
      };
    } else {
      body.innerHTML = `
        <p class="phelp">Protect your account with a time-based code from an
          authenticator app (Google Authenticator, Authy, FreeOTP, Aegis…).</p>
        <button class="act lg" id="mfa-begin" style="margin-top:8px">Set up MFA</button>`;
      ov.querySelector("#mfa-begin").onclick = beginSetup;
    }
  }

  async function beginSetup() {
    let setup;
    try { setup = await api("POST", "/me/mfa/setup", {}); } catch (e) { return toast(e.message, "err"); }
    body.innerHTML = `
      <p class="phelp">1. Scan this QR with your authenticator app, or enter the key manually.</p>
      <div style="display:flex;justify-content:center;margin:10px 0">
        <div id="mfa-qr" style="background:#fff;padding:8px;border-radius:10px;line-height:0"></div>
      </div>
      <div class="faint" style="text-align:center;word-break:break-all;margin-top:4px">
        Key: <span class="mono">${esc(setup.secret)}</span></div>
      <label class="lbl" style="margin-top:12px">2. Enter the 6-digit code to confirm
        <input id="mfa-code" inputmode="numeric" placeholder="123456" autocomplete="one-time-code" /></label>
      <button class="act lg" id="mfa-confirm" style="margin-top:8px">Confirm & enable</button>
      <p id="mfa-err" class="login-err"></p>`;
    // Inject the QR and size it to fit the box (the SVG carries its own px size).
    const qrBox = ov.querySelector("#mfa-qr");
    qrBox.innerHTML = setup.qr_svg;
    const svg = qrBox.querySelector("svg");
    if (svg) { svg.setAttribute("width", "180"); svg.setAttribute("height", "180"); }
    ov.querySelector("#mfa-confirm").onclick = async () => {
      try {
        const res = await api("POST", "/me/mfa/enable", { code: ov.querySelector("#mfa-code").value.trim() });
        showBackupCodes(res.backup_codes);
      } catch (e) { ov.querySelector("#mfa-err").textContent = e.message; }
    };
  }

  function showBackupCodes(codes) {
    body.innerHTML = `
      <div class="detline" style="border-left-color:var(--green,#16a34a)">
        <strong>✓ MFA is now enabled.</strong></div>
      <p class="phelp" style="margin-top:10px">Save these one-time backup codes somewhere safe.
        Each works once if you lose your authenticator. They will not be shown again.</p>
      <div class="mono" style="columns:2;gap:10px;background:var(--panel-2,#f1f5f9);border:1px solid var(--border,#e2e8f0);border-radius:8px;padding:12px;margin-top:8px;font-size:13px">
        ${codes.map(c => `<div>${esc(c)}</div>`).join("")}</div>
      <button class="act lg" id="mfa-done" style="margin-top:12px">Done</button>`;
    ov.querySelector("#mfa-done").onclick = () => ov.remove();
  }

  renderStatus(st);
}

async function bootstrap() {
  initTheme();
  document.getElementById("login-form").addEventListener("submit", doLogin);
  document.getElementById("btn-logout").addEventListener("click", doLogout);
  document.getElementById("btn-passwd").addEventListener("click", openChangePassword);
  document.getElementById("btn-security").addEventListener("click", openSecurity);
  document.getElementById("btn-notif").addEventListener("click", openNotifications);
  document.querySelectorAll(".tab").forEach((t) =>
    t.addEventListener("click", () => switchView(t.dataset.view)));

  // "Launch range" buttons on catalog cards.
  document.addEventListener("click", async (e) => {
    const sid = e.target?.dataset?.launch;
    if (!sid) return;
    try {
      const r = await api("POST", "/ranges", { scenario_id: sid });
      toast(`Range ${r.id} created for ${sid}`);
      switchView("ranges");
    } catch (err) { toast(err.message, "err"); }
  });

  if (await handleSsoRedirect()) return;

  const saved = localStorage.getItem(TOKEN_KEY);
  if (saved) {
    session.token = saved;
    try {
      const me = await api("GET", "/me");
      applySession(me);
      hideLogin();
      switchView(defaultView());
      checkHealth();
      setInterval(checkHealth, 15000);
      startNotificationsPoll();
      return;
    } catch { clearSession(); }
  }
  showLogin();
}

bootstrap();
