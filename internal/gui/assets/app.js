
/* Idle-cost guard: skip DOM writes that would not change anything. A live UI rewrites many
   labels every second; replacing an identical text node still dirties style/layout/paint. */
(() => {
  const d = Object.getOwnPropertyDescriptor(Node.prototype, "textContent");
  if (!d || !d.set) return;
  Object.defineProperty(Node.prototype, "textContent", {
    configurable: true, enumerable: d.enumerable,
    get() { return d.get.call(this); },
    set(v) {
      const f = this.firstChild;
      if (this.nodeType === 1 && f && f.nodeType === 3 && !f.nextSibling && f.nodeValue === String(v)) return;
      d.set.call(this, v);
    }
  });
})();

/* innerHTML for a container that is only ever written through this helper: skip when the
   markup is identical to the previous write. */
function setWidthIfChanged(el, pct) {
  if (el && el.__w !== pct) { el.__w = pct; el.style.width = pct + "%"; }
}
function setHTMLIfChanged(el, html) {
  if (el && el.__lastHTML !== html) { el.innerHTML = html; el.__lastHTML = html; }
}

const STATE = {
  view: "overview",
  lang: "tr",
  theme: "dark",
  env: null,
  config: null,
  governor: null,
  system: null,
  processes: [],
  apps: [],
  tree: [],
  history: [],
  hardware: null,
  sensors: [],
  events: [],
  serviceInfo: null,
  keepAwake: false,

  // Process Explorer state
  procMode: "flat", // flat | tree | apps
  procSort: "cpu",
  procFilter: "",
  selectedPID: 0,
  knownPIDs: new Map(), // pid -> firstSeenMs
  exitedRows: [],       // { proc, exitedAtMs }

  // Procmon state
  procmonCapturing: false,
  procmonTotal: 0,
  procmonEvents: [],
  procmonSummary: [],
  procmonShowSummary: false,
  procmonAutoscroll: true,
  procmonFilter: {
    show_process: true,
    show_filesystem: true,
    show_registry: true,
    show_network: true,
    quick_search: "",
    rules: []
  },

  // Performance & Spike forensics
  selectedSpikeIdx: -1,
  spikeTimestamp: null,
  spikeCulprits: [],

  // Cached workspace datasets
  ports: [],
  portsListenOnly: false,
  portsFilter: "",
  services: [],
  servicesStateFilter: "all",
  servicesFilter: "",
  startupItems: [],
  scheduledTasks: [],
  startupSubTab: "startup",
  containersSubTab: "docker",
  dockerInfo: { reachable: false, containers: [], compose: [], endpoint: "" },
  dockerLogs: [],
  selectedContainerID: "",
  installedApps: [],
  users: [],
  riskFindings: null,
  diskTargets: null,
  netAdapters: [],
  aiSystemReply: "",

  // Modal state
  modalPID: 0,
  modalTab: "general",
  modalForensics: null,
  modalPorts: [],
  modalStrings: [],
  modalHex: null,
  modalAI: ""
};

async function apiGet(path) {
  const res = await fetch(path, { credentials: "same-origin" });
  const data = await res.json();
  if (!res.ok) { const err = new Error(data.error || `HTTP ${res.status}`); err.data = data; throw err; }
  return data;
}

async function apiPost(path, body = {}) {
  const res = await fetch(path, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-OverTop-CSRF": "1"
    },
    body: JSON.stringify(body)
  });
  const data = await res.json();
  if (!res.ok) { const err = new Error(data.error || `HTTP ${res.status}`); err.data = data; throw err; }
  return data;
}

function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
}

function fmtBytes(b) {
  if (!b || b <= 0) return "0 B";
  const u = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0, val = Number(b);
  while (val >= 1024 && i < u.length - 1) { val /= 1024; i++; }
  return (i === 0 ? val.toFixed(0) : val.toFixed(1)) + " " + u[i];
}

function fmtUptime(sec) {
  if (!sec) return "0m";
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d}d ${h}h ${m}m` : `${h}h ${m}m`;
}

function esc(s) {
  if (s === null || s === undefined) return "";
  return String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

// jsq returns a JS string literal that is safe inside a double-quoted HTML
// attribute (onclick="fn(${jsq(x)})"). Prefer data-* + addEventListener in new code.
function jsq(s) {
  return esc(JSON.stringify(String(s === null || s === undefined ? "" : s)).replace(/</g, "\\u003c"));
}

function applyLanguage(lang) {
  STATE.lang = lang;
  document.documentElement.lang = lang;
  const dict = (window.OVERTOP_I18N && window.OVERTOP_I18N[lang]) || window.OVERTOP_I18N.tr;
  document.querySelectorAll("[data-i18n]").forEach(el => {
    const k = el.getAttribute("data-i18n");
    if (dict[k]) el.textContent = dict[k];
  });
  const helpButton=document.getElementById("helpButton");
  helpButton.title=dict.help+" (F1)";
  helpButton.setAttribute("aria-label",helpButton.title);
  const activeNav = document.querySelector(`.nav-item[data-view="${STATE.view}"] .nav-label`);
  document.querySelectorAll("#sidebarNav button.nav-item").forEach(b => b.title = b.querySelector(".nav-label").textContent);
  if (activeNav) document.getElementById("activeViewTitle").textContent = activeNav.textContent;
}

function applyTheme(theme) {
  STATE.theme = theme === "light" ? "light" : "dark";
  document.documentElement.setAttribute("data-theme", STATE.theme);
}

// Track newly spawned & recently exited processes for Process Explorer Green/Red row highlights
function trackProcessLifecycle(incoming) {
  const now = Date.now();
  const initialSeed = STATE.knownPIDs.size === 0;
  const currentSet = new Set();

  for (const p of incoming) {
    currentSet.add(p.pid);
    if (!STATE.knownPIDs.has(p.pid)) {
      STATE.knownPIDs.set(p.pid, initialSeed ? now - 10000 : now);
    }
  }

  if (!initialSeed && STATE.processes.length > 0) {
    for (const oldP of STATE.processes) {
      if (!currentSet.has(oldP.pid)) {
        STATE.exitedRows.push({ proc: oldP, exitedAt: now });
        STATE.knownPIDs.delete(oldP.pid);
      }
    }
  }
  STATE.exitedRows = STATE.exitedRows.filter(item => now - item.exitedAt < 3500);
}

// Build the process tree on demand. Preserve orphaned and recycled PID cycles
// as distinct roots instead of dropping processes or recursing indefinitely.
function processTree(processes) {
  const nodes = new Map(processes.map(process => [process.pid, { process, children: [] }]));
  const roots = [];
  for (const n of nodes.values()) {
    const p = n.process;
    const parent = nodes.get(p.ppid);
    if (!parent || !p.pid || parent === n) roots.push(n);
    else parent.children.push(n);
  }
  const visited = new Set();
  function rollup(n) {
    visited.add(n);
    n.cpu = n.process.cpu_percent || 0;
    n.mem = n.process.working_set_bytes || 0;
    n.children = n.children.filter(child => !visited.has(child));
    for (const child of n.children) {
      rollup(child);
      n.cpu += child.cpu;
      n.mem += child.mem;
    }
    n.children.sort((a,b) => b.cpu - a.cpu);
  }
  roots.forEach(rollup);
  for (const n of nodes.values()) {
    if (!visited.has(n)) { roots.push(n); rollup(n); }
  }
  return roots.sort((a,b) => b.cpu - a.cpu || b.mem - a.mem);
}

async function initApp() {
  bindShellControls();

  try {
    const boot = await apiGet("/api/bootstrap?view=overview");
    STATE.env = boot.env;
    STATE.linux = boot.snapshot?.system?.os==="linux" || boot.governor?.backend==="linux-procfs";
    if(STATE.linux){
      document.body.classList.add("linuxMonitor");
      for(const view of ["governor","network","startup","services","security","toolkit"]){
        document.querySelector(`#sidebarNav [data-view="${view}"]`).hidden=true;
      }
      byId("btnOpenFindHandle").hidden=byId("btnCleanRamQuick").hidden=true;
    }
    STATE.version = boot.version;
    STATE.config = boot.config;
    STATE.governor = boot.governor;
    STATE.hardware = boot.hardware;
    STATE.sensors = boot.sensors || [];
    STATE.events = boot.events || [];
    STATE.history = boot.history || [];
    STATE.procmonFilter = boot.procmon_filter || STATE.procmonFilter;
    STATE.procmonCapturing = !!boot.procmon_active;
    STATE.keepAwake = !!boot.keep_awake;
    STATE.serviceInfo = boot.service_info;

    if (boot.snapshot) {
      STATE.processCount = boot.snapshot.process_count;
      STATE.system = boot.snapshot.system;
      STATE.processes = boot.snapshot.processes || [];
      STATE.apps = boot.snapshot.apps || [];
      STATE.tree = null;
    }

    if (STATE.config && STATE.config.general) {
      document.getElementById("langSelect").value = STATE.config.general.language || "tr";
      applyLanguage(STATE.config.general.language || "tr");
      applyTheme(STATE.config.general.theme || "dark");
    }
    updateHeaderChrome();
    switchView("overview");
  } catch (err) {
    toast("Bootstrap error: " + err.message);
  }

  document.addEventListener("visibilitychange", syncTelemetry);
  window.addEventListener("pagehide", closeTelemetry);
  window.addEventListener("pageshow", syncTelemetry);
  syncTelemetry();
}

let stream = null;
let streamView = "";
let pmRevision = -1;
let pmLoading = false;
function closeTelemetry() {
  if (stream) stream.close();
  stream = null;
  streamView = "";
}
function syncTelemetry() {
  if (document.hidden || window.overtopMinimized) { closeTelemetry(); return; }
  const mode = STATE.view === "processes" ? "processes" : "overview";
  if (stream && streamView === mode) return;
  closeTelemetry();
  streamView = mode;
  const es = new EventSource(`/api/stream?view=${mode}`);
  stream = es;
  es.onmessage = (e) => {
    try {
      const msg = JSON.parse(e.data);
      if (es !== stream) return;
      STATE.studio = msg.studio;
      STATE.processCount = msg.process_count;
      if (!msg.overview) trackProcessLifecycle(msg.processes);
      else if (STATE.knownPIDs.size) {
        STATE.knownPIDs.clear();
        STATE.exitedRows = [];
      }
      STATE.system = msg.system || STATE.system;
      STATE.processes = msg.processes || STATE.processes;
      STATE.apps = msg.apps || STATE.apps;
      STATE.tree = null;
      STATE.governor = msg.governor || STATE.governor;
      if (msg.config) STATE.config = msg.config;
      STATE.procmonCapturing = !!msg.procmon_active;
      STATE.procmonTotal = msg.procmon_buffered || 0;
      if (STATE.view === "procmon" && pmRevision !== msg.procmon_revision) refreshProcmon(msg.procmon_revision);
      STATE.keepAwake = !!msg.keep_awake;

      if (msg.system && msg.system.timestamp !== STATE.history[STATE.history.length - 1]?.timestamp) {
        STATE.history.push(msg.system);
        if (STATE.history.length > 300) STATE.history.shift();
      }
      updateHeaderChrome();
      updateLiveViewData();
    } catch (_) {}
  };

}

// Refresh the visible table only when capture data or filter rules change.
async function refreshProcmon(revision) {
  if (pmLoading || document.hidden || window.overtopMinimized) return;
  pmLoading = true;
  const summary = STATE.procmonShowSummary;
  try {
    const res = await apiGet(summary ? "/api/procmon/summary" : "/api/procmon/events?limit=350");
    if (STATE.view !== "procmon" || summary !== STATE.procmonShowSummary || document.hidden) return;
    if (summary) STATE.procmonSummary = res.summary || [];
    else STATE.procmonEvents = res.events || [];
    pmRevision = revision;
    renderProcmonTableOnly();
  } catch (err) { toast(err.message); }
  finally { pmLoading = false; }
}

function bindShellControls() {
  document.getElementById("btnToggleSidebar").onclick = () => {
    document.getElementById("sidebar").classList.toggle("collapsed");
  };

  document.querySelectorAll("#sidebarNav button.nav-item").forEach(btn => {
    btn.onclick = () => switchView(btn.dataset.view);
  });

  document.getElementById("btnToggleTheme").onclick = async () => {
    const next = STATE.theme === "dark" ? "light" : "dark";
    try {
      STATE.config = (await apiPost("/api/settings", { theme: next })).config;
      applyTheme(next);
      updateLiveViewData();
    } catch (err) { toast(err.message); }
  };

  document.getElementById("langSelect").onchange = async (e) => {
    const lang = e.target.value;
    try {
      STATE.config = (await apiPost("/api/settings", { language: lang })).config;
      applyLanguage(lang);
      updateHeaderChrome();
      switchView(STATE.view);
    } catch (err) { e.target.value = STATE.lang; toast(err.message); }
  };

  document.addEventListener("click", e => {
    if (!e.target.closest("#more") || e.target.closest("#more button")) document.getElementById("more").open = false;
  });
  document.getElementById("btnCleanRamQuick").onclick = async () => {
    if (!confirm(L("Arka plan uygulamalarının bellek kümeleri daraltılsın mı?", "Trim background working sets?"))) return;
    toast("Arka plan süreçlerinin bellek kümeleri daraltılıyor...");
    try {
      const rep = await apiPost("/api/toolkit/clean-ram");
      toast(`RAM Temizlendi: ${rep.trimmed_processes} süreç daraltıldı, ${fmtBytes(rep.reclaimed_bytes)} kazanıldı`);
    } catch (err) { toast(err.message); }
  };

  document.getElementById("btnOpenFindHandle").onclick = () => openHandleModal();
  document.getElementById("btnOpenCmdPalette").onclick = () => openCmdModal();

  window.addEventListener("click", () => hideContextMenu());
  window.addEventListener("keydown", (e) => {
    if (e.key==="F1") {
      e.preventDefault();
      if (!e.repeat) openGuide();
      return;
    }
    if (byId("guide")?.open) {
      if ((e.ctrlKey || e.metaKey) && ["f","k","s"].includes(e.key.toLowerCase())) {
        e.preventDefault();
        byId("guideSearch")?.focus();
      }
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.shiftKey && e.key.toLowerCase() === "s") { e.preventDefault(); if (!e.repeat) markNow(); }
    else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      openCmdModal();
    } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
      e.preventDefault();
      if(!STATE.linux)openHandleModal();
    } else if (e.key === "Escape") {
      if (document.querySelector("dialog[open]")) return;
      if (!document.querySelector(".modal-backdrop.open, .ctx-menu.open, #more[open]")) closeProcModal();
      closeHandleModal();
      closeCmdModal();
      hideContextMenu();
    }
  });
}

function updateHeaderChrome() {
  const sys = STATE.system;
  const gov = STATE.governor;
  const env = STATE.env;

  document.getElementById("badgeProcCount").textContent = STATE.processCount ?? STATE.processes.length;
  const pmBadge = document.getElementById("badgeProcmonCount");
  pmBadge.textContent = STATE.procmonTotal;
  pmBadge.classList.toggle("live", STATE.procmonCapturing);

  if (env) {
    document.getElementById("brandModeBadge").textContent = `${String(env.mode).toUpperCase()} v${STATE.version}`;
    document.getElementById("statusLeft").textContent =
      `${L("Yerel izleme","Local monitor")}  ·  ${sys?.os || ""}  ·  ${sys?.arch || ""}`;
  }
  if (sys) {
    const cpu = sys.cpu_total_percent || 0;
    const ram = sys.memory ? sys.memory.used_percent : 0;
    document.getElementById("sbCpuVal").textContent = cpu.toFixed(1) + "%";
    setWidthIfChanged(document.getElementById("sbCpuBar"), Math.round(Math.min(100, cpu)));
    document.getElementById("sbRamVal").textContent = ram.toFixed(1) + "%";
    setWidthIfChanged(document.getElementById("sbRamBar"), Math.round(Math.min(100, ram)));
    document.getElementById("sbHostInfo").textContent =
      `${sys.hostname} (${sys.os}/${sys.arch}) • Up ${fmtUptime(sys.uptime_seconds)}`;
  }
  if (gov) {
    const govBtn = document.getElementById("btnToggleGovMode");
    govBtn.textContent = STATE.linux?L("Linux · İzleme","Linux · Monitor"):modeText(gov);
    govBtn.className = gov.pending_restores || (gov.governor_enabled && !gov.dry_run) ? "warn" : "";
    updateStudio();
    const rBadge = document.getElementById("rescueBadge");
    if (gov.rescue && gov.rescue.engaged) {
      rBadge.textContent = `RESCUE CORE: ACTIVE (${gov.rescue.constrained_processes})`;
      rBadge.className = "badge badge-red";
    } else {
      rBadge.textContent = "RESCUE CORE: STANDBY";
      rBadge.className = "badge badge-green";
    }
    document.getElementById("statusRight").textContent =
      `${L("Örnek","Samples")} ${gov.samples_collected}   ·   ${L("Simülasyon","Simulated")} ${gov.decisions_simulated}   ·   ${L("Uygulanan","Applied")} ${gov.decisions_enforced}`;
  }
}

function switchView(view, inspection = null) {
  if (STATE.view === "inspector" && view !== "inspector") leaveInspector();
  if (view === "inspector" && STATE.view !== view) inspector.origin = STATE.view;
  STATE.view = view;
  document.body.dataset.workspace = view;
  document.getElementById("more").open = false;
  if(!document.querySelector(`#advanced [data-view="${view}"]`)) byId("advanced").open=false;
  syncTelemetry();
  if (view === "procmon") pmRevision = -1;
  if (view !== "processes") STATE.selectedPID = 0;
  document.querySelectorAll("#sidebarNav button.nav-item").forEach(b => {
    const active = b.dataset.view === view;
    b.classList.toggle("active", active);
    if (active) {
      if (b.closest("details")) b.closest("details").open = true;
      const lbl = b.querySelector(".nav-label");
      if (lbl) document.getElementById("activeViewTitle").textContent = lbl.textContent;
    }
  });

  const c = document.getElementById("workspaceContainer");
  c.scrollTop = 0;
  c.className = (view === "processes" || view === "procmon") ? "workspace-body no-pad" : "workspace-body";

  switch (view) {
    case "overview": renderOverviewShell(c); break;
    case "inspector": renderInspector(c, inspection); break;
    case "incidents": renderIncidents(c); break;
    case "detections": renderDetections(c); break;
    case "forensics": renderForensics(c); break;
    case "profiles": renderProfiles(c); break;
    case "workloads": renderWorkloads(c); break;
    case "processes": renderProcessesShell(c); break;
    case "procmon": renderProcmonShell(c); break;
    case "performance": renderPerformanceShell(c); break;
    case "network": renderNetworkShell(c); break;
    case "services": renderServicesShell(c); break;
    case "startup": renderStartupShell(c); break;
    case "containers": renderContainersShell(c); break;
    case "hardware": renderHardwareShell(c); break;
    case "governor": renderGovernorShell(c); break;
    case "security": renderSecurityShell(c); break;
    case "toolkit": renderToolkitShell(c); break;
    case "settings": renderSettingsShell(c); break;
  }
  updateLiveViewData();
}

function updateLiveViewData() {
  switch (STATE.view) {
    case "overview": updateOverviewLive(); break;
    case "processes": updateProcessesTableOnly(); break;
    case "performance": updatePerformanceLive(); break;
  }
}

/* ==================== 1. OVERVIEW WORKSPACE ==================== */
function renderOverviewShell(c) {
  const metric = (id,label,sub,color)=>`<div class="card metric">
    <div class="metricHead"><span>${label}</span><small id="ov${id}Hint"></small></div>
    <strong id="ov${id}Val">—</strong><canvas id="spark${id}" aria-hidden="true" data-color="${color}"></canvas>
    <div class="card-sub" id="${sub}">—</div></div>`;
  c.innerHTML = `
    <section class="cards-grid stats">
      ${metric("Cpu",L("İşlemci","Processor"),"ovCpuModel","#ff394c")}
      ${metric("Mem",L("Bellek","Memory"),"ovMemSub","#b8b5be")}
      ${metric("Disk",L("Disk aktarımı","Disk I/O"),"ovDiskSub","#ff394c")}
      ${metric("Net",L("Ağ trafiği","Network"),"ovNetSub","#b8b5be")}
    </section>
    <section class="overviewGrid">
      <div class="card">
        <div class="row"><h2>${L("Kaynak geçmişi","Resource history")}</h2><button class="textLink" data-onclick="switchView('performance')">${L("Ayrıntılar","Details")} ↗</button></div>
        ${chartKey()}
        <div class="chart-box"><canvas id="ovTimelineCanvas" data-onclick="switchView('performance')"></canvas></div>
      </div>
      <div class="card topApps"><div class="row"><h2>${L("En yoğun uygulamalar","Top applications")}</h2><button class="textLink" data-onclick="switchView('processes')">${L("Tümü","All")} →</button></div>
        <div class="table-wrap"><table class="data-grid">
        <thead><tr><th>${L("Uygulama","App")}</th><th class="right" data-st="width:16%">${L("Adet","Count")}</th><th class="right" data-st="width:20%">CPU</th><th class="right" data-st="width:26%">RAM</th></tr></thead>
        <tbody id="ovTopAppsBody"></tbody></table></div>
      </div>
    </section>
    <section class="card focusBar"><div class="markIcon">◎</div>
      <div><h2 id="focusTitle">${L("Az önce ne oldu?","What just happened?")}</h2>
      <p id="focusNote">${L("Son 60 saniyeyi incele veya bir yavaşlamayı kaydet.","Inspect the last 60 seconds or mark a slowdown.")}</p></div>
      <button class="btn" data-onclick="switchView('incidents')">${L("Zaman çizelgesi","Timeline")} →</button>
    </section>`;
  updateStudio();
}

function updateOverviewLive() {
  const sys = STATE.system;
  if (!sys || !document.getElementById("ovCpuVal")) return;
  const put=(id,t)=>document.getElementById("ov"+id).textContent=t;
  put("CpuVal",pct(sys.cpu_total_percent));
  put("CpuHint",`${sys.cores?.length||0} ${L("çekirdek","cores")}`);
  put("CpuModel",STATE.hardware?.cpu_model||sys.arch);
  put("MemVal",pct(sys.memory?.used_percent));
  put("MemSub",`${fmtBytes(sys.memory.used_bytes)} / ${fmtBytes(sys.memory.total_bytes)}`);
  put("MemHint",sys.memory.pressure_level==="normal"?"Normal":sys.memory.pressure_level||"");
  for(const [id,read,write] of [["Disk",sys.disk.read_bytes_per_sec,sys.disk.write_bytes_per_sec],["Net",sys.network.rx_bytes_per_sec,sys.network.tx_bytes_per_sec]]) {
    put(id+"Val",fmtBytes(read+write)+"/s");
    put(id+"Sub",`↓ ${fmtBytes(read)}/s    ↑ ${fmtBytes(write)}/s`);
  }
  drawSparks();
  const tbody = document.getElementById("ovTopAppsBody");
  if (tbody) {
    setHTMLIfChanged(tbody, (STATE.apps || []).slice(0, 9).map(a => `
      <tr data-onclick="STATE.procMode='apps';switchView('processes')">
        <td><strong>${esc(a.app_name)}</strong> ${a.eco_process_count > 0 ? '<span class="badge badge-green">ECO</span>' : ''}</td>
        <td class="right mono">${a.process_count}</td>
        <td class="right mono">${(a.total_cpu_percent || 0).toFixed(1)}%</td>
        <td class="right mono">${fmtBytes(a.total_mem_bytes)}</td>
      </tr>
    `).join(""));
  }

  const canvas = document.getElementById("ovTimelineCanvas");
  if (canvas) {
    drawDualTimeline(canvas);
  }
}

async function applyGovPreset(preset) {
  if (preset !== "off" && !STATE.governor?.dry_run && !confirmRules()) return;

  try {
    const res = await apiPost("/api/governor/update", { action: "preset", preset });
    STATE.config = res.config;
    STATE.governor = res.governor;
    updateHeaderChrome();
    updateLiveViewData();
    switchView("governor");
    toast(res.governor.pending_restores ? "Ayar kaydedildi. Önceki kısıtların geri alınması bekleniyor." : `Governor seviyesi güncellendi: ${preset.toUpperCase()}`);
  } catch (err) { toast(err.message); }
}

/* ==================== 2. PROCESS EXPLORER / HACKER WORKSPACE ==================== */
function renderProcessesShell(c) {
  c.innerHTML = `
    <div class="sub-toolbar">
      <div class="sub-toolbar-group">
        <div class="segmented" id="procModeSeg">
          <button class="seg-btn ${STATE.procMode==='flat'?'active':''}" data-onclick="setProcMode('flat')">${L("Düz liste","List")}</button>
          <button class="seg-btn ${STATE.procMode==='tree'?'active':''}" data-onclick="setProcMode('tree')">${L("Süreç ağacı","Process tree")}</button>
          <button class="seg-btn ${STATE.procMode==='apps'?'active':''}" data-onclick="setProcMode('apps')">${L("Uygulamalar","Applications")}</button>
        </div>
        <input class="input" id="procFilterBox" data-st="width:200px" placeholder="${L("Ad, PID veya uygulama ara","Search name, PID or app")}" value="${esc(STATE.procFilter)}" />
      </div>
      <div class="sub-toolbar-group" id="procActions">
        <button class="btn btn-sm" id="procGpuBtn" data-onclick="toggleProcGpu()">GPU</button>
        <button class="btn btn-sm btn-primary" data-onclick="inspectSelectedOrPrompt()">${L("Derin incele","Inspect")}</button>
        <button class="btn btn-sm btn-emerald" data-onclick="quickSelectedAction('eco_on')">EcoQoS</button>
        <button class="btn btn-sm btn-amber" data-onclick="quickSelectedAction('trim')">${L("Belleği daralt","Trim memory")}</button>
        <button class="btn btn-sm btn-danger" data-onclick="quickSelectedAction('kill')">${L("Sonlandır","End process")}</button>
      </div>
    </div>
    <div id="procGpuPanel" class="hidden" data-st="padding:8px 12px;border-bottom:1px solid var(--border)"></div>
    <div class="table-wrap">
      <table class="data-grid">
        <thead id="procTableHead"></thead>
        <tbody id="procTableBody"></tbody>
      </table>
    </div>
    <div class="legend-strip">${L("Çift tıkla incele · Sağ tıkla diğer işlemleri aç","Double-click to inspect · Right-click for actions")}<span data-st="margin-left:auto">${L("Ön plan","Foreground")} · EcoQoS · ${L("Korumalı","Protected")}</span></div>
  `;

  if(STATE.linux)c.querySelector(".legend-strip").textContent=L("Çift tıkla incele · Linux izleme modu","Double-click to inspect · Linux monitor");
  document.getElementById("procFilterBox").oninput = (e) => {
    STATE.procFilter = e.target.value;
    updateProcessesTableOnly();
  };
  renderProcessHead();
}

function setProcMode(mode) {
  STATE.selectedPID = 0;
  STATE.procMode = mode;
  document.querySelectorAll("#procModeSeg .seg-btn").forEach((b, i) => {
    const m = ["flat", "tree", "apps"][i];
    b.classList.toggle("active", m === mode);
  });
  renderProcessHead();
  updateProcessesTableOnly();
}

function setProcSort(field) {
  STATE.procSort = field;
  renderProcessHead();
  updateProcessesTableOnly();
}

function renderProcessHead() {
  const head = document.getElementById("procTableHead");
  if (!head) return;
  if (STATE.procMode === "apps") {
    head.innerHTML = `<tr>
      <th data-st="width:28%">Uygulama Grubu</th>
      <th class="right" data-st="width:9%">Süreç</th>
      <th class="right" data-st="width:10%">Thread</th>
      <th class="right" data-st="width:16%">Toplam CPU %</th>
      <th class="right" data-st="width:15%">Toplam Bellek</th>
      <th class="right" data-st="width:13%">Disk I/O</th>
      <th data-st="width:9%">Durum</th>
    </tr>`;
    return;
  }
  const arrow = (f) => STATE.procSort === f ? " ▼" : "";
  head.innerHTML = `<tr>
    <th data-st="width:74px" data-onclick="setProcSort('pid')">PID${arrow('pid')}</th>
    <th data-st="width:24%" data-onclick="setProcSort('name')">${L("Süreç adı","Name")}${arrow('name')}</th>
    <th data-st="width:14%">${L("Uygulama","App")}</th>
    <th class="right" data-st="width:13%" data-onclick="setProcSort('cpu')">CPU %${arrow('cpu')}</th>
    <th class="right" data-st="width:12%" data-onclick="setProcSort('mem')">RAM${arrow('mem')}</th>
    <th class="right" data-st="width:11%" data-onclick="setProcSort('io')">I/O${arrow('io')}</th>
    <th class="right" data-st="width:68px">${L("İş parç.","Threads")}</th>
    <th data-st="width:12%">${L("Kullanıcı","User")}</th>
    <th data-st="width:110px">${L("Durum","Status")}</th>
  </tr>`;
}

// Reuse unchanged rows even when sorting moves them to a different position.
// Each tbody owns the cache, so switching workspaces releases detached nodes.
function patchRows(body, entries, keyOf, render) {
  const previous = body.rowCache || new Map();
  const next = new Map();
  let cursor = body.firstElementChild;
  const factory = document.createElement("template");
  for (const entry of entries) {
    const key = keyOf(entry);
    const html = render(entry);
    let item = previous.get(key);
    if (!item || item.html !== html) {
      factory.innerHTML = html.trim();
      const fresh = factory.content.firstElementChild;
      if (item && item.node.className === fresh.className && item.node.cells.length === fresh.cells.length) {
        // Same row, new numbers: rewrite only the cells that changed so unchanged cells keep their layout.
        for (let i = 0; i < fresh.cells.length; i++) {
          if (item.node.cells[i].innerHTML !== fresh.cells[i].innerHTML) item.node.cells[i].replaceChildren(...fresh.cells[i].childNodes);
        }
        item.html = html;
      } else {
        if (item && item.node === cursor) cursor = cursor.nextElementSibling;
        item?.node.remove();
        item = { html, node: fresh };
      }
    }
    if (item.node === cursor) cursor = cursor.nextElementSibling;
    else body.insertBefore(item.node, cursor);
    next.set(key, item);
  }
  while (cursor) {
    const old = cursor;
    cursor = cursor.nextElementSibling;
    old.remove();
  }
  body.rowCache = next;
}

function updateProcessesTableOnly() {
  const tbody = document.getElementById("procTableBody");
  if (!tbody) return;
  const selected = STATE.processes.find(p => p.pid === STATE.selectedPID);
  const actions = document.querySelectorAll("#procActions button");
  actions.forEach((b,i)=>b.disabled = !selected || (i>0 && (selected.is_protected || STATE.procMode==="apps")));
  const q = STATE.procFilter.trim().toLowerCase();
  if(q && selected && ![selected.name,selected.pid,selected.app_name,selected.username].some(v=>String(v||"").toLowerCase().includes(q))) actions.forEach(b=>b.disabled=true);
  const now = Date.now();

  if (STATE.procMode === "apps") {
    const list = (STATE.apps || []).filter(a => !q || a.app_name.toLowerCase().includes(q));
    patchRows(tbody, list, a => a.app_name, a => {
      const leadPID = a.lead_pid || 0;
      return `<tr class="${leadPID===STATE.selectedPID?'selected':''}"
                  data-onclick="selectPID(${leadPID})"
                  data-ondblclick="openProcModal(${leadPID})">
        <td><strong>${esc(a.app_name)}</strong></td>
        <td class="right mono">${a.process_count}</td>
        <td class="right mono">${a.thread_count}</td>
        <td class="right mono">${renderMiniBarCell(a.total_cpu_percent, 'var(--accent)')}</td>
        <td class="right mono">${fmtBytes(a.total_mem_bytes)}</td>
        <td class="right mono">${fmtBytes(a.total_io_bps)}/s</td>
        <td>${a.has_foreground ? `<span class="badge badge-blue">${L("Ön plan","FG")}</span> ` : ''}${a.eco_process_count > 0 ? '<span class="badge badge-green">ECO</span>' : ''}</td>
      </tr>`;
    });
    return;
  }

  let rows = [];
  if (STATE.procMode === "tree") {
    const walk = (nodes, depth) => {
      for (const n of nodes || []) {
        const p = n.process;
        if (!q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q) || (p.app_name||"").toLowerCase().includes(q)) {
          rows.push({ p, depth, exited: false });
        }
        walk(n.children, Math.min(depth + 1, 10));
      }
    };
    if (!STATE.tree) STATE.tree = processTree(STATE.processes);
    walk(STATE.tree, 0);
  } else {
    const filtered = (STATE.processes || []).filter(p =>
      !q || p.name.toLowerCase().includes(q) || String(p.pid).includes(q) ||
      (p.app_name||"").toLowerCase().includes(q) || (p.username||"").toLowerCase().includes(q)
    );
    if (STATE.procSort !== "cpu") filtered.sort((a, b) => {
      switch (STATE.procSort) {
        case "mem": return (b.working_set_bytes || 0) - (a.working_set_bytes || 0);
        case "io": return ((b.io_read_per_sec||0)+(b.io_write_per_sec||0)) - ((a.io_read_per_sec||0)+(a.io_write_per_sec||0));
        case "pid": return a.pid - b.pid;
        case "name": return a.name.localeCompare(b.name);
        default: return (b.cpu_percent || 0) - (a.cpu_percent || 0) || (b.working_set_bytes || 0) - (a.working_set_bytes || 0);
      }
    });
    rows = filtered.map(p => ({ p, depth: 0, exited: false }));
    for (const ex of STATE.exitedRows) {
      if (!q || ex.proc.name.toLowerCase().includes(q)) {
        rows.unshift({ p: ex.proc, depth: 0, exited: true });
      }
    }
  }

  patchRows(tbody, rows, row => row.p.pid + (row.exited ? "-exit" : ""), ({ p, depth, exited }) => {
    const firstSeen = STATE.knownPIDs.get(p.pid) || 0;
    const isNew = !exited && (now - firstSeen < 3500);
    const cls = [
      p.pid === STATE.selectedPID ? "selected" : "",
      exited ? "row-exited" : "",
      isNew ? "row-new" : "",
      p.is_foreground ? "row-fg" : "",
      p.is_eco_mode ? "row-eco" : "",
      p.is_protected ? "row-protected" : ""
    ].filter(Boolean).join(" ");

    const indent = depth > 0 ? `<span data-st="color:var(--text-muted)">${"&nbsp;&nbsp;".repeat(depth)}├─ </span>` : "";
    const ioRate = (p.io_read_per_sec || 0) + (p.io_write_per_sec || 0);
    const badges = [
      exited ? `<span class="badge badge-red">${L("Bitti","Exited")}</span>` : '',
      isNew ? `<span class="badge badge-green">${L("Yeni","New")}</span>` : '',
      p.is_foreground ? `<span class="badge badge-blue">${L("Ön plan","FG")}</span>` : '',
      p.is_eco_mode ? '<span class="badge badge-green">ECO</span>' : '',
      p.is_protected ? `<span class="badge badge-muted">${L("Sistem","System")}</span>` : ''
    ].filter(Boolean).join(" ");

    const cpuCol = p.cpu_percent > 35 ? "var(--crimson)" : (p.cpu_percent > 12 ? "var(--amber)" : "var(--accent)");

    return `<tr class="${cls}"
                data-onclick="selectPID(${p.pid})"
                data-ondblclick="openProcModal(${p.pid})"
                data-oncontextmenu="showProcContextMenu(event, ${p.pid}, ${esc(JSON.stringify(p.name))}, ${!!p.is_eco_mode})">
      <td class="mono">${p.pid}</td>
      <td class="proc-name-cell" title="${esc(p.exe_path || p.name)}">${indent}<strong>${esc(p.name)}</strong></td>
      <td data-st="color:var(--text-secondary)">${esc(p.app_name || "")}</td>
      <td class="right mono">${renderMiniBarCell(p.cpu_percent || 0, cpuCol)}</td>
      <td class="right mono">${fmtBytes(p.working_set_bytes)}</td>
      <td class="right mono">${ioRate > 0 ? fmtBytes(ioRate) + "/s" : "—"}</td>
      <td class="right mono">${p.thread_count || 0}</td>
      <td data-st="color:var(--text-secondary)">${esc(p.username || "—")}</td>
      <td>${badges}</td>
    </tr>`;
  });
}

function renderMiniBarCell(pct, color) {
  const w = Math.min(100, Math.max(0, pct || 0));
  return `<div class="cell-bar-wrap">
    <span>${(pct || 0).toFixed(1)}%</span>
    <div class="cell-mini-bar"><div class="cell-mini-fill" data-st="width:${w}%;background:${color}"></div></div>
  </div>`;
}

function selectPID(pid) {
  STATE.selectedPID = pid;
  updateProcessesTableOnly();
}

function inspectSelectedOrPrompt() {
  if (STATE.selectedPID > 0) openProcModal(STATE.selectedPID);
}

async function quickSelectedAction(action) {
  if (!STATE.selectedPID) { toast("Önce tablodan bir süreç seçin"); return; }
  const p = STATE.processes.find(x => x.pid === STATE.selectedPID);
  try {
    if (!p || p.is_protected || !allowAction(p.pid, p.name, action)) return;
    await apiPost("/api/process/action", { pid: STATE.selectedPID, name: p ? p.name : "", action });
    toast(`PID ${STATE.selectedPID}: ${action} uygulandı`);
  } catch (err) { toast(err.message); }
}

/* ==================== 3. PROCMON LIVE ACTIVITY STREAM ==================== */
function renderProcmonShell(c) {
  const f = STATE.procmonFilter;
  c.innerHTML = `
    <div class="sub-toolbar">
      <div class="sub-toolbar-group">
        <button class="btn btn-sm ${STATE.procmonCapturing?'btn-danger':'btn-primary'}" id="btnPmToggle" data-onclick="toggleProcmonCapture()">
          ${STATE.procmonCapturing ? '⏸ Yakalamayı Duraklat' : '▶ Canlı Yakalamayı Başlat'}
        </button>
        <button class="btn btn-sm" data-onclick="clearProcmonEvents()">Temizle</button>
        <div class="segmented">
          <button class="seg-btn ${f.show_process?'active':''}" data-onclick="togglePmCat('show_process')">Process</button>
          <button class="seg-btn ${f.show_filesystem?'active':''}" data-onclick="togglePmCat('show_filesystem')">FileSystem</button>
          <button class="seg-btn ${f.show_registry?'active':''}" data-onclick="togglePmCat('show_registry')">Registry / Plist</button>
          <button class="seg-btn ${f.show_network?'active':''}" data-onclick="togglePmCat('show_network')">Network</button>
        </div>
        <input class="input" id="pmQuickSearch" data-st="width:210px" placeholder="Hızlı ara (süreç, yol, IP, işlem)..." value="${esc(f.quick_search || '')}" />
      </div>
      <div class="sub-toolbar-group">
        <button class="btn btn-sm ${STATE.procmonShowSummary?'active-pill':''}" data-onclick="togglePmSummary()">Süreç Etkinlik Özeti</button><small>Örnekler arasındaki kısa olaylar kaçabilir. Sahibi bilinmeyen kayıtlar özete girmez.</small>
        <button class="btn btn-sm" data-onclick="exportProcmonJSON()">JSON Dışa Aktar</button>
      </div>
    </div>

    <!-- Procmon Rule-Based Include / Exclude Filter Builder -->
    <div class="sub-toolbar" data-st="background:var(--bg-sidebar);padding:7px 14px">
      <div class="sub-toolbar-group">
        <span data-st="font-size:11px;font-weight:700;color:var(--text-secondary)">KURAL EKLE:</span>
        <select class="select" id="pmRuleField">
          <option value="process">Process Name</option>
          <option value="pid">PID</option>
          <option value="operation">Operation</option>
          <option value="path">Path / Endpoint</option>
          <option value="result">Result</option>
        </select>
        <select class="select" id="pmRuleRel">
          <option value="contains">contains</option>
          <option value="is">is</option>
          <option value="is_not">is not</option>
          <option value="begins_with">begins with</option>
          <option value="ends_with">ends with</option>
        </select>
        <input class="input" id="pmRuleVal" data-st="width:165px" placeholder="Değer (örn: .tmp, chrome)" />
        <select class="select" id="pmRuleAct">
          <option value="include">Include (Dahil Et)</option>
          <option value="exclude">Exclude (Hariç Tut)</option>
        </select>
        <button class="btn btn-sm btn-primary" data-onclick="addProcmonRule()">+ Ekle</button>
        <div id="pmActiveRules" data-st="display:flex;gap:5px;flex-wrap:wrap"></div>
      </div>
    </div>

    <div class="table-wrap" id="pmScrollWrap">
      <table class="data-grid">
        <thead id="pmHead"></thead>
        <tbody id="pmBodyRows"></tbody>
      </table>
    </div>
  `;

  document.getElementById("pmQuickSearch").oninput = async (e) => {
    STATE.procmonFilter.quick_search = e.target.value;
    await apiPost("/api/procmon/control", { action: "set_filter", filter: STATE.procmonFilter });
  };

  // Auto-start capture the first time user opens Procmon tab if buffer is empty
  if (!STATE.procmonCapturing && STATE.procmonTotal === 0) {
    toggleProcmonCapture();
  } else {
    renderProcmonRuleChips();
    renderProcmonTableOnly();
  }
}

async function toggleProcmonCapture() {
  const act = STATE.procmonCapturing ? "pause" : "start";
  const res = await apiPost("/api/procmon/control", { action: act });
  STATE.procmonCapturing = res.capturing;
  const btn = document.getElementById("btnPmToggle");
  if (btn) {
    btn.textContent = STATE.procmonCapturing ? "⏸ Yakalamayı Duraklat" : "▶ Canlı Yakalamayı Başlat";
    btn.className = `btn btn-sm ${STATE.procmonCapturing ? 'btn-danger' : 'btn-primary'}`;
  }
}

async function clearProcmonEvents() {
  await apiPost("/api/procmon/control", { action: "clear" });
  STATE.procmonEvents = [];
  STATE.procmonSummary = [];
  STATE.procmonTotal = 0;
  renderProcmonTableOnly();
}

async function togglePmCat(key) {
  STATE.procmonFilter[key] = !STATE.procmonFilter[key];
  await apiPost("/api/procmon/control", { action: "set_filter", filter: STATE.procmonFilter });
  switchView("procmon");
}

async function addProcmonRule() {
  const val = document.getElementById("pmRuleVal").value.trim();
  if (!val) return;
  STATE.procmonFilter.rules = STATE.procmonFilter.rules || [];
  STATE.procmonFilter.rules.push({
    field: document.getElementById("pmRuleField").value,
    relation: document.getElementById("pmRuleRel").value,
    value: val,
    action: document.getElementById("pmRuleAct").value
  });
  document.getElementById("pmRuleVal").value = "";
  await apiPost("/api/procmon/control", { action: "set_filter", filter: STATE.procmonFilter });
  renderProcmonRuleChips();
}

async function removeProcmonRule(idx) {
  STATE.procmonFilter.rules.splice(idx, 1);
  await apiPost("/api/procmon/control", { action: "set_filter", filter: STATE.procmonFilter });
  renderProcmonRuleChips();
}

function renderProcmonRuleChips() {
  const box = document.getElementById("pmActiveRules");
  if (!box) return;
  const rules = STATE.procmonFilter.rules || [];
  box.innerHTML = rules.map((r, i) => `
    <span class="badge ${r.action==='include'?'badge-green':'badge-red'}" data-st="cursor:pointer" data-onclick="removeProcmonRule(${i})">
      ${esc(r.action.toUpperCase())}: ${esc(r.field)} ${esc(r.relation)} "${esc(r.value)}" ✕
    </span>
  `).join("");
}

function togglePmSummary() {
  STATE.procmonShowSummary = !STATE.procmonShowSummary;
  switchView("procmon");
}

function renderProcmonTableOnly() {
  const head = document.getElementById("pmHead");
  const body = document.getElementById("pmBodyRows");
  if (!head || !body) return;

  if (STATE.procmonShowSummary) {
    head.innerHTML = `<tr>
      <th data-st="width:90px">PID</th>
      <th data-st="width:28%">Süreç Adı</th>
      <th class="right">Process Olayları</th>
      <th class="right">FileSystem Olayları</th>
      <th class="right">Registry / Plist</th>
      <th class="right">Network Olayları</th>
      <th class="right">Toplam Olay</th>
    </tr>`;
    body.innerHTML = (STATE.procmonSummary || []).map(s => `
      <tr data-ondblclick="if(${s.pid}>4)openProcModal(${s.pid})">
        <td class="mono">${s.pid}</td>
        <td><strong>${esc(s.process_name)}</strong></td>
        <td class="right mono">${s.process_events}</td>
        <td class="right mono">${s.file_events}</td>
        <td class="right mono">${s.registry_events}</td>
        <td class="right mono">${s.network_events}</td>
        <td class="right mono"><strong>${s.total_events}</strong></td>
      </tr>
    `).join("");
    return;
  }

  head.innerHTML = `<tr>
    <th data-st="width:104px">Saat</th>
    <th data-st="width:105px">Kategori</th>
    <th data-st="width:70px">PID</th>
    <th data-st="width:16%">Süreç</th>
    <th data-st="width:15%">İşlem (Operation)</th>
    <th data-st="width:31%">Yol / Uç Nokta (Path)</th>
    <th data-st="width:90px">Sonuç</th>
    <th>Detay</th>
  </tr>`;

  const catBadge = (cat) => {
    switch (cat) {
      case "Process": return '<span class="badge badge-blue">Process</span>';
      case "FileSystem": return '<span class="badge badge-amber">FileSystem</span>';
      case "Registry": return '<span class="badge badge-violet">Registry</span>';
      case "Network": return '<span class="badge badge-green">Network</span>';
      default: return esc(cat);
    }
  };

  body.innerHTML = (STATE.procmonEvents || []).map(ev => {
    const t = new Date(ev.timestamp).toLocaleTimeString([], { hour12: false }) + "." +
      String(new Date(ev.timestamp).getMilliseconds()).padStart(3, "0");
    return `<tr data-ondblclick="if(${ev.pid}>4)openProcModal(${ev.pid})">
      <td class="mono" data-st="color:var(--text-secondary)">${t}</td>
      <td>${catBadge(ev.category)}</td>
      <td class="mono">${ev.pid_known ? ev.pid : "—"}</td>
      <td><strong>${ev.pid_known ? esc(ev.process_name) : "Bilinmiyor"}</strong></td>
      <td class="mono">${esc(ev.operation)}<br><small>${esc(ev.source)} · ${esc(ev.measurement)}${ev.interval_ms ? " / " + ev.interval_ms + " ms" : ""}</small></td>
      <td class="mono" title="${esc(ev.path)}">${esc(ev.path || "—")}</td>
      <td><span class="badge badge-muted">${esc(ev.result)}</span></td>
      <td data-st="color:var(--text-secondary)" title="${esc(ev.detail)}">${esc(ev.detail)}</td>
    </tr>`;
  }).join("");

  if (STATE.procmonAutoscroll && STATE.procmonCapturing) {
    const wrap = document.getElementById("pmScrollWrap");
    if (wrap) wrap.scrollTop = wrap.scrollHeight;
  }
}

async function exportProcmonJSON() {
  let events;
  try {
    const res = await apiGet("/api/procmon/events?limit=350");
    events = res.events || [];
  } catch (err) { toast(err.message); return; }
  const blob = new Blob([JSON.stringify(events, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `overtop-procmon-${Date.now()}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/* ==================== 4. PERFORMANCE & SPIKE FORENSICS ==================== */
function renderPerformanceShell(c) {
  c.innerHTML = `
    <div class="card">
      <div class="card-title">
        <span>${L("Bir an seçerek yükü inceleyin","Select a point to inspect load")}</span>
        <button class="btn btn-sm btn-amber" data-onclick="inspectPeakSpike()">${L("Son 30 dakikanın zirvesi","Peak in last 30 min")}</button>
      </div>
      ${chartKey()}<div class="chart-box" data-st="height:210px">
        <canvas id="perfMainCanvas"></canvas>
      </div>
    </div>

    <div class="split-2" data-st="flex:1">
      <div class="card">
        <div class="card-title"><span>${L("Mantıksal çekirdekler","Logical cores")}</span></div>
        <div class="cores-grid" id="perfCoresGrid"></div>
      </div>

      <div class="card" data-st="padding:0;overflow:hidden">
        <div data-st="padding:11px 14px;border-bottom:1px solid var(--border)">
          <div class="card-title" data-st="margin:0" id="spikePanelTitle">${L("Yükü artan süreçler","Peak activity")}</div>
        </div>
        <div class="table-wrap" data-st="border:none;border-radius:0">
          <table class="data-grid">
            <thead><tr><th data-st="width:72px">PID</th><th>Süreç</th><th>${L("Uygulama","App")}</th><th class="right">CPU %</th><th class="right">RAM</th></tr></thead>
            <tbody id="spikeCulpritsBody"></tbody>
          </table>
        </div>
      </div>
    </div>
  `;

  const canvas = document.getElementById("perfMainCanvas");
  canvas.onclick = async (e) => {
    if (!STATE.history.length) return;
    const rect = canvas.getBoundingClientRect();
    const idx = nearestTime(canvas,e.clientX-rect.left);
    if(idx<0) { toast(L("Bu aralıkta veri yok","No samples in range")); return; }
    STATE.selectedSpikeIdx = idx;
    const sample = STATE.history[idx];
    if (sample && sample.timestamp) {
      const ms = new Date(sample.timestamp).getTime();
      const res = await apiGet(`/api/spikes?at_ms=${ms}`);
      STATE.spikeTimestamp = res.timestamp;
      STATE.spikeCulprits = res.culprits || [];
      renderSpikeCulprits();
      updatePerformanceLive();
    }
  };
  renderSpikeCulprits();
}

async function inspectPeakSpike() {
  const res = await apiGet("/api/spikes");
  STATE.spikeTimestamp = res.timestamp;
  STATE.spikeCulprits = res.culprits || [];
  renderSpikeCulprits();
}

function renderSpikeCulprits() {
  const hdr = document.getElementById("spikePanelTitle");
  const tbody = document.getElementById("spikeCulpritsBody");
  if (!hdr || !tbody) return;
  if (STATE.spikeTimestamp) {
    hdr.textContent = `${L("Zirve adayları","Peak candidates")} (±4 s) · ${new Date(STATE.spikeTimestamp).toLocaleTimeString()}`;
  }
  if (!STATE.spikeCulprits.length) {
    tbody.innerHTML = `<tr><td colspan="5" data-st="padding:16px;color:var(--text-muted)">${STATE.spikeTimestamp ? L("Bu aralıkta süreç örneği yok.","No process samples in this range.") : L("Grafikte bir an seçin veya son 30 dakikanın zirvesini bulun.","Pick a point or find the peak in the last 30 minutes.")}</td></tr>`;
    return;
  }
  tbody.innerHTML = STATE.spikeCulprits.map(c => `
    <tr>
      <td class="mono">${c.pid}</td>
      <td><strong>${esc(c.name)}</strong></td>
      <td>${esc(c.app_name)}</td>
      <td class="right mono" title="${new Date(c.timestamp).toLocaleTimeString()}" data-st="color:var(--amber)">${(c.cpu_percent || 0).toFixed(1)}%</td>
      <td class="right mono" title="${new Date(c.memory_peak_time).toLocaleTimeString()}">${fmtBytes(c.working_set_bytes)}</td>
    </tr>
  `).join("");
}

function updatePerformanceLive() {
  const canvas = document.getElementById("perfMainCanvas");
  if (canvas) {
    drawDualTimeline(canvas);
  }
  const grid = document.getElementById("perfCoresGrid");
  if (grid && STATE.system && STATE.system.cores) {
    grid.innerHTML = STATE.system.cores.map(c => {
      const col = c.is_efficiency ? "var(--emerald)" : "var(--accent)";
      const tag = c.is_efficiency ? '<span class="badge badge-green">E</span>' : '<span class="badge badge-blue">P</span>';
      return `<div class="core-tile">
        <div class="core-tile-hdr"><span>#${c.index} ${tag}</span><span class="mono">${(c.usage_percent||0).toFixed(1)}%</span></div>
        <div class="meter-track"><div class="meter-fill" data-st="width:${Math.min(100,c.usage_percent||0)}%;background:${col}"></div></div>
        <div data-st="font-size:10px;color:var(--text-muted)" class="mono">${c.frequency_mhz ? c.frequency_mhz + ' MHz' : 'Active'}</div>
      </div>`;
    }).join("");
  }
}

window.addEventListener("DOMContentLoaded", initApp);


/* ---- Per-process GPU panel (polled only while open; the sampler never does this) ---- */
let procGpuTimer = 0;
function toggleProcGpu() {
  const panel = document.getElementById("procGpuPanel");
  if (!panel) return;
  const open = panel.classList.toggle("hidden") === false;
  document.getElementById("procGpuBtn")?.classList.toggle("btn-primary", open);
  clearTimeout(procGpuTimer);
  if (open) { panel.textContent = L("GPU verisi okunuyor…", "Reading GPU data…"); pollProcGpu(); }
}
async function pollProcGpu() {
  const panel = document.getElementById("procGpuPanel");
  if (!panel || panel.classList.contains("hidden") || STATE.view !== "processes") return;
  if (!document.hidden && !window.overtopMinimized) {
    try { renderProcGpu(panel, await apiGet("/api/process/gpu")); }
    catch (e) { panel.textContent = String(e.message || e); }
  }
  procGpuTimer = setTimeout(pollProcGpu, 3000);
}
function renderProcGpu(panel, res) {
  if (!res.supported) { panel.textContent = L("Süreç başına GPU bu işletim sisteminde henüz desteklenmiyor (Windows).", "Per-process GPU is not supported on this OS yet (Windows only)."); return; }
  if (res.error) { panel.textContent = L("GPU sayaçları okunamadı: ", "GPU counters unavailable: ") + res.error; return; }
  const names = new Map((STATE.processes || []).map(p => [p.pid, p.name]));
  const rows = (res.procs || []).filter(p => p.percent > 0 || p.dedicated_bytes > 0).slice(0, 15).map(p => `<tr>
      <td class="right">${p.pid}</td><td>${esc(names.get(p.pid) || "?")}</td>
      <td class="right">${p.percent.toFixed(1)}%</td><td>${esc(p.engine || "")}</td>
      <td class="right">${fmtBytes(p.dedicated_bytes)}</td><td class="right">${fmtBytes(p.shared_bytes)}</td></tr>`).join("");
  panel.innerHTML = `<table class="data-grid"><thead><tr><th class="right">PID</th><th>${L("Süreç","Process")}</th>
    <th class="right">GPU %</th><th>${L("Motor","Engine")}</th><th class="right">${L("Ayrılmış VRAM","Dedicated VRAM")}</th>
    <th class="right">${L("Paylaşılan","Shared")}</th></tr></thead><tbody>${rows || `<tr><td colspan="6">${L("GPU kullanan süreç yok","No process is using the GPU")}</td></tr>`}</tbody></table>`;
}
