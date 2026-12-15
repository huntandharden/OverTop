/* ==================== REMAINING WORKSPACES & 10-TAB FORENSICS MODAL ==================== */

/* 5. NETWORK & PORTS */
async function renderNetworkShell(c) {
  c.innerHTML = `
    <div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
      <div class="sub-toolbar">
        <div class="sub-toolbar-group">
          <input class="input" id="portSearch" data-st="width:250px" placeholder="Port numarası, IP veya süreç filtrele..." value="${esc(STATE.portsFilter)}" />
          <button class="btn btn-sm ${STATE.portsListenOnly?'active-pill':''}" id="btnListenOnly">Sadece LISTEN</button>
        </div>
        <button class="btn btn-sm" data-onclick="loadPortsData()">Yenile</button>
      </div>
      <div class="table-wrap" data-st="border:none;border-radius:0">
        <table class="data-grid">
          <thead><tr><th data-st="width:75px">Protokol</th><th>Yerel Adres</th><th data-st="width:85px">Port</th><th>Uzak Uç Nokta</th><th data-st="width:115px">Durum</th><th data-st="width:75px">PID</th><th>Süreç</th><th data-st="width:115px">İşlem</th></tr></thead>
          <tbody id="portsBody"><tr><td colspan="8" data-st="padding:16px">Yükleniyor...</td></tr></tbody>
        </table>
      </div>
    </div>`;
  document.getElementById("portSearch").oninput = (e) => { STATE.portsFilter = e.target.value; drawPortsRows(); };
  document.getElementById("btnListenOnly").onclick = () => { STATE.portsListenOnly = !STATE.portsListenOnly; renderNetworkShell(c); };
  await loadPortsData();
}

async function loadPortsData() {
  try {
    const res = await apiGet("/api/ports");
    STATE.ports = res.ports || [];
    drawPortsRows();
  } catch (err) { toast(err.message); }
}

function drawPortsRows() {
  const tb = document.getElementById("portsBody");
  if (!tb) return;
  const q = STATE.portsFilter.trim().toLowerCase();
  const rows = STATE.ports.filter(p => {
    if (STATE.portsListenOnly && p.state !== "LISTEN") return false;
    if (!q) return true;
    return String(p.local_port).includes(q) || (p.process||"").toLowerCase().includes(q) || (p.local_ip||"").includes(q) || (p.remote_ip||"").includes(q);
  });
  tb.innerHTML = rows.map(p => `
    <tr data-ondblclick="if(${p.pid}>4)openProcModal(${p.pid})">
      <td><span class="badge badge-muted">${esc(p.protocol.toUpperCase())}</span></td>
      <td class="mono">${esc(p.local_ip)}</td>
      <td class="mono"><strong>${p.local_port}</strong></td>
      <td class="mono" data-st="color:var(--text-secondary)">${p.remote_port ? esc(p.remote_ip)+":"+p.remote_port : "—"}</td>
      <td><span class="badge ${p.state==='LISTEN'?'badge-green':'badge-blue'}">${esc(p.state)}</span></td>
      <td class="mono">${p.pid}</td>
      <td><strong>${esc(p.process || "—")}</strong></td>
      <td>${p.pid > 4 ? `<button class="btn btn-sm btn-danger" data-onclick="freePortAction(${p.local_port},${p.pid})">Portu Boşalt</button>` : ""}</td>
    </tr>
  `).join("");
}

async function freePortAction(port, pid) {
  try {
    await apiPost("/api/ports/free", { port, pid });
    toast(`Port ${port} serbest bırakıldı (PID ${pid})`);
    loadPortsData();
  } catch (err) { toast(err.message); }
}

/* 6. SERVICES */
async function renderServicesShell(c) {
  c.innerHTML = `
    <div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
      <div class="sub-toolbar">
        <div class="sub-toolbar-group">
          <div class="segmented">
            <button class="seg-btn ${STATE.servicesStateFilter==='all'?'active':''}" data-onclick="STATE.servicesStateFilter='all';drawServicesRows()">Tümü</button>
            <button class="seg-btn ${STATE.servicesStateFilter==='running'?'active':''}" data-onclick="STATE.servicesStateFilter='running';drawServicesRows()">Çalışanlar</button>
            <button class="seg-btn ${STATE.servicesStateFilter==='stopped'?'active':''}" data-onclick="STATE.servicesStateFilter='stopped';drawServicesRows()">Durmuş</button>
          </div>
          <input class="input" id="svcSearch" data-st="width:260px" placeholder="Servis adı veya açıklama filtrele..." value="${esc(STATE.servicesFilter)}" />
        </div>
        <button class="btn btn-sm" data-onclick="loadServicesData()">Yenile</button>
      </div>
      <div class="table-wrap" data-st="border:none;border-radius:0">
        <table class="data-grid">
          <thead><tr><th data-st="width:110px">Durum</th><th data-st="width:90px">Başlangıç</th><th data-st="width:75px">PID</th><th data-st="width:24%">Servis Adı</th><th>Görünen Ad</th><th data-st="width:150px">Kontrol</th></tr></thead>
          <tbody id="svcBody"><tr><td colspan="6" data-st="padding:16px">Yükleniyor...</td></tr></tbody>
        </table>
      </div>
    </div>`;
  document.getElementById("svcSearch").oninput = (e) => { STATE.servicesFilter = e.target.value; drawServicesRows(); };
  await loadServicesData();
}

async function loadServicesData() {
  const res = await apiGet("/api/services");
  STATE.services = res.services || [];
  drawServicesRows();
}

function drawServicesRows() {
  const tb = document.getElementById("svcBody");
  if (!tb) return;
  const q = STATE.servicesFilter.trim().toLowerCase();
  const rows = STATE.services.filter(s => {
    if (STATE.servicesStateFilter !== "all" && s.state !== STATE.servicesStateFilter) return false;
    if (!q) return true;
    return s.name.toLowerCase().includes(q) || (s.display_name||"").toLowerCase().includes(q);
  });
  tb.innerHTML = rows.slice(0, 350).map(s => `
    <tr data-ondblclick="if(${s.pid}>4)openProcModal(${s.pid})">
      <td><span class="badge ${s.state==='running'?'badge-green':'badge-muted'}">${esc(s.state)}</span></td>
      <td>${esc(s.start_type)}</td>
      <td class="mono">${s.pid || "—"}</td>
      <td class="mono"><strong>${esc(s.name)}</strong></td>
      <td>${esc(s.display_name)}</td>
      <td>
        ${s.state === "running"
          ? `<button class="btn btn-sm btn-amber" data-onclick="ctrlSvc(${jsq(s.name)},'stop')">Durdur</button> <button class="btn btn-sm" data-onclick="ctrlSvc(${jsq(s.name)},'restart')">Yeniden</button>`
          : `<button class="btn btn-sm btn-emerald" data-onclick="ctrlSvc(${jsq(s.name)},'start')">Başlat</button>`}
      </td>
    </tr>
  `).join("");
}

async function ctrlSvc(name, action) {
  try {
    await apiPost("/api/services/control", { name, action });
    toast(`Servis ${name}: ${action} tamamlandı`);
    loadServicesData();
  } catch (err) { toast(err.message); }
}

/* 7. STARTUP APPS & SCHEDULED TASKS */
async function renderStartupShell(c) {
  c.innerHTML = `
    <div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
      <div class="sub-toolbar">
        <div class="segmented">
          <button class="seg-btn ${STATE.startupSubTab==='startup'?'active':''}" data-onclick="STATE.startupSubTab='startup';renderStartupShell(document.getElementById('workspaceContainer'))">Başlangıç Öğeleri (Startup)</button>
          <button class="seg-btn ${STATE.startupSubTab==='tasks'?'active':''}" data-onclick="STATE.startupSubTab='tasks';renderStartupShell(document.getElementById('workspaceContainer'))">Zamanlanmış Görevler (Scheduled Tasks)</button>
        </div>
      </div>
      <div class="table-wrap" data-st="border:none;border-radius:0" id="startupTableWrap"></div>
    </div>`;

  const wrap = document.getElementById("startupTableWrap");
  if (STATE.startupSubTab === "startup") {
    const res = await apiGet("/api/startup");
    STATE.startupItems = res.items || [];
    wrap.innerHTML = `<table class="data-grid">
      <thead><tr><th data-st="width:105px">Durum</th><th data-st="width:85px">Kapsam</th><th data-st="width:24%">Ad</th><th>Komut</th><th data-st="width:120px">İşlem</th></tr></thead>
      <tbody>${STATE.startupItems.map((it, idx) => `
        <tr>
          <td><span class="badge ${it.enabled?'badge-green':'badge-muted'}">${it.enabled?'ENABLED':'DISABLED'}</span></td>
          <td>${esc(it.scope)}</td>
          <td><strong>${esc(it.name)}</strong>${String(it.id).startsWith("PERSIST:")?' <span class="badge badge-amber">KALICILIK</span>':''}</td>
          <td class="mono" title="${esc(it.command)}">${esc(it.command)}</td>
          <td>${String(it.id).startsWith("PERSIST:")?'<span data-st="opacity:.6">salt-okunur</span>':`<button class="btn btn-sm" data-onclick="toggleStartupIdx(${idx})">${it.enabled?'Devre Dışı':'Etkinleştir'}</button>`}</td>
        </tr>`).join("")}</tbody></table>`;
  } else {
    const res = await apiGet("/api/tasks");
    STATE.scheduledTasks = res.tasks || [];
    wrap.innerHTML = `<table class="data-grid">
      <thead><tr><th data-st="width:90px">Durum</th><th data-st="width:130px">Tetikleyici</th><th data-st="width:26%">Görev Yolu</th><th>Komut</th></tr></thead>
      <tbody>${STATE.scheduledTasks.map(t => `
        <tr>
          <td><span class="badge ${t.enabled?'badge-green':'badge-muted'}">${t.enabled?'ACTIVE':'DISABLED'}</span></td>
          <td>${esc(t.trigger || 'Schedule')}</td>
          <td><strong>${esc(t.path)}</strong></td>
          <td class="mono" title="${esc(t.command)}">${esc(t.command)}</td>
        </tr>`).join("")}</tbody></table>`;
  }
}

async function toggleStartupIdx(idx) {
  const it = STATE.startupItems[idx];
  if (!it) return;
  try {
    await apiPost("/api/startup/toggle", { id: it.id, enabled: !it.enabled });
    toast(`${it.name} -> ${!it.enabled ? 'Etkin' : 'Devre Dışı'}`);
    renderStartupShell(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

/* 8. DOCKER CONTAINERS, INSTALLED APPS & USER SESSIONS */
async function renderContainersShell(c) {
  c.innerHTML = `
    <div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
      <div class="sub-toolbar">
        <div class="segmented">
          <button class="seg-btn ${STATE.containersSubTab==='docker'?'active':''}" data-onclick="STATE.containersSubTab='docker';renderContainersShell(document.getElementById('workspaceContainer'))">Docker & Compose (Sıfır-CLI)</button>
          <button class="seg-btn ${STATE.containersSubTab==='apps'?'active':''}" data-onclick="STATE.containersSubTab='apps';renderContainersShell(document.getElementById('workspaceContainer'))">Yüklü Uygulamalar</button>
          <button class="seg-btn ${STATE.containersSubTab==='users'?'active':''}" data-onclick="STATE.containersSubTab='users';renderContainersShell(document.getElementById('workspaceContainer'))">Kullanıcı Oturumları (Users)</button>
        </div>
      </div>
      <div id="envSubBody" data-st="flex:1;display:flex;overflow:hidden"></div>
    </div>`;

  const body = document.getElementById("envSubBody");
  if (STATE.containersSubTab === "docker") {
    const res = await apiGet("/api/docker");
    STATE.dockerInfo = res;
    if (!res.reachable) {
      body.innerHTML = `<div data-st="padding:20px;color:var(--text-secondary)">Yerel Docker Engine soketi şu an kapalı (${esc(res.endpoint)}). Docker Desktop / OrbStack / Colima başlatıldığında CLI gerektirmeden otomatik bağlanır.</div>`;
      return;
    }
    body.innerHTML = `
      <div class="table-wrap" data-st="flex:1.2;border:none;border-right:1px solid var(--border);border-radius:0">
        <table class="data-grid">
          <thead><tr><th data-st="width:105px">ID</th><th>Konteyner</th><th>Compose</th><th data-st="width:90px">Durum</th><th class="right" data-st="width:80px">CPU %</th><th class="right" data-st="width:95px">Bellek</th></tr></thead>
          <tbody>${(res.containers||[]).map(ct => `
            <tr data-onclick="loadContainerLog(${jsq(ct.id)})">
              <td class="mono">${esc(ct.id)}</td>
              <td><strong>${esc(ct.name)}</strong></td>
              <td>${esc(ct.compose_project || '—')}</td>
              <td><span class="badge ${ct.state==='running'?'badge-green':'badge-muted'}">${esc(ct.state)}</span></td>
              <td class="right mono">${(ct.cpu_percent||0).toFixed(1)}%</td>
              <td class="right mono">${fmtBytes(ct.mem_used_bytes)}</td>
            </tr>`).join("")}</tbody>
        </table>
      </div>
      <div data-st="flex:1;padding:12px;overflow:auto"><pre class="code-block mono" id="dockerLogPre">Son 200 satır log için soldan bir konteynere tıklayın.</pre></div>`;
  } else if (STATE.containersSubTab === "apps") {
    const res = await apiGet("/api/apps");
    body.innerHTML = `<div class="table-wrap" data-st="border:none;border-radius:0"><table class="data-grid">
      <thead><tr><th>Uygulama Adı</th><th data-st="width:130px">Sürüm</th><th data-st="width:24%">Yayıncı</th><th class="right" data-st="width:110px">Boyut</th></tr></thead>
      <tbody>${(res.apps||[]).map(a => `
        <tr><td><strong>${esc(a.name)}</strong></td><td class="mono">${esc(a.version)}</td><td>${esc(a.publisher)}</td><td class="right mono">${a.size_bytes?fmtBytes(a.size_bytes):'—'}</td></tr>
      `).join("")}</tbody></table></div>`;
  } else {
    const res = await apiGet("/api/users");
    body.innerHTML = `<div class="table-wrap" data-st="border:none;border-radius:0"><table class="data-grid">
      <thead><tr><th data-st="width:90px">Oturum</th><th>Kullanıcı</th><th>Alan Adı</th><th>Durum</th><th class="right">Süreç Sayısı</th><th class="right">Toplam CPU %</th><th class="right">Toplam Bellek</th></tr></thead>
      <tbody>${(res.users||[]).map(u => `
        <tr><td class="mono">${u.session_id}</td><td><strong>${esc(u.username)}</strong></td><td>${esc(u.domain||'—')}</td><td><span class="badge badge-green">${esc(u.state)}</span></td><td class="right mono">${u.process_count}</td><td class="right mono">${(u.cpu_percent||0).toFixed(1)}%</td><td class="right mono">${fmtBytes(u.memory_bytes)}</td></tr>
      `).join("")}</tbody></table></div>`;
  }
}

async function loadContainerLog(id) {
  const pre = document.getElementById("dockerLogPre");
  if (!pre) return;
  pre.textContent = "Loglar yükleniyor...";
  try {
    const res = await apiGet(`/api/docker/logs?id=${encodeURIComponent(id)}`);
    pre.textContent = (res.lines || []).join("\n") || "(Boş log)";
  } catch (err) { pre.textContent = err.message; }
}

/* 9. HARDWARE & SENSORS */
async function renderHardwareShell(c) {
  const res = await apiGet("/api/hardware");
  const hw = res.hardware || {};
  const sens = res.sensors || [];
  c.innerHTML = `
    <div class="cards-grid">
      <div class="card"><div class="card-title">İŞLEMCİ (CPU)</div><div data-st="font-size:15px;font-weight:700">${esc(hw.cpu_model)}</div><div class="card-sub">${hw.logical_cores} Mantıksal Çekirdek (${hw.performance_cores} P-Core + ${hw.efficiency_cores} E-Core)</div></div>
      <div class="card"><div class="card-title">ANAKART / SOC</div><div data-st="font-size:15px;font-weight:700">${esc(hw.board_or_soc || 'System Board')}</div><div class="card-sub">Toplam Fiziksel Bellek: ${fmtBytes(hw.total_ram_bytes)}</div></div>
      ${(hw.gpus||[]).map(g => `<div class="card"><div class="card-title">GPU #${g.index} (${esc(g.vendor)})</div><div data-st="font-size:15px;font-weight:700">${esc(g.name)}</div><div class="card-sub">Adanmış VRAM: ${fmtBytes(g.vram_total_bytes)}</div></div>`).join("")}
    </div>
    <div class="split-2" data-st="flex:1">
      <div class="card">
        <div class="card-title">DEPOLAMA BİRİMLERİ & SAĞLIK</div>
        ${(hw.disks||[]).map(d => {
          const used = d.total_bytes > d.free_bytes ? d.total_bytes - d.free_bytes : 0;
          const pct = d.total_bytes ? (used / d.total_bytes) * 100 : 0;
          return `<div data-st="margin-bottom:10px">
            <div data-st="display:flex;justify-content:space-between;margin-bottom:4px"><strong>${esc(d.mount_or_drive)} (${esc(d.filesystem)})</strong><span class="mono">${fmtBytes(d.free_bytes)} boş / ${fmtBytes(d.total_bytes)} [${esc(d.health_status)}]</span></div>
            <div class="meter-track"><div class="meter-fill" data-st="width:${pct.toFixed(1)}%;background:var(--accent)"></div></div>
          </div>`;
        }).join("")}
      </div>
      <div class="card" data-st="padding:0;overflow:hidden">
        <div data-st="padding:11px 14px;border-bottom:1px solid var(--border)"><span class="card-title" data-st="margin:0">DONANIM SENSÖRLERİ (SAAT / TERMAL / FAN / GÜÇ)</span></div>
        <div class="table-wrap" data-st="border:none;border-radius:0"><table class="data-grid">
          <thead><tr><th>Kategori</th><th>Sensör</th><th class="right">Değer</th></tr></thead>
          <tbody>${sens.map(s => `<tr><td><span class="badge badge-muted">${esc(s.category)}</span></td><td>${esc(s.name)}</td><td class="right mono">${s.value.toFixed(1)} ${esc(s.unit)}</td></tr>`).join("")}</tbody>
        </table></div>
      </div>
    </div>`;
}

/* 10. GOVERNOR, APP BUDGETS, KILL LIST & APP POWER */
async function renderGovernorShell(c) {
  const evRes = await apiGet("/api/events");
  if (STATE.view !== "governor") return;
  STATE.events = evRes.events || [];
  const cfg = STATE.config || { governor: {} };
  const budgets = (cfg.governor && cfg.governor.app_budgets) || [];
  const kills = (cfg.governor && cfg.governor.blocked_processes) || [];

  c.innerHTML = `
    ${governorControls()}
    <div class="split-2">
      <div class="card">
        <div class="card-title"><span>${L("Uygulama bütçeleri","Application budgets")}</span></div>
        <div data-st="display:flex;gap:6px;flex-wrap:wrap">
          <input class="input" id="bgApp" placeholder="${L("Uygulama adı","Application")}" data-st="flex:1" />
          <input class="input mono" id="bgCpu" placeholder="Max CPU %" data-st="width:90px" />
          <input class="input mono" id="bgMem" placeholder="Max MiB" data-st="width:90px" />
          <label data-st="display:flex;align-items:center;gap:4px"><input type="checkbox" id="bgEco" checked /> EcoQoS</label>
          <button class="btn btn-sm btn-primary" data-onclick="addAppBudgetUI()">${L("Kaydet","Save")}</button>
        </div>
        <div data-st="display:flex;flex-direction:column;gap:5px;margin-top:6px">
          ${budgets.length ? budgets.map(b => `<div data-st="display:flex;justify-content:space-between;align-items:center;padding:6px 10px;background:var(--bg-elevated);border-radius:6px">
            <span><strong>${esc(b.app)}</strong> — CPU: ${b.max_cpu_percent||'—'}% | RAM: ${b.max_memory_mb||'—'} MiB | Eco: ${b.enforce_eco_mode}</span>
            <button class="btn btn-sm btn-danger" data-onclick="removeAppBudgetUI(${jsq(b.app)})">${L("Sil","Delete")}</button>
          </div>`).join("") : `<span data-st="color:var(--text-muted)">${L("Henüz uygulama bütçesi tanımlanmadı.","No budgets yet.")}</span>`}
        </div>
      </div>

      <div class="card">
        <div class="card-title">
          <span>${L("Otomatik engelleme","Automatic blocking")}</span>
          <button class="btn btn-sm ${STATE.keepAwake?'btn-emerald':''}" data-onclick="toggleKeepAwakeUI()">
            ${STATE.keepAwake ? L("Uyanık tutma açık","Keep awake on") : L("Uyanık tut","Keep awake")}
          </button>
        </div>
        <div data-st="display:flex;gap:6px">
          <input class="input" id="killInput" placeholder="${L("Engellenecek süreç adı","Process to block")}" data-st="flex:1" />
          <button class="btn btn-sm btn-danger" data-onclick="addKillListUI()">${L('Engelle','Block')}</button>
        </div>
        <div data-st="display:flex;gap:6px;flex-wrap:wrap;margin-top:6px">
          ${kills.length ? kills.map(k => `<span class="badge badge-red" data-st="cursor:pointer;padding:4px 8px" data-onclick="removeKillListUI(${jsq(k)})">${esc(k)} ✕</span>`).join("") : `<span data-st="color:var(--text-muted)">${L("Engellenen uygulama yok.","No blocked apps.")}</span>`}
        </div>
      </div>
    </div>

    <div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
      <div data-st="padding:11px 14px;border-bottom:1px solid var(--border)"><span class="card-title" data-st="margin:0">${L("Kural geçmişi","Rule history")} (${STATE.events.length})</span></div>
      <div class="table-wrap" data-st="border:none;border-radius:0"><table class="data-grid">
        <thead><tr><th data-st="width:155px">Zaman</th><th data-st="width:95px">Mod</th><th data-st="width:120px">Kategori</th><th data-st="width:75px">PID</th><th data-st="width:18%">Süreç</th><th data-st="width:140px">Aksiyon</th><th>Detay</th></tr></thead>
        <tbody>${!STATE.events.length?`<tr><td colspan="7">${L("Henüz karar yok. Profiller ekranından bir kuralı geçmişte sınayabilirsiniz.","No decisions yet. Test a rule against a recording in Profiles.")}</td></tr>`:""}${STATE.events.map(ev => `
          <tr>
            <td class="mono">${new Date(ev.timestamp).toLocaleString()}</td>
            <td><span class="badge ${ev.dry_run?'badge-amber':'badge-green'}">${ev.dry_run?'DRY-RUN':'ENFORCE'}</span></td>
            <td>${esc(ev.category)}</td>
            <td class="mono">${ev.pid}</td>
            <td><strong>${esc(ev.process_name)}</strong></td>
            <td class="mono">${esc(ev.action)}</td>
            <td data-st="color:var(--text-secondary)">${esc(ev.details)}</td>
          </tr>`).join("")}</tbody>
      </table></div>
    </div>`;
}

async function addAppBudgetUI() {
  try {
    const app = document.getElementById("bgApp").value.trim();
    if (!app) return;
    const res = await apiPost("/api/governor/update", {
      action: "add_budget",
      budget: {
        app,
        max_cpu_percent: parseFloat(document.getElementById("bgCpu").value) || 0,
        max_memory_mb: parseInt(document.getElementById("bgMem").value, 10) || 0,
        enforce_eco_mode: document.getElementById("bgEco").checked
      }
    });
    STATE.config = res.config;
    renderGovernorShell(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

async function removeAppBudgetUI(app) {
  try {
    const res = await apiPost("/api/governor/update", { action: "remove_budget", app_name: app });
    STATE.config = res.config;
    renderGovernorShell(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

async function addKillListUI() {
  try {
    const t = document.getElementById("killInput").value.trim();
    if (!t) return;
    if (!confirm(L("Otomatik sonlandırma kuralı eklensin mi? ","Add an automatic termination rule? ")+t)) return;
    const res = await apiPost("/api/governor/update", { action: "add_kill", kill_target: t });
    STATE.config = res.config;
    renderGovernorShell(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

async function removeKillListUI(t) {
  try {
    const res = await apiPost("/api/governor/update", { action: "remove_kill", kill_target: t });
    STATE.config = res.config;
    renderGovernorShell(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

async function toggleKeepAwakeUI() {
  try {
    const next = !STATE.keepAwake;
    await apiPost("/api/governor/update", { action: "keep_awake", keep_awake: next });
    STATE.keepAwake = next;
    renderGovernorShell(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

/* 11. SECURITY & RISK SCANNER */
async function renderSecurityShell(c) {
  c.innerHTML = `
    <div class="card">
      <div data-st="display:flex;justify-content:space-between;align-items:center">
        <div>
          <div data-st="font-size:14px;font-weight:700">Bağlamsal Süreç ve Bellek Güvenlik Tarayıcısı</div>
          <div data-st="color:var(--text-secondary);margin-top:2px">Sistem süreci taklidi (Masquerading), Temp/Downloads üzerinden çalışma, imzasız ikililer ve dosya karşılığı olmayan özel RWX bellek enjeksiyonlarını tarar.</div>
        </div>
        <button class="btn btn-primary" id="btnRunRisk" data-onclick="runRiskScanUI()">Şimdi Tara</button>
      </div>
    </div>
    <div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
      <div class="table-wrap" data-st="border:none;border-radius:0" id="riskResultsBox">
        <div data-st="padding:20px;color:var(--text-muted)">Taramayı başlatmak için "Şimdi Tara" butonuna basın.</div>
      </div>
    </div>`;
  if (STATE.riskFindings) drawRiskRows(); else runRiskScanUI();
}

async function runRiskScanUI() {
  const box = document.getElementById("riskResultsBox");
  if (box) box.innerHTML = `<div data-st="padding:20px">Tüm aktif süreçler, dijital imzalar ve sanal bellek RWX sayfaları taranıyor...</div>`;
  try {
    const res = await apiGet("/api/toolkit/risk-scan");
    STATE.riskFindings = res.findings || [];
    drawRiskRows();
  } catch (err) { toast(err.message); }
}

function drawRiskRows() {
  const box = document.getElementById("riskResultsBox");
  if (!box) return;
  if (!STATE.riskFindings || STATE.riskFindings.length === 0) {
    box.innerHTML = `<div data-st="padding:24px;color:var(--emerald);font-weight:600">✓ Temiz: Sistem süreci taklidi (masquerading), şüpheli Temp çalıştırması veya beklenmeyen özel RWX bellek bölgesi tespit edilmedi.</div>`;
    return;
  }
  box.innerHTML = `<table class="data-grid">
    <thead><tr><th data-st="width:90px">Önem</th><th data-st="width:140px">Kategori</th><th data-st="width:75px">PID</th><th data-st="width:16%">Süreç</th><th data-st="width:100px">İmza</th><th>Açıklama</th><th data-st="width:210px">Müdahale</th></tr></thead>
    <tbody>${STATE.riskFindings.map(f => `
      <tr class="row-risk">
        <td><span class="badge ${f.severity==='high'?'badge-red':'badge-amber'}">${esc(f.severity.toUpperCase())}</span></td>
        <td class="mono">${esc(f.category)}</td>
        <td class="mono">${f.pid}</td>
        <td><strong>${esc(f.process_name)}</strong></td>
        <td>${esc(f.signature_status)}</td>
        <td title="${esc(f.exe_path)}">${esc(f.description)}</td>
        <td>
          <button class="btn btn-sm" data-onclick="openProcModal(${f.pid})">İncele</button>
          <button class="btn btn-sm btn-danger" data-onclick="quarantinePID(${f.pid},${jsq(f.process_name)})">Sonlandır ve engelle</button>
        </td>
      </tr>`).join("")}</tbody></table>`;
}

async function quarantinePID(pid, name) {
  const dialog = document.createElement("dialog");
  dialog.className = "card";
  dialog.style.cssText = "max-width:430px;margin:auto;color:var(--text-primary);background:var(--bg-elevated);padding:22px";
  dialog.innerHTML = '<form method="dialog"><p data-st="line-height:1.6;margin-bottom:16px"></p><button class="btn" value="cancel" autofocus>Vazgeç</button> <button class="btn btn-danger" value="ok">Sonlandır ve engelle</button></form>';
  dialog.querySelector("p").textContent = `${name} (PID ${pid}) ve alt süreçleri sonlandırılsın mı? Kaydedilmemiş veriler kaybolabilir. Sonlandırma başarılı olursa aynı adlı süreçler için kalıcı engel kuralı eklenir. Kural yalnızca Governor uygulama modunda çalışır. Dosya taşınmaz.`;
  document.body.appendChild(dialog);
  dialog.showModal();
  await new Promise(resolve => dialog.addEventListener("close", resolve, {once:true}));
  dialog.remove();
  if (dialog.returnValue !== "ok") return;
  try {
    await apiPost("/api/process/action", { pid, name, action: "quarantine" });
    toast(`${name} (PID ${pid}) sonlandırıldı ve Kill List'e eklendi`);
    if (STATE.view === "security") runRiskScanUI();
  } catch (err) { toast(err.message); }
}

/* 12. SYSTEM TOOLKIT & AI ADVISOR */
async function renderToolkitShell(c) {
  const [diskRes, netRes] = await Promise.all([apiGet("/api/toolkit/disk-scan"), apiGet("/api/toolkit/network")]);
  STATE.diskTargets = diskRes.targets || [];
  STATE.netAdapters = netRes.adapters || [];

  c.innerHTML = `
    <div class="split-2">
      <div class="card">
        <div class="card-title"><span>GÜVENLİ DİSK & GEÇİCİ ÖNBELLEK TEMİZLEYİCİ (>6 SAAT ESKİ DOSYALAR)</span><button class="btn btn-sm btn-primary" data-onclick="execDiskCleanUI()">${L("Geçici dosyaları temizle","Clean temporary files")}</button></div>
        ${STATE.diskTargets.map(t => `<div data-st="display:flex;justify-content:space-between;padding:7px 10px;background:var(--bg-elevated);border-radius:6px">
          <span><strong>${esc(t.name)}</strong><br><small data-st="color:var(--text-muted)">${esc(t.path)}</small></span>
          <span class="mono" data-st="text-align:right">${t.file_count} dosya<br><strong>${fmtBytes(t.total_bytes)}</strong></span>
        </div>`).join("")}
      </div>

      <div class="card">
        <div class="card-title"><span>AĞ ONARIM, DNS ÖNBELLEĞİ & TCP GECİKME TESTİ</span><button class="btn btn-sm btn-amber" data-onclick="flushDnsUI()">DNS Önbelleğini Temizle</button></div>
        <div data-st="display:flex;gap:6px">
          <input class="input mono" id="pingTarget" value="1.1.1.1:443" data-st="flex:1" />
          <button class="btn btn-sm btn-primary" data-onclick="probePingUI()">TCP Ping Ölç</button>
        </div>
        <div id="pingResult" class="mono" data-st="color:var(--emerald)"></div>
        <div data-st="max-height:150px;overflow:auto;display:flex;flex-direction:column;gap:4px">
          ${STATE.netAdapters.map(a => `<div data-st="font-size:11.5px;padding:5px 8px;background:var(--bg-elevated);border-radius:5px">
            <strong>${esc(a.name)}</strong> (${a.is_up?'UP':'DOWN'}) — <span class="mono">${esc((a.addresses||[]).join(", "))}</span>
          </div>`).join("")}
        </div>
      </div>
    </div>

    <div class="card" data-st="flex:1">
      <div class="card-title">
        <span>VERİ-MASKELEMELİ YAPAY ZEKA SİSTEM DANIŞMANI (OLLAMA / OPENAI / ANTHROPIC / GEMINI)</span>
        <button class="btn btn-sm btn-primary" data-onclick="runAISystemAdvisorUI()">AI Sistem Darboğaz Analizi Çalıştır</button>
      </div>
      <pre class="code-block" data-st="flex:1" id="aiSystemBox">${esc(STATE.aiSystemReply || "Sistem metrikleri <OVERTOP_VERIFIED_FACTS> güvenlik çiti ve parola maskelemesiyle analiz edilir. Başlatmak için butona tıklayın.")}</pre>
    </div>`;
}

async function execDiskCleanUI() {
  if(!confirm(L("Tüm uygun konumlarda son değişikliği 6 saatten eski geçici dosyalar silinsin mi? Bu işlem geri alınamaz.","Delete temporary files last modified over 6 hours ago in all eligible locations? This cannot be undone."))) return;
  const res = await apiPost("/api/toolkit/disk-clean", {});
  toast(`Disk Temizliği: ${res.deleted_files} geçici dosya silindi (${fmtBytes(res.freed_bytes)} kazanıldı)`);
  renderToolkitShell(document.getElementById("workspaceContainer"));
}

async function flushDnsUI() {
  try { await apiPost("/api/toolkit/flush-dns"); toast("İşletim sistemi DNS önbelleği temizlendi"); }
  catch (err) { toast(err.message); }
}

async function probePingUI() {
  const target = document.getElementById("pingTarget").value.trim();
  const out = document.getElementById("pingResult");
  out.textContent = "Ölçülüyor...";
  try {
    const res = await apiGet(`/api/toolkit/ping?target=${encodeURIComponent(target)}`);
    out.textContent = `✓ ${res.target} -> ${res.latency_ms.toFixed(2)} ms`;
  } catch (err) { out.textContent = "✕ " + err.message; }
}

async function runAISystemAdvisorUI() {
  const box = document.getElementById("aiSystemBox");
  if (box) box.textContent = "Sistem darboğazları ve son spike kayıtları analiz ediliyor...";
  try {
    const res = await apiPost("/api/ai/advise");
    STATE.aiSystemReply = res.reply;
    if (box) box.textContent = res.reply;
  } catch (err) { if (box) box.textContent = err.message; }
}

/* 13. SETTINGS & INTEGRATION */
function renderSettingsShell(c) {
  const ai = (STATE.config && STATE.config.ai) || {};
  const svc = STATE.serviceInfo || {};
  const env = STATE.env || {};
  c.innerHTML = `
    <div class="split-2">
      <div class="card">
        <div class="card-title">PORTABLE ÇALIŞMA DURUMU & OPSİYONEL SERVİS</div>
        <div class="kv-grid">
          <div class="kv-key">Çalışma Modu</div><div class="kv-val"><span class="badge badge-green">${esc(String(env.mode||'portable').toUpperCase())}</span></div>
          <div class="kv-key">Yönetici / Root</div><div class="kv-val">${env.is_elevated ? 'Evet (Tam Sistem Erişimi)' : 'Standart Kullanıcı'}</div>
          <div class="kv-key">Veri Dizini</div><div class="kv-val mono">${esc(env.data_dir)}</div>
          <div class="kv-key">Konfigürasyon</div><div class="kv-val mono">${esc(env.config_path)}</div>
          <div class="kv-key">SQLite Veritabanı</div><div class="kv-val mono">${esc(env.database_path)}</div>
          <div class="kv-key">Opsiyonel Servis</div><div class="kv-val">${svc.installed ? `Kurulu (${esc(svc.state)})` : 'Kurulu Değil (%100 Portable Gömülü Motor Aktif)'}</div>
          <div class="kv-key">Ctrl+Shift+Esc Hook</div><div class="kv-val">${svc.taskmgr_enabled ? 'Aktif' : 'Varsayılan OS Görev Yöneticisi'}</div>
        </div>
      </div>

      <div class="card">
        <div class="card-title">YAPAY ZEKA SAĞLAYICI AYARLARI</div>
        <div data-st="display:flex;flex-direction:column;gap:8px">
          <label>Sağlayıcı</label>
          <select class="select" id="setAiProv">
            <option value="ollama" ${ai.provider==='ollama'?'selected':''}>Ollama (Yerel / Çevrimdışı)</option>
            <option value="openai" ${ai.provider==='openai'?'selected':''}>OpenAI / LM Studio Uyumlu</option>
            <option value="anthropic" ${ai.provider==='anthropic'?'selected':''}>Anthropic Claude</option>
            <option value="gemini" ${ai.provider==='gemini'?'selected':''}>Google Gemini</option>
          </select>
          <label>Endpoint URL</label>
          <input class="input mono" id="setAiEp" value="${esc(ai.endpoint || 'http://127.0.0.1:11434')}" />
          <label>Model Adı</label>
          <input class="input mono" id="setAiModel" value="${esc(ai.model || 'llama3.2')}" />
          <button class="btn btn-primary" data-onclick="saveAISettingsUI()" data-st="align-self:flex-start;margin-top:4px">Ayarları Kaydet</button>
        </div>
      </div>
    </div>`;
}

async function saveAISettingsUI() {
  try {
    const res = await apiPost("/api/settings", {
      ai: {
        provider: document.getElementById("setAiProv").value,
        endpoint: document.getElementById("setAiEp").value.trim(),
        model: document.getElementById("setAiModel").value.trim(),
        mask_sensitive: true
      }
    });
    STATE.config = res.config;
    toast("AI yapılandırması config.toml dosyasına kaydedildi");
  } catch (err) { toast(err.message); }
}

/* Process inspector actions and section contents */
async function modalProcAction(action, percent = 0) {
  const pf = STATE.modalForensics;
  if (!pf || !allowAction(pf.pid, pf.name, action)) return;
  try {
    await apiPost("/api/process/action", {
      pid: pf.pid,
      name: pf.name,
      action,
      percent
    });
    toast(`PID ${pf.pid}: ${action} uygulandı`);
  } catch (err) { toast(err.message); }
}

function renderInspectorContent(waiting=false) {
  const box = document.getElementById("pmBody");
  const pf = STATE.modalForensics;
  if (!box || !pf) return;
  const ins = pf.inspection || {};

  switch (STATE.modalTab) {
    case "general":
      renderIdentity(box,pf,ins);
      break;
    case "threads": {
      const threads = ins.threads || [];
      const states=new Map([
        ["ready/running",L("Hazır / çalışıyor","Ready / running")],
        ["blocked",L("Bloke","Blocked")],
        ["running",L("Çalışıyor","Running")],
        ["waiting",L("Bekliyor","Waiting")]
      ]);
      if(waiting){
        box.innerHTML=`<div class="table-wrap"><table class="data-grid ixChains">
          <thead><tr><th data-st="width:92px">TID</th><th>${L("Bekleme zinciri","Wait chain")}</th></tr></thead>
          <tbody>${ins.wait_chains.map(w=>`<tr><td class="mono">${w.tid}</td><td>${esc(w.summary)}</td></tr>`).join("")}</tbody>
        </table></div>`;
        break;
      }
      box.innerHTML = `
        <div class="table-wrap"><table class="data-grid ixThreads">
          <thead><tr><th>TID</th><th>${STATE.linux?L("İş parçacığı","Thread"):L("Başlangıç adresi","Start address")}</th><th>${L("Durum","State")}</th><th>${L("Öncelik","Priority")}</th><th class="right">${L("CPU süresi","CPU time")}</th><th>${L("İşlemler","Actions")}</th></tr></thead>
          <tbody>${threads.map(t => `
            <tr>
              <td class="mono">${t.tid}</td>
              <td class="mono">${esc(t.start_address || t.name || '—')}</td>
              <td><span class="badge ${t.state==='blocked'?'badge-amber':t.state==='waiting'?'badge-muted':'badge-green'}">${esc(states.get(t.state)||t.state)}</span></td>
              <td class="mono">${t.priority}</td>
              <td class="right mono">${t.cpu_time_ms} ms</td>
              <td>
                <button class="btn btn-sm" data-onclick="threadAct(${t.tid},'suspend')">${L("Askıya al","Suspend")}</button>
                <button class="btn btn-sm" data-onclick="threadAct(${t.tid},'resume')">${L("Devam","Resume")}</button>
              </td>
            </tr>`).join("")}</tbody></table></div>`;
      break;
    }
    case "modules": {
      const mods = ins.modules || [];
      box.innerHTML = `<div class="table-wrap"><table class="data-grid">
        <thead><tr><th data-st="width:140px">Taban Adresi</th><th data-st="width:24%">Modül</th><th class="right" data-st="width:95px">Boyut</th><th>Tam Yol</th></tr></thead>
        <tbody>${mods.map(m => `<tr><td class="mono">${esc(m.base_address)}</td><td><strong>${esc(m.name)}</strong></td><td class="right mono">${fmtBytes(m.size_bytes)}</td><td class="mono">${esc(m.path)}</td></tr>`).join("")}</tbody>
      </table></div>`;
      break;
    }
    case "handles": {
      const handles = ins.handles || [];
      box.innerHTML = `<div class="table-wrap"><table class="data-grid">
        <thead><tr><th data-st="width:95px">Handle / FD</th><th data-st="width:130px">Tür</th><th>${L("Hedef","Target")}</th><th data-st="width:120px">İşlem</th></tr></thead>
        <tbody>${handles.map(h => `<tr>
          <td class="mono">${esc(h.handle_or_fd)}</td>
          <td><span class="badge badge-muted">${esc(h.kind)}</span></td>
          <td class="mono" title="${esc(h.target)}">${esc(h.target)}</td>
          <td>${String(h.handle_or_fd).startsWith("0x") ? `<button class="btn btn-sm btn-danger" data-onclick="closeHandleUI(${pf.pid},${jsq(h.handle_or_fd)})">Zorla Kapat</button>` : ""}</td>
        </tr>`).join("")}</tbody></table></div>`;
      break;
    }
    case "memory": {
      const regs = ins.memory_regions || [];
      box.innerHTML = `<div class="table-wrap"><table class="data-grid">
        <thead><tr><th data-st="width:140px">Taban Adresi</th><th data-st="width:75px">Koruma</th><th data-st="width:140px">Durum</th><th class="right" data-st="width:100px">Boyut</th><th>Eşlenen Dosya</th><th data-st="width:95px">Hex</th></tr></thead>
        <tbody>${regs.map(r => `
          <tr class="${r.protection==='rwx'?'row-risk':''}">
            <td class="mono">${esc(r.base_address)}</td>
            <td class="mono">${r.protection==='rwx'?'<span class="badge badge-red">RWX!</span>':esc(r.protection)}</td>
            <td>${esc(r.state)}</td>
            <td class="right mono">${fmtBytes(r.size_bytes)}</td>
            <td class="mono">${esc(r.mapped_file || '—')}</td>
            <td><button class="btn btn-sm" data-onclick="jumpToHex(${jsq(r.base_address)})">Hex Oku</button></td>
          </tr>`).join("")}</tbody></table></div>`;
      break;
    }
    case "strings": {
      box.innerHTML = `
        <div data-st="display:flex;gap:8px;align-items:center">
          <input class="input" id="strFilterInput" data-st="flex:1" placeholder="Bellek dizgisi filtrele (örn: http, https, .dll, Bearer, api)..." />
          <input class="input mono" id="strMinLen" value="6" data-st="width:75px" title="Min uzunluk" />
          <button class="btn btn-primary" data-onclick="scanStringsUI()">Canlı Belleği Tara</button>
        </div>
        <div class="table-wrap"><table class="data-grid">
          <thead><tr><th data-st="width:140px">Adres</th><th data-st="width:90px">Kodlama</th><th>${L("Dizgi","String")}</th><th data-st="width:90px">Hex</th></tr></thead>
          <tbody id="strBody">${STATE.modalStrings.map(s => `<tr><td class="mono">${esc(s.address)}</td><td>${esc(s.encoding)}</td><td class="mono">${esc(s.value)}</td><td><button class="btn btn-sm" data-onclick="jumpToHex(${jsq(s.address)})">Hex</button></td></tr>`).join("")}</tbody>
        </table></div>`;
      break;
    }
    case "hex": {
      const defAddr = (ins.modules && ins.modules[0]) ? ins.modules[0].base_address : "0x0";
      box.innerHTML = `
        <div data-st="display:flex;gap:8px;align-items:center">
          <input class="input mono" id="hexAddrInput" value="${esc(STATE.modalHex ? STATE.modalHex.base_address : defAddr)}" data-st="width:200px" />
          <button class="btn btn-primary" data-onclick="loadHexUI()">512 Bayt Oku</button>
        </div>
        <pre class="code-block mono" data-st="flex:1" id="hexDumpBox">${STATE.modalHex ? esc(STATE.modalHex.lines.join("\n")) : "Taban adresini girip '512 Bayt Oku' butonuna basın."}</pre>`;
      break;
    }
    case "env": {
      const envs = pf.environment || [];
      box.innerHTML = `<div class="table-wrap"><table class="data-grid">
        <thead><tr><th data-st="width:28%">Değişken Adı</th><th>Değer</th></tr></thead>
        <tbody>${envs.map(e => `<tr><td class="mono"><strong>${esc(e.key)}</strong></td><td class="mono">${e.is_secret ? '<span class="badge badge-amber">[MASKELİ GİZLİ ANAHTAR]</span>' : esc(e.value)}</td></tr>`).join("")}</tbody>
      </table></div>`;
      break;
    }
    case "token": {
      const privs = pf.token?.privileges || [];
      box.innerHTML = `<div class="table-wrap"><table class="data-grid">
        <thead><tr><th>Yetki Adı (Privilege)</th><th data-st="width:120px">Durum</th><th data-st="width:130px">Değiştir</th></tr></thead>
        <tbody>${privs.map(pr => `<tr>
          <td class="mono"><strong>${esc(pr.name)}</strong></td>
          <td><span class="badge ${pr.enabled?'badge-green':'badge-muted'}">${pr.enabled?'ENABLED':'DISABLED'}</span></td>
          <td><button class="btn btn-sm" data-onclick="togglePrivUI(${pf.pid},${jsq(pr.name)},${!pr.enabled})">${pr.enabled?'Devre Dışı':'Etkinleştir'}</button></td>
        </tr>`).join("")}</tbody></table></div>`;
      break;
    }
    case "ai": {
      box.innerHTML = `
        <div data-st="display:flex;justify-content:space-between;align-items:center">
          <strong>Bu Süreç İçin Aktif Ağ Soketleri (${STATE.modalPorts.length})</strong>
          <button class="btn btn-sm btn-primary" data-onclick="explainModalProcessAI()">AI İle Bu Süreci Açıkla</button>
        </div>
        <div class="table-wrap" data-st="max-height:190px"><table class="data-grid">
          <thead><tr><th>Protokol</th><th>Yerel</th><th>Uzak</th><th>Durum</th></tr></thead>
          <tbody>${STATE.modalPorts.map(p => `<tr><td>${esc(p.protocol)}</td><td class="mono">${esc(p.local_ip)}:${p.local_port}</td><td class="mono">${p.remote_port?esc(p.remote_ip)+':'+p.remote_port:'—'}</td><td>${esc(p.state)}</td></tr>`).join("")}</tbody>
        </table></div>
        <pre class="code-block" data-st="flex:1" id="modalAiPre">${esc(STATE.modalAI || "'AI İle Bu Süreci Açıkla' butonuna basarak bu sürecin görevini, Wait Chain blokajlarını ve optimizasyon önerilerini alabilirsiniz.")}</pre>`;
      break;
    }
  }
}

async function threadAct(tid, action) {
  try { await apiPost("/api/thread/action", { tid, action }); toast(`TID ${tid}: ${action} tamamlandı`); }
  catch (err) { toast(err.message); }
}

async function closeHandleUI(pid, handle) {
  try {
    await apiPost("/api/handle/close", { pid, handle });
    toast(`Handle ${handle} kapatıldı`);
    if (STATE.modalPID === pid) openProcModalTab(pid, STATE.modalTab);
  } catch (err) { toast(err.message); }
}

async function scanStringsUI() {
  const filter = document.getElementById("strFilterInput").value;
  const min = parseInt(document.getElementById("strMinLen").value, 10) || 5;
  const ticket = inspector.revision;
  const tb = document.getElementById("strBody");
  if (tb) tb.innerHTML = `<tr><td colspan="4" data-st="padding:14px">Canlı sanal bellek sayfaları taranıyor...</td></tr>`;
  try {
    const res = await apiGet(`/api/process/strings?pid=${STATE.modalPID}&min=${min}&filter=${encodeURIComponent(filter)}`);
    if (ticket !== inspector.revision) return;
    STATE.modalStrings = res.strings || [];
    showSection("strings");
    byId("strFilterInput").value = filter;
    byId("strMinLen").value = min;
  } catch (err) { toast(err.message); }
}

async function jumpToHex(addr) {
  STATE.modalHex = { base_address: addr, lines: ["Okunuyor..."] };
  showSection("hex");
  await loadHexUI(addr);
}

async function loadHexUI(overrideAddr) {
  const ticket = inspector.revision;
  const addr = overrideAddr || document.getElementById("hexAddrInput").value.trim();
  try {
    const result = await apiGet(`/api/process/hexdump?pid=${STATE.modalPID}&addr=${encodeURIComponent(addr)}&bytes=512`);
    if (ticket !== inspector.revision) return;
    STATE.modalHex = result;
    showSection("hex");
  } catch (err) {
    if (ticket !== inspector.revision) return;
    const pre = document.getElementById("hexDumpBox");
    if (pre) pre.textContent = "Bellek okuma hatası: " + err.message;
  }
}

async function togglePrivUI(pid, privilege, enabled) {
  try {
    await apiPost("/api/privilege/toggle", { pid, privilege, enabled });
    toast(`${privilege} -> ${enabled}`);
    if (STATE.modalPID === pid) openProcModalTab(pid, STATE.modalTab);
  } catch (err) { toast(err.message); }
}

async function explainModalProcessAI() {
  const pre = document.getElementById("modalAiPre");
  if (pre) pre.textContent = "Analiz ediliyor...";
  try {
    const res = await apiPost("/api/ai/explain", { pid: STATE.modalPID });
    if (!pre?.isConnected) return;
    STATE.modalAI = res.reply;
    pre.textContent = res.reply;
  } catch (err) { if (pre) pre.textContent = err.message; }
}

/* ==================== GLOBAL FIND HANDLE / DLL (Ctrl+F) & COMMAND PALETTE (Ctrl+K) ==================== */
function openHandleModal() {
  document.getElementById("handleModal").classList.add("open");
  const inp = document.getElementById("handleSearchInput");
  inp.focus();
  inp.onkeydown = (e) => { if (e.key === "Enter") runGlobalHandleSearch(); };
}
function closeHandleModal() { document.getElementById("handleModal").classList.remove("open"); }

async function runGlobalHandleSearch() {
  const q = document.getElementById("handleSearchInput").value.trim();
  if (!q) return;
  const box = document.getElementById("handleSearchResults");
  box.innerHTML = `<div data-st="padding:18px">Tüm süreçlerin açık handle ve yüklü DLL tabloları taranıyor...</div>`;
  try {
    const res = await apiGet(`/api/handles/search?q=${encodeURIComponent(q)}`);
    const list = res.matches || [];
    if (!list.length) {
      box.innerHTML = `<div data-st="padding:18px;color:var(--text-muted)">"${esc(q)}" ile eşleşen açık dosya, handle veya DLL bulunamadı.</div>`;
      return;
    }
    box.innerHTML = `<table class="data-grid">
      <thead><tr><th data-st="width:70px">PID</th><th data-st="width:22%">Süreç</th><th data-st="width:120px">Tür</th><th>Hedef Dosya / Modül</th><th data-st="width:110px">İşlem</th></tr></thead>
      <tbody>${list.map(m => `<tr data-ondblclick="closeHandleModal();openProcModal(${m.pid})">
        <td class="mono">${m.pid}</td>
        <td><strong>${esc(m.process_name)}</strong></td>
        <td><span class="badge badge-blue">${esc(m.match_kind)}</span></td>
        <td class="mono" title="${esc(m.target_path)}">${esc(m.target_path)}</td>
        <td>${m.can_close ? `<button class="btn btn-sm btn-danger" data-onclick="closeHandleUI(${m.pid},${jsq(m.handle_or_ref)})">Kapat</button>` : `<button class="btn btn-sm" data-onclick="closeHandleModal();openProcModal(${m.pid})">İncele</button>`}</td>
      </tr>`).join("")}</tbody></table>`;
  } catch (err) { box.innerHTML = `<div data-st="padding:18px;color:var(--crimson)">${esc(err.message)}</div>`; }
}

let processIndex = [];
async function openCmdModal() {
  document.getElementById("cmdModal").classList.add("open");
  const inp = document.getElementById("cmdInput");
  inp.value = "";
  inp.focus();
  processIndex = STATE.processes;
  renderCmdItems("");
  inp.oninput = () => renderCmdItems(inp.value);
  try {
    const items=await apiGet("/api/process/index");
    processIndex=items.map(p=>({pid:p.PID,name:p.Name,cpu_percent:p.CPU,working_set_bytes:p.RAM}));
    renderCmdItems(inp.value);
  } catch(e){toast(e.message)}
}
function closeCmdModal() { document.getElementById("cmdModal").classList.remove("open"); }

function renderCmdItems(q) {
  const low = q.trim().toLowerCase();
  const commands = [...document.querySelectorAll("#sidebarNav button[data-view]:not([hidden])")].map(b=>({
    label:b.querySelector(".nav-label").textContent,run:()=>switchView(b.dataset.view)
  }));
  commands.push({label:dictionaries[STATE.lang].help+" · F1",run:()=>openGuide()},
    {label:dictionaries[STATE.lang].about,run:()=>openGuide("about")},
    {label:L("Olay kaydet","Mark incident"),run:markNow});
  if(!STATE.linux)commands.push({label:L("Dosya veya DLL bul","Find file or DLL"),run:openHandleModal},
    {label:L("Belleği daralt","Trim memory"),run:()=>document.getElementById("btnCleanRamQuick").click()});
  for (const p of processIndex) {
    commands.push({
      label: `${L("İncele","Inspect")} [${p.pid}] ${p.name} (CPU ${(p.cpu_percent||0).toFixed(1)}%, RAM ${fmtBytes(p.working_set_bytes)})`,
      run: () => openProcModal(p.pid)
    });
  }
  const matched = commands.filter(c => !low || c.label.toLowerCase().includes(low)).slice(0, 25);
  const box = document.getElementById("cmdList");
  box.innerHTML = matched.map((item, idx) =>
    `<button class="ctx-item" data-st="padding:8px 10px" id="cmdRow_${idx}">${esc(item.label)}</button>`
  ).join("");
  matched.forEach((item, idx) => {
    document.getElementById(`cmdRow_${idx}`).onclick = () => { closeCmdModal(); item.run(); };
  });
}

/* ==================== RIGHT-CLICK CONTEXT MENU ==================== */
function showProcContextMenu(e, pid, name, isEco) {
  e.preventDefault();
  STATE.selectedPID = pid;
  updateProcessesTableOnly();
  const menu = document.getElementById("ctxMenu");
  menu.innerHTML = `
    <button class="ctx-item" data-onclick="openProcModal(${pid})"><span>${L("Derin incele","Inspect")}</span><span class="mono">Enter</span></button>
    <button class="ctx-item" data-onclick="openProcModalTab(${pid},'strings')"><span>Canlı Bellek Dizgileri (Strings)</span></button>
    <button class="ctx-item" data-onclick="openProcModalTab(${pid},'handles')"><span>Açık Dosya & Handle'lar</span></button>
    <button class="ctx-item" data-onclick="filterProcmonByProcess(${esc(JSON.stringify(name))})"><span>Procmon'da Bu Süreci İzle</span></button>
    <div class="ctx-sep"></div>
    <button class="ctx-item" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'${isEco?'eco_off':'eco_on'}')"><span>${isEco?'EcoQoS Kapat':'EcoQoS / E-Core Etkinleştir'}</span></button>
    <button class="ctx-item" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'cpu_cap',25)"><span>%25 Sert CPU Sınırı Uygula</span></button>
    <button class="ctx-item" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'clear_cap')"><span>CPU Sınırını Kaldır</span></button>
    <button class="ctx-item" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'trim')"><span>Bellek Kümesini Daralt (Trim)</span></button>
    <button class="ctx-item" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'suspend')"><span>Askıya Al (Suspend)</span></button>
    <button class="ctx-item" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'resume')"><span>Devam Ettir (Resume)</span></button>
    <div class="ctx-sep"></div>
    <button class="ctx-item danger" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'kill')"><span>Süreci Sonlandır</span></button>
    <button class="ctx-item danger" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'kill_tree')"><span>Süreç Ağacını Sonlandır</span></button>
    <button class="ctx-item danger" data-onclick="ctxAction(${pid},${esc(JSON.stringify(name))},'quarantine')"><span>Sonlandır ve engelle</span></button>
  `;
  if(STATE.linux)menu.replaceChildren(menu.children[0],menu.children[3]);
  menu.style.left = Math.min(window.innerWidth - 240, e.clientX) + "px";
  menu.style.top = Math.min(window.innerHeight - 360, e.clientY) + "px";
  menu.classList.add("open");
}

function hideContextMenu() { document.getElementById("ctxMenu").classList.remove("open"); }

async function filterProcmonByProcess(name) {
  STATE.procmonFilter.rules = [{ field: "process", relation: "contains", value: name, action: "include" }];
  await apiPost("/api/procmon/control", { action: "set_filter", filter: STATE.procmonFilter });
  if (!STATE.procmonCapturing) await apiPost("/api/procmon/control", { action: "start" });
  STATE.procmonCapturing = true;
  switchView("procmon");
}

async function ctxAction(pid, name, action, percent = 0) {
  if (action === "quarantine") return quarantinePID(pid, name);
  if (!allowAction(pid,name,action)) return;
  try {
    await apiPost("/api/process/action", { pid, name, action, percent });
    toast(`${name} (${pid}): ${action} tamamlandı`);
  } catch (err) { toast(err.message); }
}
