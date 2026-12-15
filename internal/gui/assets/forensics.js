/* FORENSICS: snapshot/diff, export (ECS/OCSF), pattern scan (YARA-lite), reputation. */
STATE.forTab = STATE.forTab || "snapshot";
const FOR_TABS = [["snapshot", "Snapshot / Fark"], ["triage", "Kanıt paketleri"], ["scan", "Desen taraması (YARA-lite)"], ["dump", "Bellek dökümü"], ["boot", "Önyükleme günlüğü"], ["rep", "İtibar"], ["export", "Dışa aktarım"]];
const FOR_SAMPLE_RULES = '[\n  {"name": "mz_header", "patterns": [{"hex": "4D 5A"}]},\n  {"name": "suspicious_strings", "condition": "any", "patterns": [{"text": "mimikatz", "nocase": true}, {"text": "sekurlsa", "nocase": true}]}\n]';

function forSetTab(t) { STATE.forTab = t; renderForensics(document.getElementById("workspaceContainer")); }

function renderForensics(c) {
  c.innerHTML = `<div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
    <div class="sub-toolbar"><div class="segmented">${FOR_TABS.map(([k, l]) =>
      `<button class="seg-btn ${STATE.forTab === k ? "active" : ""}" data-onclick="forSetTab('${k}')">${esc(l)}</button>`).join("")}</div></div>
    <div id="forBody" data-st="padding:14px;overflow:auto;flex:1"></div></div>`;
  ({ snapshot: forSnapshot, triage: forTriage, scan: forScan, rep: forRep, dump: forDump, boot: forBoot, export: forExport })[STATE.forTab]();
}

function forOut(html) { document.getElementById("forOut").innerHTML = html; }
function forTable(head, rows) {
  return `<table class="data-grid"><thead><tr>${head.map(h => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map(r =>
    `<tr>${r.map(x => `<td class="mono">${esc(String(x ?? ""))}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}

async function forSnapshot() {
  const b = document.getElementById("forBody");
  b.innerHTML = `<p data-st="opacity:.8">Sistemin durumunu (süreçler, dinleyen portlar, servisler, başlangıç öğeleri, görevler) kaydedin; sonra bir olaydan sonra şimdiki durumla karşılaştırın. Yeni görünen kalıcılık öğeleri ve portlar saldırı izi olabilir.</p>
    <div data-st="display:flex;gap:8px;align-items:center;margin:10px 0"><button class="btn btn-primary btn-sm" data-onclick="forSnapSave()">Şimdiki durumu kaydet</button>
    <select class="select" id="forSnapSel"></select><button class="btn btn-sm" data-onclick="forSnapDiff()">Şimdiki durumla karşılaştır</button></div><div id="forOut"></div>`;
  try {
    const r = await apiGet("/api/snapshot/list");
    const sel = document.getElementById("forSnapSel");
    sel.innerHTML = (r.snapshots || []).map(n => `<option>${esc(n)}</option>`).join("") || "<option value=''>(kayıt yok)</option>";
  } catch (e) { forOut(esc(e.message)); }
}
async function forSnapSave() {
  try { const r = await apiPost("/api/snapshot/save", {}); toast("Kaydedildi: " + r.name); forSnapshot(); } catch (e) { toast(e.message); }
}
async function forSnapDiff() {
  const name = document.getElementById("forSnapSel").value;
  if (!name) { toast("Önce bir snapshot kaydedin."); return; }
  try {
    const r = await apiPost("/api/snapshot/diff", { name });
    const ch = r.changes || [];
    const errs = Object.keys(r.errors || {});
    forOut(`<p>${ch.length} değişiklik (${esc(String(r.baseline_at))} sonrası).${errs.length ? " Bu platformda alınamayan bölümler: " + esc(errs.join(", ")) : ""}</p>` +
      (ch.length ? forTable(["", "Bölüm", "Anahtar", "Önce", "Sonra"], ch.map(x => [{ added: "+", removed: "−", changed: "~" }[x.kind] || x.kind, x.section, x.key, x.before, x.after])) : ""));
  } catch (e) { forOut(esc(e.message)); }
}

function forScan() {
  document.getElementById("forBody").innerHTML = `<p data-st="opacity:.8">Bir dosyayı veya çalışan sürecin yürütülebilirini JSON desen kuralları veya YARA (.yar) kaynağıyla tarar (YARA alt kümesi: metin/hex/regex dizgileri, any/all/N of, filesize, uint16/32, at; import ve for desteklenmez ve açık hata verir). Kural bulgusu kanıt değildir; bağlamıyla değerlendirin.</p>
    <label>Hedef (PID veya dosya yolu)</label><input class="input" id="forScanTarget" data-st="width:100%" placeholder="1234 veya C:\\Users\\...\\x.exe">
    <label data-st="margin-top:8px;display:block">Kurallar (JSON)</label><textarea class="input mono" id="forScanRules" rows="9" data-st="width:100%"></textarea>
    <div data-st="margin:10px 0"><button class="btn btn-primary btn-sm" data-onclick="forScanRun()">Tara</button></div><div id="forOut"></div>`;
  document.getElementById("forScanRules").value = FOR_SAMPLE_RULES;
}
async function forScanRun() {
  try {
    const r = await apiPost("/api/scan", { target: document.getElementById("forScanTarget").value, rules: document.getElementById("forScanRules").value });
    forOut(`<p class="mono">${esc(r.path)}</p>` + (r.matches.length ? forTable(["Kural", "Eşleşen desen"], r.matches.map(m => [m.rule, m.hits])) : "<p>Hiçbir kural eşleşmedi.</p>"));
  } catch (e) { forOut(esc(e.message)); }
}

function forRep() {
  document.getElementById("forBody").innerHTML = `<p data-st="opacity:.8">Yürütülebilirin SHA-256'sını hesaplar ve bu makinede ilk ne zaman görüldüğünü gösterir. Çevrimiçi sorgu yalnız hash'i VirusTotal'e gönderir (VT_API_KEY ortam değişkeni gerekir). "Bilinmiyor" güvenli demek değildir.</p>
    <input class="input" id="forRepTarget" data-st="width:100%" placeholder="PID veya dosya yolu">
    <label data-st="display:block;margin:8px 0"><input type="checkbox" id="forRepOnline"> Hash'i VirusTotal'de ara (çevrimiçi)</label>
    <button class="btn btn-primary btn-sm" data-onclick="forRepRun()">Sorgula</button><div id="forOut" data-st="margin-top:10px"></div>`;
}
async function forRepRun() {
  try {
    const r = await apiPost("/api/reputation", { target: document.getElementById("forRepTarget").value, online: document.getElementById("forRepOnline").checked });
    const rows = [["Yol", r.path], ["SHA-256", r.sha256], ["Bu makinede ilk görülme", r.new_on_machine ? "şimdi (bu makinede yeni)" : r.first_seen]];
    if (r.online_error) rows.push(["VirusTotal", "hata: " + r.online_error]);
    else if (r.online) rows.push(["VirusTotal", r.online.Known === false || r.online.known === false ? "hash bilinmiyor (güvenli kanıtı değil)" : `kötü=${r.online.malicious ?? r.online.Malicious} şüpheli=${r.online.suspicious ?? r.online.Suspicious} temiz=${r.online.harmless ?? r.online.Harmless}`]);
    forOut(forTable(["", ""], rows));
  } catch (e) { forOut(esc(e.message)); }
}

function forExport() {
  document.getElementById("forBody").innerHTML = `<p data-st="opacity:.8">Tespitleri veya denetim günlüğünü SIEM'e uygun biçimde (ECS / OCSF, NDJSON) verir. Hedef bir dosya adıysa veri klasörü altındaki <span class="mono">exports</span> dizinine yazılır; http(s):// veya syslog+udp:// / syslog+tcp:// adresleri veriyi ağdan gönderir.</p>
    <div data-st="display:flex;gap:8px;flex-wrap:wrap;align-items:center">
    <select class="select" id="forExKind"><option value="detections">Tespitler</option><option value="audit">Denetim günlüğü</option></select>
    <select class="select" id="forExFmt"><option value="ecs">ECS</option><option value="ocsf">OCSF</option></select>
    <input class="input" id="forExDest" data-st="flex:1;min-width:260px" value="detections.ndjson"></div>
    <div data-st="margin:10px 0"><button class="btn btn-primary btn-sm" data-onclick="forExportRun()">Dışa aktar</button></div><div id="forOut"></div>`;
}
async function forExportRun() {
  try {
    const r = await apiPost("/api/export", { kind: document.getElementById("forExKind").value, format: document.getElementById("forExFmt").value, dest: document.getElementById("forExDest").value });
    forOut(`<p>${esc(String(r.count))} kayıt gönderildi: <span class="mono">${esc(r.dest)}</span></p>`);
  } catch (e) { forOut(esc(e.message)); }
}

async function forTriage() {
  const b = document.getElementById("forBody");
  b.innerHTML = `<p data-st="opacity:.8">Toplanan kanıt paketlerinin bütünlüğünü doğrular: her dosyanın SHA-256'sı manifestle karşılaştırılır. manifest hash'ini paketin dışında (bilet, devir formu) saklayın; yoksa manifestin kendisi değiştirilmiş olabilir.</p>
    <div data-st="display:flex;gap:8px;align-items:center;margin:10px 0"><button class="btn btn-primary btn-sm" data-onclick="collectTriageUI()">Yeni paket topla</button>
    <select class="select" id="forTriSel"></select><button class="btn btn-sm" data-onclick="forTriVerify()">Doğrula</button></div><div id="forOut"></div>`;
  try {
    const r = await apiGet("/api/triage/list");
    document.getElementById("forTriSel").innerHTML = (r.bundles || []).map(n => `<option>${esc(n)}</option>`).join("") || "<option value=''>(paket yok)</option>";
  } catch (e) { forOut(esc(e.message)); }
}
async function forTriVerify() {
  const name = document.getElementById("forTriSel").value;
  if (!name) { toast("Önce bir paket toplayın."); return; }
  try {
    const r = await apiPost("/api/triage/verify", { name });
    forOut(`<p><span class="badge ${r.ok ? "badge-green" : "badge-red"}">${r.ok ? "DOĞRULANDI" : "UYUŞMAZLIK"}</span> manifest SHA-256: <span class="mono">${esc(r.manifest_sha256)}</span></p>` +
      (r.ok ? "" : forTable(["Sorun"], r.problems.map(p => [p]))));
  } catch (e) { forOut(esc(e.message)); }
}

function forDump() {
  document.getElementById("forBody").innerHTML = `<p data-st="opacity:.8">Seçilen sürecin belleğini <span class="mono">veri klasörü\\dumps</span> altına yazar (Windows). OverTop yönetici şartı koymaz; hangi süreçlerin açılabileceğini işletim sistemi belirler. Döküm parolaları ve anahtarları içerebilir; her döküm denetim günlüğüne yazılır. Korumalı (PPL) süreçler dökülemez.</p>
    <div data-st="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><input class="input" id="forDumpPid" placeholder="PID" data-st="width:120px">
    <select class="select" id="forDumpKind"><option value="mini">Mini (küçük: yığın, handle, modül)</option><option value="full">Tam bellek (büyük)</option></select>
    <button class="btn btn-primary btn-sm" data-onclick="forDumpRun()">Döküm al</button></div><div id="forOut" data-st="margin-top:10px"></div>`;
}
async function forDumpRun() {
  const pid = Number(document.getElementById("forDumpPid").value);
  const kind = document.getElementById("forDumpKind").value;
  if (!pid) { toast("Geçerli bir PID girin."); return; }
  const body = { pid, kind, confirm_sensitive: false };
  try {
    let r;
    try { r = await apiPost("/api/process/dump", body); } catch (e) {
      if (!String(e.message).includes("sensitive process")) throw e;
      if (!confirm("Bu süreç makine genelinde kimlik bilgileri içerir (örn. lsass). Dökümü yine de almak istiyor musunuz? İşlem denetim günlüğüne yazılır.")) return;
      body.confirm_sensitive = true;
      r = await apiPost("/api/process/dump", body);
    }
    forOut(`<p>${esc(r.process)} dökümü yazıldı: <span class="mono">${esc(r.path)}</span> (${esc(String(r.bytes))} bayt)</p>`);
  } catch (e) {
    const d = e.data && e.data.diagnosis;
    if (!d) { forOut(esc(e.message)); return; }
    forOut(`<p><span class="badge badge-red">DÖKÜM ALINAMADI</span> Windows'un verdiği sonuç; OverTop korumayı aşmaya çalışmaz.</p>` +
      forTable(["", ""], [["Aşama", d.stage], ["Windows hata kodu", `${d.code_text} (0x${Number(d.code).toString(16).toUpperCase()})`],
        ["OverTop yönetici (elevated)", d.elevated ? "evet" : "hayır"], ["SeDebugPrivilege etkin", d.debug_privilege_enabled ? "evet" : "hayır"],
        ["Hedef süreç koruması", d.protection], ["LSA koruması (RunAsPPL) ayarlı", d.lsa_ppl_configured ? "evet" : "hayır"]]) +
      `<p data-st="margin-top:8px"><strong>Olası nedenler</strong></p><ul>${(d.likely_causes || []).map(c => `<li>${esc(c)}</li>`).join("")}</ul><p data-st="opacity:.7">Bu sonuç denetim günlüğüne de yazıldı.</p>`);
  }
}

async function forBoot() {
  const b = document.getElementById("forBody");
  b.innerHTML = `<p data-st="opacity:.8">Son açılışta işletim sisteminin kendi kaydettiği hatalar, uyarılar ve servis arızaları. Sürücü kullanmaz; Procmon'un boot günlüğündeki gibi dosya/registry izi vermez, yalnız sistemin zaten yazdığı kaydı gösterir.</p><div id="forOut">Okunuyor…</div>`;
  try {
    const r = await apiGet("/api/bootlog");
    const lvl = { critical: "badge-red", error: "badge-red", warning: "badge-amber", info: "badge-muted" };
    forOut(`<p>${esc(r.collector || "kaynak yok")}${r.boot_time && !r.boot_time.startsWith("0001") ? " · açılış: " + esc(new Date(r.boot_time).toLocaleString()) : ""} · ${r.entries.length} kayıt</p>` +
      (r.notes || []).map(n => `<p data-st="opacity:.8">Not: ${esc(n)}</p>`).join("") +
      (r.entries.length ? `<table class="data-grid"><thead><tr><th data-st="width:150px">Zaman</th><th data-st="width:90px">Düzey</th><th data-st="width:20%">Kaynak</th><th data-st="width:70px">ID</th><th>Mesaj</th></tr></thead><tbody>${r.entries.map(e =>
        `<tr><td class="mono">${esc(e.time && !e.time.startsWith("0001") ? new Date(e.time).toLocaleString() : "")}</td><td><span class="badge ${lvl[e.level] || "badge-muted"}">${esc(e.level)}</span></td><td>${esc(e.source)}</td><td class="mono">${esc(e.id || "")}</td><td>${esc(e.message)}</td></tr>`).join("")}</tbody></table>` : ""));
  } catch (e) { forOut(esc(e.message)); }
}
