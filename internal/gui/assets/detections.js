/* DETECTIONS: MITRE-tagged heuristic findings, event-source status, evidence bundle. */
const DET_SEV = { high: ["badge-red", "YÜKSEK"], medium: ["badge-amber", "ORTA"], low: ["badge-muted", "DÜŞÜK"] };

async function renderDetections(c) {
  c.innerHTML = `<div class="card" data-st="padding:0;overflow:hidden;flex:1;display:flex;flex-direction:column">
    <div class="sub-toolbar" data-st="gap:8px;flex-wrap:wrap">
      <span id="detSource" class="badge badge-muted">…</span>
      <span id="detMode" class="badge badge-muted"></span>
      <span data-st="flex:1"></span>
      <button class="btn btn-sm" data-onclick="renderDetections(document.getElementById('workspaceContainer'))">Yeniden tara</button>
      <button class="btn btn-sm btn-primary" data-onclick="collectTriageUI()">Kanıt paketi topla</button>
    </div>
    <div id="detNote" data-st="padding:8px 14px;font-size:12px;opacity:.8"></div>
    <div class="table-wrap" data-st="border:none;border-radius:0" id="detBody"><div data-st="padding:14px">Taranıyor…</div></div>
  </div>`;
  let res;
  try { res = await apiGet("/api/detect"); } catch (err) { document.getElementById("detBody").textContent = err.message; return; }
  const src = document.getElementById("detSource");
  const on = !!res.capturing;
  if (res.native_events) {
    src.textContent = "Olay kaynağı: yerel (ETW / proc connector / eBPF)";
  } else if (on && res.native_error) {
    src.textContent = "Yerel olay akışı açılamadı; yoklama ile çalışıyor";
  } else if (on) {
    src.textContent = "Yerel olay akışı başlatılıyor…";
  } else {
    src.textContent = "Olay kaynağı: kapalı. Yerel olay akışı Procmon yakalaması başlayınca açılır";
  }
  src.className = "badge " + (res.native_events ? "badge-green" : "badge-amber");
  const b = document.createElement("button");
  b.className = "btn btn-sm " + (on ? "btn-danger" : "");
  b.textContent = on ? "Canlı yakalamayı durdur" : "Canlı yakalamayı başlat";
  b.setAttribute("data-onclick", on ? "stopNativeCaptureUI()" : "startNativeCaptureUI()");
  src.after(b);
  if (on && res.native_error) {
    const hint = res.os === "windows"
      ? " Windows'ta ETW oturumu açmak yönetici hakkı ister (alternatif: kullanıcıyı \"Performance Log Users\" grubuna eklemek). Yetki olmadan yalnız yoklama çalışır; çok kısa ömürlü süreçler kaçabilir."
      : " Linux'ta proc connector/eBPF root yetkisi ister. Yetki olmadan yoklama çalışır.";
    document.getElementById("detNote").dataset.hint = res.native_error + hint;
  }
  const mode = document.getElementById("detMode");
  mode.textContent = res.read_only ? "Salt-okunur adli mod" : "Normal mod";
  mode.className = "badge " + (res.read_only ? "badge-green" : "badge-muted");
  const errs = (res.rule_errors || []).length ? ` Yüklenemeyen kural: ${res.rule_errors.join(" | ")}.` : "";
  const hintTxt = document.getElementById("detNote").dataset.hint || "";
  document.getElementById("detNote").textContent = `${hintTxt ? "Uyarı: " + hintTxt + " " : ""}${res.scanned} süreç ve ${res.events_scanned || 0} yakalanmış olay tarandı (olay kuralları yakalama açıkken çalışır). ${res.custom_rules || 0} özel Sigma kuralı yüklü (klasör: ${res.rules_dir}; process_creation, .yml/.yaml).${errs} ${res.note}`;
  const rows = res.findings || [];
  document.getElementById("detBody").innerHTML = rows.length === 0
    ? `<div data-st="padding:18px">Bulgu yok. Bu, güvenli olduğu anlamına gelmez; yalnız yerleşik kurallar eşleşmedi.</div>`
    : `<table class="data-grid"><thead><tr><th data-st="width:80px">Önem</th><th data-st="width:110px">MITRE</th><th>Bulgu</th><th data-st="width:70px">PID</th><th data-st="width:16%">Süreç / Ebeveyn</th><th>Komut satırı ve gerekçe</th></tr></thead><tbody>${rows.map(f => {
      const sv = DET_SEV[f.confidence] || DET_SEV.low;
      return `<tr>
        <td><span class="badge ${sv[0]}">${esc(sv[1])}</span></td>
        <td class="mono">${esc(f.technique)}</td>
        <td><strong>${esc(f.title)}</strong><div class="mono" data-st="opacity:.6">${esc(f.rule_id)}</div></td>
        <td class="mono">${esc(String(f.pid))}</td>
        <td>${esc(f.process)}<div data-st="opacity:.6">${esc(f.parent || "")}</div></td>
        <td><div class="mono" title="${esc(f.command_line || "")}">${esc(f.command_line || "")}</div><div data-st="opacity:.7">${esc(f.rationale)}</div></td>
      </tr>`; }).join("")}</tbody></table>`;
}

async function collectTriageUI() {
  try {
    toast("Kanıt paketi toplanıyor…");
    const r = await apiPost("/api/triage/collect", {});
    const lim = (r.limitations || []).length ? ` Sınırlamalar: ${r.limitations.join("; ")}.` : "";
    toast(`Paket: ${r.dir} (${r.files} dosya). manifest SHA-256: ${r.manifest_sha256}.${lim}`);
  } catch (err) { toast(err.message); }
}

async function stopNativeCaptureUI() {
  try {
    const r = await apiPost("/api/procmon/control", { action: "pause" });
    STATE.procmonCapturing = !!r.capturing;
    toast("Yakalama durduruldu.");
    renderDetections(document.getElementById("workspaceContainer"));
  } catch (err) { toast(err.message); }
}

async function startNativeCaptureUI() {
  try {
    await apiPost("/api/procmon/control", { action: "start" });
    STATE.procmonCapturing = true;
    toast("Yakalama başladı; yerel olay akışı birkaç saniye içinde etkinleşir.");
    setTimeout(() => renderDetections(document.getElementById("workspaceContainer")), 2500);
  } catch (err) { toast(err.message); }
}
