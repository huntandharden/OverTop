// Shared studio controls. Legacy translations remain available for specialist tools.
const L=(tr,en)=>STATE.lang==="tr"?tr:en;
const byId=id=>document.getElementById(id);
const pct=n=>(Number.isFinite(n)?n.toFixed(1)+"%":"—");
const timeOf=ms=>new Date(ms).toLocaleTimeString([], {hour12:false});
const dictionaries=window.OVERTOP_I18N;
const english={sec_core:"Monitor",sec_gov:"Manage",nav_processes:"Processes",nav_performance:"Performance",nav_governor:"Rules",nav_incidents:"Incidents",nav_workloads:"Workloads",nav_profiles:"Profiles",nav_settings:"Settings",cmd_placeholder:"Search",tools:"Tools",compact:"Compact rows",mark:"Mark incident"};
Object.assign(dictionaries.en,english);
Object.assign(dictionaries.tr,{sec_core:"İzleme",sec_gov:"Yönetim",nav_overview:"Genel bakış",nav_processes:"Süreçler",nav_procmon:"Canlı olay akışı",nav_performance:"Performans",nav_governor:"Kurallar",nav_incidents:"Olaylar",nav_workloads:"İş yükleri",nav_profiles:"Profiller",nav_settings:"Ayarlar",nav_containers:"Konteyner ve oturum",nav_toolkit:"Sistem araçları",nav_security:"Bellek ve risk",cmd_placeholder:"Hızlı arama",tools:"Araçlar",compact:"Sıkı tablo",mark:"Olay kaydet"});
for(const [lang,labels] of Object.entries({de:["Vorfälle","Arbeitslasten","Profile","Werkzeuge","Markieren","Kompakte Zeilen"],fr:["Incidents","Charges","Profils","Outils","Marquer","Lignes compactes"],es:["Incidentes","Cargas","Perfiles","Herramientas","Marcar","Filas compactas"]})){
  const [nav_incidents,nav_workloads,nav_profiles,tools,mark,compact]=labels;
  Object.assign(dictionaries[lang],{nav_incidents,nav_workloads,nav_profiles,tools,mark,compact});
}

function modeText(g){
  const p=STATE.studio?.Session;
  if(p?.Pending||g?.pending_restores)return L("Geri alma bekliyor","Restore pending");
  if(p?.Live&&p.Active)return L("Süreli deneme","Timed trial");
  if(!g?.governor_enabled)return L("Kurallar kapalı","Rules off");
  return g.dry_run?L("Yalnızca izle","Observe only"):L("Kurallar etkin","Enforcing");
}
function allowAction(pid,name,action){
  if(!["kill","kill_tree","suspend"].includes(action))return true;
  const what=action==="kill_tree"?L("Süreç ağacını sonlandır","End tree"):action==="kill"?L("Süreci sonlandır","End process"):L("Askıya al","Suspend");
  return confirm(what+"?\n"+name+" · PID "+pid);
}
function confirmRules(){
  const g=STATE.config.governor;
  return confirm([L("Gerçek kısıtlamalar uygulansın mı?","Enable real interventions?"),
    L("Uygulama bütçeleri","App budgets")+" · "+(g.app_budgets||[]).map(b=>b.app).join(", "),
    L("Otomatik sonlandırma","Automatic termination")+" · "+(g.blocked_processes||[]).join(", "),
    L("Kaynak kısıtlamaları","Actions")+" · "+(g.ladder||[]).map(b=>b.action).join(", "),
    L("Sonlandırılan süreçler geri getirilemez.","Terminated processes cannot be restored.")].join("\n"));
}
function governorControls(){
  const g=STATE.config.governor;
  const preset=!g.enabled?"off":({"92/15":"gentle","85/8":"balanced","70/4":"strict"})[g.high_cpu_percent+"/"+g.sustained_seconds];
  return `<section class="card"><div class="row"><h2>${modeText(STATE.governor)}</h2>
  <div class="segmented" id="ovPresetBar">${["off","gentle","balanced","strict"].map((v,i)=>`<button class="seg-btn ${v===preset?"active":""}" data-onclick="applyGovPreset('${v}')">${L(["Kapalı","Hafif","Dengeli","Sıkı"][i],["Off","Gentle","Balanced","Strict"][i])}</button>`).join("")}</div>
  <button class="btn" id="switchRules" data-onclick="changeRules()" ${!g.enabled?"disabled":""}>${g.dry_run?L("Uygulamaya geç…","Enable enforcement…"):L("Yalnızca izle","Observe only")}</button></div>
  <p>${g.dry_run?L("Kararlar kaydedilir. Otomatik kurallar sistem ayarlarını değiştirmez.","Decisions are logged. Automatic rules do not change system settings."):L("Etkin kurallar sistem ayarlarını değiştirebilir.","Active rules can change system settings.")}</p></section>`;
}
async function changeRules(){
  const dry=STATE.config.governor.dry_run;
  if(dry&&!confirmRules())return;
  try{
    const res=await apiPost("/api/governor/update",{action:"set_dry_run",dry_run:!dry});
    STATE.governor=res.governor;STATE.config=res.config;updateHeaderChrome();switchView("governor");
  }catch(e){toast(e.message)}
}
function chartKey(){
  return `<div class="chartKey"><span>CPU</span><span>${L("Bellek","Memory")}</span><small>${L("Boşluklar eksik ölçümleri gösterir","Gaps indicate missing samples")}</small></div>`;
}
function canvasSpace(canvas){
  const w=canvas.clientWidth,h=canvas.clientHeight;
  if(w<15||h<10)return;
  const ratio=window.devicePixelRatio||1;
  if(canvas.width!==Math.round(w*ratio)||canvas.height!==Math.round(h*ratio)){
    canvas.width=Math.round(w*ratio);canvas.height=Math.round(h*ratio);
  }
  const ctx=canvas.getContext("2d");
  ctx.setTransform(ratio,0,0,ratio,0,0);ctx.clearRect(0,0,w,h);
  return {ctx,w,h};
}
function timeline(canvas,rows,marker=-1){
  const dims=canvasSpace(canvas);
  if(!dims||!rows.length)return;
  const {ctx,w,h}=dims,top=12,bottom=h-27,left=41,right=w-12;
  const end=rows.at(-1).At,begin=Math.min(rows[0].At,end-60000);
  const x=at=>left+(right-left)*(at-begin)/(end-begin);
  canvas.scaleTime={left,right,begin,end};
  const y=n=>bottom-(bottom-top)*Math.max(0,Math.min(100,n))/100;
  const light=STATE.theme==="light";
  ctx.font='11px "Segoe UI",sans-serif';ctx.fillStyle=light?"#516378":"#aaa9b1";
  ctx.strokeStyle=light?"#dfe7f0":"#323237";
  for(const n of [0,25,50,75,100]){
    ctx.fillText(n+"%",5,y(n)+4);
    ctx.beginPath();ctx.moveTo(left,y(n));ctx.lineTo(right,y(n));ctx.stroke();
  }
  const ticks=Math.max(2,Math.floor((right-left)/110));
  for(let i=0;i<=ticks;i++){
    const at=begin+(end-begin)*i/ticks;
    ctx.textAlign=i===0?"left":i===ticks?"right":"center";ctx.fillText(timeOf(at),x(at),h-6);
  }
  ctx.textAlign="left";
  for(const [key,color] of [["RAM",light?"#534e59":"#e0deda"],["CPU",light?"#bc0824":"#ff4554"]]){
    ctx.strokeStyle=color;ctx.lineWidth=2;ctx.beginPath();
    let last=0;
    // Keep missing samples visible in the shaded area as well as the line.
    const area=key==="CPU"?new Path2D():null;
    for(const row of rows){
      const px=x(row.At),py=y(row[key]);
      if(!last||row.At-last>3500){
        ctx.moveTo(px,py);
        if(last)area?.lineTo(x(last),bottom);
        area?.moveTo(px,bottom);
      }else ctx.lineTo(px,py);
      area?.lineTo(px,py);
      last=row.At;
    }
    if(area){
      area.lineTo(x(last),bottom);
      const fill=ctx.createLinearGradient(0,top,0,bottom);
      fill.addColorStop(0,color+"66");fill.addColorStop(1,color+"06");
      ctx.fillStyle=fill;ctx.fill(area);
    }
    ctx.stroke();
    const tail=rows.at(-1);
    ctx.fillStyle=color;ctx.beginPath();ctx.arc(x(tail.At),y(tail[key]),3,0,Math.PI*2);ctx.fill();
  }
  if(marker>=begin&&marker<=end){
    ctx.strokeStyle="#e9a044";ctx.setLineDash([4,3]);ctx.beginPath();ctx.moveTo(x(marker),top);ctx.lineTo(x(marker),bottom);ctx.stroke();ctx.setLineDash([]);
  }
}
function nearestTime(canvas,px){
  const t=canvas.scaleTime;
  if(!t)return -1;
  const ms=t.begin+(t.end-t.begin)*(px-t.left)/(t.right-t.left);
  let diff=2000,idx=-1;
  STATE.history.forEach((s,i)=>{const d=Math.abs(Date.parse(s.timestamp)-ms);if(d<diff){idx=i;diff=d}});
  return idx;
}
function drawDualTimeline(canvas){
  const rows=STATE.history.map(v=>({At:Date.parse(v.timestamp),CPU:v.cpu_total_percent||0,RAM:v.memory?.used_percent||0}));
  timeline(canvas,rows,canvas.id==="perfMainCanvas"&&STATE.spikeTimestamp?Date.parse(STATE.spikeTimestamp):-1);
}
function drawSparks(){
  const data=STATE.history.slice(-45);
  if(!data.length)return;
  for(const [k,val] of Object.entries({Cpu:s=>s.cpu_total_percent,Mem:s=>s.memory?.used_percent,Disk:s=>s.disk?.read_bytes_per_sec+s.disk?.write_bytes_per_sec,Net:s=>s.network?.rx_bytes_per_sec+s.network?.tx_bytes_per_sec})){
    const c=byId("spark"+k),area=canvasSpace(c);if(!area)continue;
    const {ctx,w,h}=area,vs=data.map(s=>val(s)||0);
    const end=Date.parse(data.at(-1).timestamp),span=Math.max(15000,end-Date.parse(data[0].timestamp));
    const peak=Math.max(1,...vs);
    ctx.beginPath();let last=0;
    data.forEach((s,i)=>{
      const at=Date.parse(s.timestamp);
      const px=1+(w-3)*(1-(end-at)/span),py=3+(h-6)*(1-vs[i]/peak);
      if(!last||at-last>3500)ctx.moveTo(px,py);else ctx.lineTo(px,py);last=at;
    });
    ctx.strokeStyle=c.dataset.color;ctx.lineWidth=1.8;ctx.stroke();
  }
}
window.addEventListener("resize",()=>{updateLiveViewData();if(byId("caseChart")&&caseData)timeline(byId("caseChart"),caseData.Data.Points,caseData.Marked)});


let caseData=null, activeCase=0, caseSeq=0;
const notice=(c,e)=>{c.innerHTML=`<section class="card"><p>${esc(e.message)}</p></section>`};
const when=ms=>new Date(ms).toLocaleString(STATE.lang);
function optionsFor(history,selected){
  return `<option value="0">${L("Son 60 saniye","Last 60 seconds")}</option>`+(history||[]).map(ms=>`<option value="${ms}" ${ms===selected?"selected":""}>${when(ms)}</option>`).join("");
}
function updateStudio(){
  const st=STATE.studio||{},p=st.Session;
  const btn=byId("markNow");
  btn.disabled=!!st.Marked;
  btn.querySelector("span").textContent=st.Marked?L("Kaydediliyor","Recording")+" · "+Math.max(0,Math.ceil((st.Marked+15000-Date.now())/1000))+" s":dictionaries[STATE.lang]?.mark||"Mark incident";
  if(st.Failed)btn.querySelector("span").textContent=L("Kayıt başarısız","Save failed");
  if(byId("focusTitle")){
    byId("focusTitle").textContent=st.Marked?L("Olay kaydediliyor","Recording incident"):st.Saved?L("Son olay","Latest incident")+" · "+timeOf(st.Saved):L("Az önce ne oldu?","What just happened?");
    byId("focusNote").textContent=st.Marked?L("İşaretten sonraki 15 saniye de kayda eklenecek.","Recording 15 seconds after the marker."):L("Son dakikayı incele veya Ctrl + Shift + S ile bir yavaşlamayı kaydet.","Review the last minute or mark a slowdown with Ctrl + Shift + S.");
  }
  if(st.Saved && st.Saved!==updateStudio.seen){
    updateStudio.seen=st.Saved;activeCase=st.Saved;
    if(STATE.view==="incidents")renderIncidents(byId("workspaceContainer"));
  }
  if(byId("sessionBox"))showSession(p);
}
async function markNow(){
  if(byId("markNow").disabled)return;
  byId("markNow").disabled=true;
  try{
    const mark=await apiPost("/api/incidents/mark");
    STATE.studio={...STATE.studio,...mark,Failed:false};updateStudio();
    toast(L("Olay işaretlendi. Kayıt 15 saniye sonra tamamlanır.","Marked. The recording will finish in 15 seconds."));
  }catch(e){byId("markNow").disabled=false;toast(e.message)}
}
async function renderIncidents(c,id=activeCase){
  const seq=++caseSeq;
  c.innerHTML=`<p>${L("Kayıt okunuyor…","Loading…")}</p>`;
  try{
    const v=await apiGet("/api/incidents?id="+id);
    if(STATE.view!=="incidents"||seq!==caseSeq)return;
    activeCase=id;caseData=v;
    const d=v.Data,rows=d.Points,leaders=d.Leaders||[];
    const duration=rows.length?Math.round((rows.at(-1).At-rows[0].At)/1000):0;
    const changes=rows.filter(r=>r.Changes?.length);
    c.innerHTML=`<div class="row"><div class="inline"><select class="select" id="caseSelect" data-onchange="renderIncidents(byId('workspaceContainer'),Number(this.value))">${optionsFor(v.History,id)}</select>
      <button class="btn" data-onclick="renderIncidents(byId('workspaceContainer'))">${L("Yenile","Refresh")}</button></div>
      <button class="btn" data-onclick="previewReport()" ${rows.length?"":"disabled"}>${L("Destek raporu…","Support report…")}</button></div>
      <section class="card"><div class="row"><h2>${id?when(id):L("Son dakika görüntüsü","Last minute snapshot")}</h2>
      <small>${duration} s · ${rows.length} ${L("örnek","samples")} · ${d.Gaps} ${L("boşluk","gaps")} · ${d.Omitted} ${L("atlanmış satır","omitted rows")}</small></div>
      ${chartKey()}<div class="chart-box"><canvas id="caseChart"></canvas></div>
      <div class="inline"><b>${L("Zirveler","Peaks")}</b> CPU ${pct(d.CPU)} · RAM ${pct(d.RAM)} · ${L("Disk","Disk")} ${fmtBytes(d.Disk)}/s</div>
      <p>${rows.length?timeOf(rows[0].At)+" – "+timeOf(rows.at(-1).At):L("Henüz örnek yok.","No samples yet.")} · ${L("Kaydın kapsamı uygulamanın açık olduğu süreye bağlıdır.","Only recorded periods are available.")}${id?L(" Turuncu çizgi olay anını gösterir."," Orange marks the incident."):""}</p></section>
      <div class="caseGrid"><section class="card"><h2>${L("İncelenecek süreçler","Processes to inspect")}</h2>
      <div class="wrap"><table class="data-grid"><thead><tr><th data-st="width:34%">${L("Süreç","Process")}</th><th>CPU</th><th>RAM</th><th>I/O</th><th></th></tr></thead><tbody>
      ${leaders.map((p,i)=>`<tr><td title="${esc(p.Name)}">${esc(p.Name)} ${p.FG?" · FG":""}</td><td>${pct(p.CPU)}</td><td>${fmtBytes(p.RAM)}</td><td>${fmtBytes(p.IO)}/s</td><td><button class="textLink" data-onclick="openReplay(${i})">${L("Sına","Test")} →</button></td></tr>`).join("")}
      </tbody></table></div></section>
      <section class="card"><h2>${L("Değerlendirme","Assessment")}</h2><p>${assessment(d)}</p>
      <p>${L("Süreçlerin tepe değerleri farklı anlarda oluşabilir. Eşzamanlılık tek başına nedeni göstermez.","Peaks may occur at different times. Coincidence alone cannot establish a cause.")}</p>
      <h3>${L("Kural etkinliği","Rule activity")}</h3>${changes.length?changes.slice(-8).map(r=>`<small>${timeOf(r.At)} · ${esc(r.Changes.join(", "))}</small>`).join(""):`<p>${L("Kayıtta kural kararı yok.","No rule activity recorded.")}</p>`}</section></div>
      <p>${L("Yerel kayıt · En fazla 12 işaretli olay tutulur. Her örnekte en çok 1024 süreç yer alır. İşaretleme öncesi 60, sonrası 15 saniyeyi kapsar.","Local history · Up to 12 marked incidents, 1024 processes per sample. Capture window 60 seconds before and 15 seconds after marking.")}</p>`;
    timeline(byId("caseChart"),rows,id||-1);
  }catch(e){if(STATE.view==="incidents"&&seq===caseSeq){if(id){activeCase=0;return renderIncidents(c,0)}notice(c,e)}}
}
function assessment(d){
  if(d.Points.length<3)return L("Örnek sayısı yetersiz. Birkaç saniye sonra yenileyin.","Insufficient samples. Refresh after a few seconds.");
  if(d.RAM>=90)return L("Bellek kullanımı %90’a ulaştı. Bellek sütununu ve disk etkinliğini birlikte inceleyin.","Memory reached 90%. Check memory and disk activity together.");
  if(d.CPU>=85)return L("CPU %85’e ulaştı. Yükün sürdüğü aralığı ve ön plandaki uygulamayı karşılaştırın.","CPU reached 85%. Compare the interval with foreground activity.");
  return L("Toplam CPU ve bellek belirgin bir baskı göstermedi. Süreç I/O değerlerini karşılaştırın. Disk hızı tek başına gecikme ölçümü değildir.","No clear CPU or memory pressure. Compare process I/O. Throughput alone does not measure latency.");
}
// Strict allowlist. Only relative times, anonymous ranks and numeric counters leave the viewer.
function previewReport(){
  const d=caseData.Data,base=d.Points[0].At;
  const report={schema:"overtop.incident.v1",version:STATE.version,gaps:d.Gaps,omitted:d.Omitted,
    samples:d.Points.map(p=>({ms:p.At-base,cpu:p.CPU,ram:p.RAM,diskBps:p.Disk,decisions:p.Changes?.length||0})),
    candidates:(d.Leaders||[]).map((p,i)=>({rank:i+1,cpu:p.CPU,ramBytes:p.RAM,ioBps:p.IO,foreground:p.FG}))};
  const json=JSON.stringify(report,null,2);
  const buildHtml=head=>`<!doctype html><html lang="${esc(STATE.lang)}"><meta charset="utf-8"><title>OverTop · ${esc(STATE.version)}</title>
  ${head}
  <h1>OverTop · ${L("Olay özeti","Incident summary")}</h1><p>${assessment(d)}</p>
  <p>${report.samples.length} ${L("örnek","samples")} · ${report.gaps} ${L("boşluk","gaps")} · ${report.omitted} ${L("eksik satır","omitted rows")}</p>
  <h2>${L("Süreç zirveleri","Process peaks")}</h2><table><tr><th>#</th><th>CPU</th><th>RAM</th><th>I/O</th></tr>
  ${report.candidates.map(p=>`<tr><td>${p.rank}</td><td>${pct(p.cpu)}</td><td>${fmtBytes(p.ramBytes)}</td><td>${fmtBytes(p.ioBps)}/s</td></tr>`).join("")}</table>
  <h2>${L("Zaman çizelgesi","Timeline")}</h2><table><tr><th>+s</th><th>CPU</th><th>RAM</th><th>Disk</th></tr>
  ${report.samples.map(p=>`<tr><td>${(p.ms/1000).toFixed(1)}</td><td>${pct(p.cpu)}</td><td>${pct(p.ram)}</td><td>${fmtBytes(p.diskBps)}/s</td></tr>`).join("")}</table></html>`;
  // The saved copy must be self-contained (inline CSS); the in-page preview cannot use inline
  // <style> under our CSP, so it links the same stylesheet from this origin instead.
  const reportCss="body{font:16px/1.5 system-ui;max-width:900px;margin:5vh auto;color:#192f46;padding:20px}th,td{padding:8px;text-align:left;border-bottom:1px solid #dde4ee}table{width:100%;border-collapse:collapse}th{background:#e7f1f7}";
  const html=buildHtml(`<style>${reportCss}</style>`);
  const previewHtml=buildHtml(`<link rel="stylesheet" href="${location.origin}/report.css">`);
  const dialog=document.createElement("dialog");dialog.className="export";
  dialog.innerHTML=`<div class="row"><h2>${L("Destek raporu","Support report")}</h2><button class="btn">×</button></div>
    <p>${L("Adlar, yollar, PID ve mutlak zamanlar çıkarıldı. İndirmeden önce içeriği kontrol edin.","Names, paths, PIDs and wall-clock times are excluded. Review the content before saving.")}</p>
    <select class="select"><option>HTML</option><option>JSON</option></select><iframe sandbox title="Preview"></iframe><pre hidden></pre><button class="btn btn-primary">${L("Yerel kopya indir","Save local copy")}</button>`;
  document.body.append(dialog);
  dialog.onclose=()=>dialog.remove();
  dialog.querySelector("button").onclick=()=>dialog.close();
  const select=dialog.querySelector("select"),frame=dialog.querySelector("iframe"),pre=dialog.querySelector("pre");
  frame.srcdoc=previewHtml;pre.textContent=json;
  select.onchange=()=>{frame.hidden=select.value!=="HTML";pre.hidden=!frame.hidden};
  dialog.querySelector(".btn-primary").onclick=()=>{
    const a=document.createElement("a"),isJSON=select.value==="JSON";
    a.href=URL.createObjectURL(new Blob([isJSON?json:html],{type:isJSON?"application/json":"text/html;charset=utf-8"}));
    a.download="OverTop-incident."+select.value.toLowerCase();a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
  };
  dialog.showModal();
}


const kinds={
 meeting:["Toplantı","Meeting",5,3],game:["Oyun","Gaming",8,3],dev:["Geliştirme","Development",15,8],
 ai:["Yerel yapay zekâ","Local AI",18,10],video:["Video düzenleme","Video editing",12,5],battery:["Pil tasarrufu","Battery saver",3,6]
};
let targetName="",profileRows=[];
function openReplay(i){
  targetName=caseData.Data.Leaders[i].Name;
  switchView("profiles");
}
async function renderProfiles(c){
  c.innerHTML=`<p>${L("Profiller yükleniyor…","Loading profiles…")}</p>`;
  try{
    const [rows,v]=await Promise.all([apiGet("/api/process/index"),apiGet("/api/incidents")]);
    if(STATE.view!=="profiles")return;
    profileRows=rows;
    const names=[...new Set([targetName,...rows.map(p=>p.Name)].filter(Boolean))].sort((a,b)=>a.localeCompare(b));
    c.innerHTML=`<section class="card" id="sessionBox"></section>
    <section class="card"><div class="row"><h2>${L("Arka plan önceliği","Background priority")}</h2><small>${L("Ön plan ve korunan süreçler hariç","Excludes protected and foreground processes")}</small></div>
    <div class="choices">${Object.entries(kinds).map(([key,k])=>`<button class="btn" data-kind="${key}" data-onclick="chooseKind('${key}')">${L(k[0],k[1])}</button>`).join("")}</div>
    <p>${L("Düşük öncelik vermeyi düşündüğünüz arka plan sürecini seçin. Hazır profiller CPU eşiğini ve bekleme süresini değiştirir.","Choose a background process to deprioritize. Presets set CPU thresholds and hold times.")}</p>
    <div class="fields"><label>${L("Süreç adı","Process name")}<input class="input" id="profileName" list="pnames" autocomplete="off" value="${esc(targetName)}" placeholder="${L("Ad yazın","Type a name")}"><datalist id="pnames">${names.map(n=>`<option value="${esc(n)}"></option>`).join("")}</datalist></label>
    <label>${L("CPU eşiği","CPU threshold")} %<input id="threshold" class="input" type="number" min=".1" max="100" step=".1"></label>
    <label>${L("Süre (sn)","Hold (s)")}<input id="seconds" class="input" type="number" min="1" max="60"></label></div></section>
    <div class="twoPanels"><section class="card"><h2>${L("Geçmiş kaydı sına","Replay a recording")}</h2>
    <p>${L("Aynı adı taşıyan her süreç kendi başlangıç zamanıyla değerlendirilir. Sistem ayarları değişmez.","Each process lifetime is evaluated separately by name. No settings change.")}</p>
    <select id="profileCase" class="select">${optionsFor(v.History,activeCase)}</select>
    <button class="btn btn-primary" id="testRule" data-onclick="runProfile('replay')">${L("Kuralı sına","Test rule")}</button><div id="testResult" aria-live="polite"></div></section>
    <section class="card"><h2>${L("Süreli deneme","Timed trial")}</h2>
    <p>${L("Yalnızca seçili PID için geçerli. Eşik altına inince veya süre dolunca öncelik geri alınır. Uygulama ön plana gelirse deneme biter.","One PID only. Priority is restored below threshold or on timeout. Foreground ends the trial.")}</p>
    <div class="fields trial"><label>${L("Canlı süreç","Live process")}<select id="livePID" class="select"></select></label>
    <label>${L("Dakika","Minutes")}<input id="minutes" class="input" type="number" min="1" max="60" value="10"></label></div>
    <div class="inline"><button class="btn" id="watch" data-onclick="runProfile('watch')">${L("Yalnızca izle","Observe")}</button><button class="btn" id="apply" data-onclick="runProfile('apply')">${L("Önceliği düşür…","Lower priority…")}</button></div>
    <small>${L("Gerçek deneme Windows’ta, kurallar kapalı veya izleme modundayken normal öncelikli süreçler için kullanılabilir.","Live trials require Windows, normal priority and no active enforcement.")}</small></section></div>`;
    byId("profileName").oninput=fillTarget;
    for(const id of ["threshold","seconds","profileCase"])byId(id).oninput=()=>byId("testResult").replaceChildren();
    chooseKind("meeting");fillTarget();
    showSession(v.Status.Session);
  }catch(e){if(STATE.view==="profiles")notice(c,e)}
}
function chooseKind(key){
  const p=kinds[key];byId("threshold").value=p[2];byId("seconds").value=p[3];
  document.querySelectorAll("[data-kind]").forEach(b=>b.setAttribute("aria-pressed",b.dataset.kind===key));
  byId("testResult").replaceChildren();
}
function fillTarget(){
  targetName=byId("profileName").value.trim();
  byId("testResult").replaceChildren();
  const select=byId("livePID");
  select.innerHTML=profileRows.map((v,i)=>!v.Protected&&!v.FG&&v.Name.toLowerCase()===targetName.toLowerCase()?`<option value="${i}">PID ${v.PID} · ${pct(v.CPU)}</option>`:"").join("");
  if(!select.options.length)select.add(new Option(L("Uygun süreç yok","No eligible process"),""));
  showSession(STATE.studio?.Session);
}
function showSession(p){
  const lock=!!(p?.Active||p?.Pending);
  byId("watch").disabled=lock||!byId("livePID").value;
  byId("apply").disabled=byId("watch").disabled||STATE.system?.os!=="windows"||(STATE.governor?.governor_enabled&&!STATE.governor?.dry_run);
  const box=byId("sessionBox");
  box.hidden=!p?.Name;
  if(!p?.Name)return;
  const reasons={pending:L("Geri alma doğrulanamadı","Restore unverified"),failed:L("İşlem başarısız","Action failed"),expired:L("Süre doldu","Expired"),protected:L("Koruma nedeniyle durdu","Protection triggered"),conflict:L("Kural çakışması","Conflicting rules"),gone:L("Süreç kapandı","Process ended"),stopped:L("Durduruldu","Stopped")};
  const metric=v=>v?.Count?`CPU ${pct(v.CPU)} · RAM ${pct(v.RAM)} · ${L("Süreç","Target")} ${pct(v.Target)} · I/O ${fmtBytes(v.IO)}/s · n=${v.Count}`:"—";
  box.innerHTML=`<div class="row"><h2>${esc(p.Name)} · ${p.PID} · ${p.Live?L("Gerçek deneme","Live trial"):L("İzleme","Observation")}</h2>
  <span>${p.Active?timeOf(p.Until)+" · "+(p.Applied?L("Düşük öncelik","Lowered"):L("İzleniyor","Watching")):reasons[p.Result]||"—"} · ${p.Hits} ${L("tetikleme","triggers")}</span>
  ${lock?`<button class="btn" id="stopTrial" data-onclick="runProfile('stop')">${L("Durdur ve geri al","Stop and restore")}</button>`:""}</div>
  <div>${L("Önce","Before")} &nbsp; ${metric(p.Before)}</div><div>${L("Denemede","During trial")} &nbsp; ${metric(p.During)}</div>
  <small>${L("Örnek ortalamalarıdır. Farklı iş yükleri karşılaştırmayı etkileyebilir.","Sample means. Changes in workload can affect comparisons.")}</small>`;
}
async function runProfile(Action){
  const v=profileRows[byId("livePID").value],live=Action==="apply",replay=Action==="replay";
  const req={Kind:document.querySelector("[data-kind][aria-pressed=true]").dataset.kind,Action,Name:replay?targetName:v?.Name,Threshold:+byId("threshold").value,Seconds:+byId("seconds").value,Marked:+byId("profileCase").value,PID:v?.PID,Start:v?.Start,Minutes:+byId("minutes").value};
  if(Action!=="stop"&&!req.Name){toast(L("Önce bir süreç adı girin","Enter a process name"));return}
  if(live){
    if(!confirm(`${v.Name} · PID ${v.PID}\n${req.Threshold}% CPU · ${req.Seconds} s\n${L("Öncelik normalin altına indirilebilir. Arka plan işi uzayabilir. Süre (dk)","Priority may be lowered. Background work may slow down. Minutes")} · ${req.Minutes}`))return;
    req.Confirm=true;
  }
  try{
    const res=await apiPost("/api/profiles",Action==="stop"?{Action}:req);
    if(STATE.view!=="profiles")return;
    if(replay){
      byId("testResult").innerHTML=`<h3>${res.Hits} ${L("tetikleme","triggers")} · ${(res.ActiveMS/1000).toFixed(1)} s</h3>
      <p>${res.Samples} ${L("örnek","samples")} · ${res.Processes} ${L("süreç","processes")} · ${res.Excluded} ${L("korunan eşleşme","protected matches")} · ${res.Gaps} ${L("boşluk","gaps")} · ${res.Missing} ${L("eksik satır","omitted rows")}</p>
      <small>${!res.Matched?L("Kayıtta eşleşme yok.","No matching samples."):L("Süre yalnızca art arda etkin örnekleri kapsar. Performans kazancı tahmin edilmez.","Duration counts consecutive active samples. Gains are unknown.")}</small>`;
    }else{
      STATE.studio={...STATE.studio,Session:res.Session||res};showSession(STATE.studio.Session);
    }
  }catch(e){toast(e.message)}
}
async function renderWorkloads(c){
  c.innerHTML=`<p>${L("Yerel iş yükleri okunuyor…","Reading local workloads…")}</p>`;
  try{
    const data=await apiGet("/api/workloads");
    if(STATE.view!=="workloads")return;
    const list=keys=>{
      const rows=keys.flatMap(key=>(data.Host[key]||[]).map(p=>({...p,key})));
      return rows.length?`<div class="wrap"><table class="data-grid"><thead><tr><th data-st="width:42%">${L("Süreç","Process")}</th><th>PID</th><th>CPU</th><th>RAM</th></tr></thead><tbody>${rows.map(p=>`<tr><td>${esc(p.Name)}</td><td>${p.PID}</td><td>${pct(p.CPU)}</td><td>${fmtBytes(p.RAM)}</td></tr>`).join("")}</tbody></table></div>`:`<p>${L("Eşleşen süreç yok.","No matching processes.")}</p>`;
    };
    c.innerHTML=`<div class="row"><h2>${L("Yerel iş yükleri","Local workloads")} · ${timeOf(data.At)}</h2><button class="btn" data-onclick="switchView('workloads')">${L("Yenile","Refresh")}</button></div>
    <p>${L("Ana sistem, sanal makine ve konteyner ölçümleri örtüşebilir. Değerler toplanmaz. Bu görünüm yalnızca açıldığında veya yenilendiğinde veri alır.","Host, VM and container counters overlap and are not summed. Data refreshes on demand.")}</p>
    <div class="twoPanels"><section class="card"><h2>Docker · WSL</h2>${list(["WSL","VM","Docker"])}
      <p>${L("Çalışan dağıtımlar","Running distributions")} · ${esc(data.Distros?.join(", ")||"—")}</p>
      <small>${L("Vmmem tek başına belirli bir dağıtıma veya projeye atanamaz.","Vmmem cannot be assigned to a specific distribution or project from host data alone.")}</small></section>
    <section class="card"><h2>${L("Yerel yapay zekâ","Local AI")}</h2>${list(["AI"])}
      ${(data.GPUs||[]).map(g=>`<p>${esc(g.name)} · VRAM ${g.vram_total_bytes?fmtBytes(g.vram_total_bytes):"—"}</p>`).join("")}
      <small>${L("Çalışma ortamları süreç adına göre eşleşir. GPU kapasitesi model başına kullanım göstermez.","Runtime matches are name-based. Adapter capacity does not measure a model’s usage.")}</small></section></div>
    <section class="card"><div class="row"><h2>Docker Compose</h2><button class="textLink" data-onclick="switchView('containers')">${L("Konteynerler","Containers")} →</button></div>
      ${data.Docker?(data.Projects||[]).map(g=>`<details class="project"><summary>${esc(g.project)} · ${g.running_count}/${g.total_count} · CPU ${pct(g.total_cpu_percent)} · ${fmtBytes(g.total_mem_bytes)}</summary>
      ${g.containers.map(p=>`<p>${esc(p.compose_service||p.name)} · ${esc(p.state)} · ${pct(p.cpu_percent)} · ${fmtBytes(p.mem_used_bytes)}</p>`).join("")}</details>`).join("")||L("Proje yok.","No projects."):L("Docker bağlantısı yok. Ana sistem verileri kullanılabilir.","Docker unavailable. Host data remains available.")}
    <small>${L("Docker CPU oranı birden fazla çekirdek için %100’ü aşabilir.","Docker CPU may exceed 100% across cores.")}</small></section>`;
  }catch(e){if(STATE.view==="workloads")notice(c,e)}
}

