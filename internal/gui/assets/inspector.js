// Full-page process inspector. Each navigation invalidates outstanding reads.
const inspector = {origin:"processes", revision:0, resize:null};
for (const [lang,label] of Object.entries({tr:"Derin İnceleme",en:"Deep inspection",de:"Detailanalyse",fr:"Inspection",es:"Inspección"})) {
  dictionaries[lang].nav_inspector = label;
}

const sections = [
  ["general","Genel ve imza","Overview","M12 3 4 6v6q0 6 8 9 8-3 8-9V6z M8 12l3 3 5-6"],
  ["threads","İş parçacıkları","Threads","M6 3v13m12-13v4q0 5-6 5H6 M3 17h6v5H3z M15 3h6v5h-6z"],
  ["modules","Modüller","Modules","M3 7l9-5 9 5-9 5z M3 12l9 5 9-5 M3 17l9 5 9-5"],
  ["handles","Açık dosyalar","Handles","M3 6h6l2 2h10v12H3z M3 11h18"],
  ["memory","Bellek haritası","Memory map","M2 6h20v12H2z M6 10v4m4-4v4m4-4v4m4-4v4M6 18v3m6-3v3m6-3v3"],
  ["strings","Bellek dizgileri","Strings","M4 7V4h16v3M12 4v16m-4 0h8"],
  ["hex","Hex okuyucu","Hex viewer","M7 7l-5 5 5 5m10-10 5 5-5 5M14 4l-4 16"],
  ["env","Ortam değişkenleri","Environment","M3 6h4m4 0h10M3 17h11m4 0h3M7 3h4v6H7z M14 14h4v6h-4z"],
  ["token","Yetkiler","Privileges","M4 10h16v11H4zM7 10V7a5 5 0 0 1 10 0v3m-5 4v3"],
  ["ai","Ağ ve yapay zekâ","Network & AI","M2 12a10 10 0 1 0 20 0 10 10 0 1 0-20 0M2 12h20M12 2q-8 10 0 20 8-10 0-20"]
];
const ixIcon = d=>`<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${d}"/></svg>`;
const tabNames={
  general:["Genel","Overview"],threads:["İş parçacıkları","Threads"],modules:["Modüller","Modules"],
  handles:["Dosyalar","Handles"],memory:["Bellek","Memory"],strings:["Dizgiler","Strings"],
  hex:["Hex","Hex"],env:["Ortam","Environment"],token:["Yetkiler","Privileges"],ai:["Ağ ve YZ","Network & AI"]
};
const ixBack = ()=>`<button class="btn ixIcon" data-onclick="closeProcModal()" title="${L("Geri","Back")} (Esc)" aria-label="${L("Geri","Back")}">${ixIcon("M20 12H4m7-7-7 7 7 7")}</button>`;
const ixRefresh = ()=>`<button class="btn ixIcon" data-onclick="refreshInspector()" title="${L("Yenile","Refresh")}" aria-label="${L("Yenile","Refresh")}">${ixIcon("M21 4v6h-6M3 20v-6h6M4 9a8 8 0 0 1 15-2l2 3M3 14l2 3a8 8 0 0 0 15-2")}</button>`;
function clearInspection(){
  inspector.revision++;
  inspector.resize?.disconnect();
  inspector.resize=null;
}
function leaveInspector(){
  clearInspection();
  Object.assign(STATE,{modalPID:0,modalForensics:null,modalStrings:[],modalPorts:[],modalHex:null,modalAI:"",modalTab:"general"});
}
function openProcModal(pid){openProcModalTab(pid,"general")}
function openProcModalTab(pid,tab){
  if (pid>0) switchView("inspector",{pid,tab});
}
function closeProcModal(){
  if(STATE.view!=="inspector")return;
  if(byId("ixActions")?.open){byId("ixActions").open=false;return}
  if(byId("ixFull")?.open){byId("ixFull").close();return}
  switchView(inspector.origin);
}
function refreshInspector(){
  switchView("inspector",{pid:STATE.modalPID,tab:STATE.modalTab});
}
function pickAnother(){
  switchView("inspector",{pid:0});
}
async function renderInspector(c,selection){
  const pid=selection?.pid??STATE.modalPID,tab=selection?.tab||STATE.modalTab;
  leaveInspector();
  const ticket=inspector.revision;
  STATE.modalPID=pid;
  c.classList.add("ixWorkspace");
  c.innerHTML=`<header class="ixHead">${ixBack()}<div class="ixName"><h2>${pid?"PID "+pid:L("Süreç seç","Select a process")}</h2>
    <small>${pid?L("İnceleme hazırlanıyor…","Loading…"):L("Ad veya PID ile arayın. İncelemek için bir satır seçin.","Search by name or PID and select a process.")}</small></div>
    ${pid?`<button class="btn" data-onclick="pickAnother()">${L("Süreç değiştir","Change process")}</button>`:""}${ixRefresh()}</header>
    <div class="ixMessage" role="status">${L("Yükleniyor…","Loading…")}</div>`;
  try{
    if(!pid){
      const index=await apiGet("/api/process/index");
      if(ticket!==inspector.revision)return;
      c.querySelector(".ixMessage").remove();
      c.insertAdjacentHTML("beforeend",`<section class="ixPanel ixPicker"><div class="ixTitle"><h2>${L("Çalışan süreçler","Running processes")}</h2></div>
        <div class="table-wrap"><table class="data-grid"><thead><tr><th>${L("Süreç adı","Name")}</th><th>PID</th><th>CPU</th><th>RAM</th><th></th></tr></thead>
        <tbody>${index.filter(p=>p.PID>0).map(p=>`<tr data-pid="${p.PID}"><td><strong>${esc(p.Name)}</strong></td><td>${p.PID}</td><td>${pct(p.CPU)}</td><td>${fmtBytes(p.RAM)}</td><td><button class="textLink">${L("İncele","Inspect")} →</button></td></tr>`).join("")}</tbody></table></div></section>`);
      const wrap=c.querySelector(".table-wrap");
      wrap.onclick=e=>{const row=e.target.closest("tr[data-pid]");if(row)openProcModal(+row.dataset.pid)};
      pageInspection(wrap,true);
      byId("ixQuery").focus();
      return;
    }
    const data=await apiGet("/api/process/forensics?pid="+pid);
    if(ticket!==inspector.revision)return;
    const pf=data.forensics;
    if(!pf||pf.pid!==pid)throw Error(L("Süreç bilgisi alınamadı.","Process unavailable."));
    STATE.modalForensics=pf;
    STATE.modalPorts=data.ports||[];
    const actions=[["eco_on","EcoQoS"],["cpu_cap",L("CPU sınırı %25","CPU cap 25%")],["trim",L("Belleği daralt","Trim memory")],["suspend",L("Askıya al","Suspend")],["resume",L("Devam ettir","Resume")],["kill",L("Sonlandır","End process")]];
    c.innerHTML=`<header class="ixHead">${ixBack()}
      <div class="ixName"><h2>${esc(pf.name||"—")}</h2><small>PID ${pid} &nbsp; · &nbsp; ${esc(pf.architecture||"—")} &nbsp; · &nbsp; ${L("Anlık görüntü","Snapshot")} ${timeOf(Date.now())}</small></div>
      <button class="btn" data-onclick="pickAnother()">${L("Süreç değiştir","Change process")}</button>${ixRefresh()}
      <details id="ixActions"><summary class="btn">${L("İşlemler","Actions")} ˅</summary>
        <div>${actions.map(([key,label])=>`<button data-action="${key}">${label}</button>`).join("")}</div>
      </details></header>
      <div class="ixGrid"><div class="ixRail" role="tablist" aria-orientation="horizontal" aria-label="${L("İnceleme bölümleri","Sections")}" id="pmTabs">
        ${(STATE.linux?sections.slice(0,2):sections).map(([key,tr,en,icon])=>`<button id="ix-${key}" role="tab" aria-controls="pmBody" data-pmtab="${key}" aria-label="${L(tr,en)}" title="${L(tr,en)}">${ixIcon(icon)}<span>${L(...tabNames[key])}</span></button>`).join("")}
      </div>
      <section class="ixPanel"><div class="ixTitle"><h2 id="ixHeading"></h2></div>
        <div id="pmBody" role="tabpanel" tabindex="0"></div></section></div>
      <dialog id="ixFull"><div class="row"><h2></h2><button class="btn" data-onclick="byId('ixFull').close()">${L("Kapat","Close")}</button></div><pre></pre></dialog>`;
    const menu=byId("ixActions");
    menu.onfocusout=e=>{if(e.relatedTarget&&!menu.contains(e.relatedTarget))menu.open=false};
    menu.onclick=e=>{
      const action=e.target.dataset.action;
      if(action){menu.open=false;modalProcAction(action,action==="cpu_cap"?25:0)}
    };
    const tabs=[...byId("pmTabs").children];
    tabs.forEach((button,i)=>{
      button.onclick=()=>{menu.open=false;showSection(button.dataset.pmtab)};
      button.onkeydown=e=>{
        const target={ArrowUp:i-1,ArrowLeft:i-1,ArrowDown:i+1,ArrowRight:i+1,Home:0,End:tabs.length-1}[e.key];
        if(target===undefined)return;
        e.preventDefault();
        const next=tabs[(target+tabs.length)%tabs.length];next.focus();next.click();
      };
    });
    showSection(byId("ix-"+tab)?tab:"general");
  }catch(e){
    if(ticket!==inspector.revision)return;
    c.innerHTML=`<header class="ixHead">${ixBack()}<h2>${pid?"PID "+pid:L("Süreçler","Processes")}</h2>${ixRefresh()}</header>
      <section class="ixMessage"><h2>${L("Bilgiler alınamadı","Data unavailable")}</h2><p>${esc(e.message)}</p>
      <button class="btn" data-onclick="pickAnother()">${L("Süreç listesi","Process list")}</button></section>`;
  }
}
function showSection(tab,waiting=false){
  clearInspection();
  const active=byId("ix-"+tab);
  if(!active)return;
  STATE.modalTab=tab;
  for(const b of byId("pmTabs").children){
    b.setAttribute("aria-selected",b===active?"true":"false");
    b.tabIndex=b===active?0:-1;
  }
  const body=byId("pmBody");
  body.setAttribute("aria-labelledby",active.id);
  body.dataset.section=tab;
  body.scrollTop=0;
  const heading=byId("ixHeading"),title=heading.parentElement;
  title.replaceChildren(heading);
  heading.textContent=active.title;
  const chains=STATE.modalForensics.inspection?.wait_chains||[];
  if(tab==="threads"&&chains.length){
    const toggle=document.createElement("button");
    toggle.className="btn ixWait";
    toggle.setAttribute("aria-pressed",String(waiting));
    toggle.textContent=L("Bekleme zincirleri","Wait chains")+" · "+chains.length;
    toggle.onclick=()=>{showSection("threads",!waiting);title.querySelector(".ixWait").focus()};
    title.append(toggle);
  }
  renderInspectorContent(waiting);
  const table=body.querySelector(".table-wrap");
  if(table)pageInspection(table,false);
}
function showFull(title,text){
  const dialog=byId("ixFull");
  dialog.querySelector("h2").textContent=title;
  dialog.querySelector("pre").textContent=text;
  dialog.showModal();
}
function renderIdentity(box,pf,ins){
  const sig=pf.signature||{},token=pf.token||{};
  const status={verified:L("İmza doğrulandı","Verified signature"),unsigned:L("İmzasız","Unsigned"),untrusted:L("Güvenilmeyen imza","Untrusted signature")}[sig.status]||L("İmza bilgisi yok","Signature unavailable");
  const entries=[
    [L("Dosya yolu","File path"),pf.exe_path],
    [L("Komut satırı","Command line"),pf.command_line],
    [L("Çalışma dizini","Working directory"),pf.current_dir],
    [L("Mimari ve boyut","Architecture & size"),[pf.architecture,pf.subsystem,pf.file_size_bytes?fmtBytes(pf.file_size_bytes):""].filter(Boolean).join(" · ")],
    ["SHA-256",pf.sha256],
    [L("Kullanıcı","User"),[token.user,token.sid_or_uid].filter(Boolean).join(" · ")],
    [L("Bütünlük","Integrity"),[token.integrity_level,token.is_elevated===true?L("Yükseltilmiş","Elevated"):token.is_elevated===false?L("Standart","Standard"):""].filter(Boolean).join(" · ")],
    [L("Korumalar","Mitigations"),(token.mitigations||[]).join(" · ")],
    [L("Özel RWX bölgeleri","Private RWX regions"),pf.rwx_region_count??"—"]
  ];
  if(STATE.linux){
    entries.splice(4);
    entries.splice(1,1,["PID",pf.pid],["PPID",pf.ppid]);
    entries.push([L("İş parçacıkları","Threads"),ins.threads?.length]);
  }
  const issuer=[sig.subject,sig.issuer].filter(Boolean).join(" · ");
  box.innerHTML=`<div class="ixSignature ${sig.status==="verified"?"verified":""}">
    ${ixIcon(sections[0][3])}<strong>${esc(status)}</strong><span title="${esc(issuer)}">${esc(issuer)}</span>
    </div><dl class="ixFacts">${entries.map(([label,value])=>`<div><dt>${label}</dt><dd><span>${esc(value==null||value===""?"—":value)}</span></dd></div>`).join("")}</dl>
    ${ins.inspect_note?`<p>${esc(ins.inspect_note)}</p>`:""}`;
  const lines=box.querySelectorAll("dd span,.ixSignature span");
  function fitIdentity(){
    if(!box.isConnected)return;
    for(const line of lines)line.nextElementSibling?.remove();
    const clipped=[...lines].filter(line=>line.scrollWidth>line.clientWidth);
    for(const line of clipped){
      const expand=document.createElement("button");
      const label=line.closest(".ixSignature")?status:line.closest("div").querySelector("dt").textContent;
      expand.className="textLink";expand.textContent="…";
      expand.title=L("Tümünü göster","Show full value");
      expand.setAttribute("aria-label",label+" · "+expand.title);
      expand.onclick=()=>showFull(label,line.textContent);
      line.after(expand);
    }
  }
  for(const line of lines)line.title=line.textContent;
  inspector.resize=new ResizeObserver(fitIdentity);
  inspector.resize.observe(box);
}

// Paginate only the current section. The process identity and navigation stay in view.
function pageInspection(wrap,picker){
  const tbody=wrap.querySelector("tbody"), all=Array.from(tbody.rows);
  const host=wrap.closest(".ixPanel"),header=host.querySelector(".ixTitle");
  const footer=document.createElement("div");
  footer.className="ixPager";
  footer.innerHTML=`<span aria-live="polite"></span><button class="btn">‹ &nbsp;${L("Önceki","Previous")}</button><button class="btn">${L("Sonraki","Next")}&nbsp; ›</button>`;
  wrap.after(footer);
  const [prev,next]=footer.querySelectorAll("button");
  let matches=all,offset=0,size=1;
  const filter=document.createElement("input");
  filter.type="search";filter.id="ixQuery";filter.className="input";
  filter.placeholder=picker?L("Süreç veya PID ara","Search name or PID"):L("Tabloda ara","Filter rows");
  filter.setAttribute("aria-label",filter.placeholder);
  if(picker||all.length>0)header.append(filter);
  if(!picker)for(const row of all){
    for(const cell of row.cells){
      if(cell.querySelector("button")||!cell.textContent.trim())continue;
      cell.title=cell.textContent;
    }
  }
  if(!picker)tbody.addEventListener("dblclick",e=>{
    const cell=e.target.closest("td");
    if(cell?.title)showFull(wrap.querySelector("thead tr").cells[cell.cellIndex].textContent,cell.title);
  });
  function draw(){
    const visible=matches.slice(offset,offset+size);
    tbody.replaceChildren(...visible);
    if(!visible.length){
      const cell=tbody.insertRow().insertCell();
      cell.colSpan=wrap.querySelector("thead tr").cells.length;
      cell.className="ixEmpty";
      cell.textContent=filter.value?L("Eşleşme yok.","No matches."):tbody.id==="strBody"?L("Henüz tarama yapılmadı veya sonuç bulunamadı.","No scan results yet."):L("Bu bölümde gösterilecek kayıt yok.","No records in this section.");
    }
    footer.firstChild.textContent=matches.length?`${offset+1}–${offset+visible.length} / ${matches.length}`:"0";
    prev.disabled=!offset;next.disabled=offset+size>=matches.length;
    footer.hidden=!matches.length;
  }
  prev.onclick=()=>{offset=Math.max(0,offset-size);draw()};
  next.onclick=()=>{if(offset+size<matches.length){offset+=size;draw()}};
  filter.oninput=()=>{
    const q=filter.value.trim().toLowerCase();
    matches=q?all.filter(row=>[...row.cells].some(td=>td.textContent.toLowerCase().includes(q))):all;
    offset=0;draw();
  };
  filter.onkeydown=e=>{
    if(e.key==="Enter"&&picker)matches[offset]?.click();
    if(e.key==="Escape"&&filter.value){e.stopPropagation();filter.value="";filter.oninput()}
  };
  const fit=()=>{
    if(!wrap.isConnected)return;
    const available=wrap.clientHeight-wrap.querySelector("thead").getBoundingClientRect().height-2;
    const rowHeight=parseFloat(getComputedStyle(wrap).getPropertyValue("--ix-row"));
    // Allow for fractional device pixels at Windows display scaling levels.
    size=Math.max(1,Math.floor(available/(rowHeight+0.5)));
    offset=Math.floor(offset/size)*size;
    draw();
    const rendered=wrap.querySelector("table");
    if(size>1&&rendered.offsetHeight>wrap.clientHeight&&matches.length){
      const measured=(rendered.getBoundingClientRect().height-rendered.tHead.getBoundingClientRect().height)/tbody.rows.length;
      size=Math.max(1,Math.floor(available/measured));
      offset=Math.floor(offset/size)*size;
      draw();
    }
  };
  fit();
  inspector.resize=new ResizeObserver(fit);
  inspector.resize.observe(wrap);
}

