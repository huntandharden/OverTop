// The guide is bundled with the UI. Looking up a topic never invokes a system action.
for(const [lang,[help,about]] of Object.entries({
  tr:["Yardım","Hakkında"],en:["Help","About"],de:["Hilfe","Über"],fr:["Aide","À propos"],es:["Ayuda","Acerca de"]
})) Object.assign(dictionaries[lang],{help,about});

function guideContext(){
  if(byId("cmdModal").classList.contains("open"))return "shortcuts";
  if(byId("handleModal").classList.contains("open"))return "find";
  if(document.querySelector("dialog.export[open]"))return "report";
  if(byId("more").open)return "more";
  if(STATE.view==="inspector"&&byId("pmTabs"))return "ix-"+STATE.modalTab;
  if(STATE.view==="settings"&&document.activeElement?.id.startsWith("setAi"))return "provider";
  return STATE.view;
}

function guideKey(value){
  return value.toLocaleLowerCase("tr").replace(/ı/g,"i").normalize("NFD").replace(/[\u0300-\u036f]/g,"")
    .replace(/[^a-z0-9]+/g," ").trim();
}

function openGuide(target=guideContext()){
  const labels=dictionaries[STATE.lang]||dictionaries.en;
  const text=STATE.lang==="tr"?"tr":"en";
  const existing=byId("guide");
  if(existing?.open){existing.querySelector("[data-guide=help]").click();return}
  existing?.remove();
  byId("more").open=false;
  const dialog=document.createElement("dialog");
  dialog.id="guide";
  dialog.setAttribute("aria-label",labels.help+" · "+labels.about);
  dialog.innerHTML=`<header><img src="/logo.svg" width="32" height="32" alt=""><strong>Over<span>Top</span></strong>
    <nav><button data-guide="help">${labels.help}</button><button data-guide="about">${labels.about}</button></nav>
    <button class="guideClose" aria-label="${L("Kapat","Close")}" title="Esc">×</button></header>
    <section id="guidePage"></section>`;
  dialog.querySelector(".guideClose").onclick=()=>dialog.close();
  dialog.onclose=()=>dialog.remove();
  document.body.append(dialog);
  dialog.showModal();
  const page=byId("guidePage");
  let observer;
  dialog.addEventListener("close",()=>observer?.disconnect(),{once:true});
  function display(mode){
    observer?.disconnect();
    for(const button of dialog.querySelectorAll("[data-guide]")){
      button.setAttribute("aria-pressed",String(button.dataset.guide===mode));
    }
    if(mode==="about"){
      const {os,arch}=STATE.system||{};
      const platform=({windows:"Windows",darwin:"macOS"})[os]||os;
      const mode=STATE.env?.mode;
      const facts=[
        [L("Sürüm","Version"),STATE.version],
        [L("Platform","Platform"),[platform,arch==="amd64"?"x64":arch].filter(Boolean).join(" · ")],
        [L("Çalışma modu","Mode"),mode==="portable"?L("Taşınabilir","Portable"):mode],
        [L("Arayüz dili","Interface"),STATE.lang?.toUpperCase()]
      ];
      page.innerHTML=`<article class="guideAbout"><img src="/logo.svg" alt="" width="88" height="88">
        <h2>Over<span>Top</span></h2>
        <p>${L("Sistem kaynaklarını izleyin, yavaşlamaları inceleyin ve uygulama kurallarını yönetin.","Monitor system resources, investigate slowdowns and manage application rules.")}</p>
        <dl>${facts.map(([name,value])=>`<div><dt>${name}</dt><dd>${esc(value||"—")}</dd></div>`).join("")}</dl>
        <p>${L("Ayarlar ve olay geçmişi bu cihazda saklanır. Yapay zekâ istekleri seçtiğiniz sağlayıcıya gider.","Settings and incident history are stored on this device. AI requests go to your selected provider.")}</p>
        <button class="btn btn-primary">${L("Kullanım kılavuzu","User guide")} →</button></article>`;
      page.querySelector("button").onclick=()=>display("help");
      page.querySelector("button").focus();
      return;
    }
    const map={actions:"processes",report:"incidents",trial:"profiles",budget:"governor",probe:"toolkit",provider:"settings"};
    const groups=[L("Tüm konular","All topics"),L("Başlarken","Getting started"),labels.sec_core,labels.sec_gov,labels.nav_inspector,labels.tools,labels.nav_settings];
    const topics=guideTopics.filter(entry=>!STATE.linux||(
      !["governor","budget","actions","network","services","startup","toolkit","probe","security","find"].includes(entry.id)
      &&(!entry.id.startsWith("ix-")||["ix-general","ix-threads"].includes(entry.id))
    )).map(entry=>{
      const child=entry.id.startsWith("ix-");
      const view=child?"inspector":map[entry.id]||entry.id;
      const menu=document.querySelector(`#sidebarNav [data-view="${view}"]`);
      const name=menu?.querySelector(".nav-label").textContent;
      const group=view==="inspector"?4:menu?.closest("#advanced")?5:view==="settings"?6:
        ["profiles","governor"].includes(view)?3:menu?2:1;
      const tab=child?tabNames[entry.id.slice(3)]:null;
      const path=[groups[group],name!==groups[group]?name:"",tab?L(...tab):""].filter(Boolean).join("  ›  ");
      const [title,question,a,b,note]=entry[text];
      const heading=guideKey(title);
      const alias=guideKey(entry.tags);
      const key=guideKey([title,entry.tags,entry.en[0],entry.tr[0],name,tab?.join(" ")].join(" "));
      const body=guideKey([question,a,b,note,path].join(" "));
      return {id:entry.id,title,question,a,b,note,path,group,key,body,heading,alias};
    });
    page.innerHTML=`<div class="guideTools">
      <input class="input" id="guideSearch" type="search" autocomplete="off" aria-label="${labels.help}" placeholder="${L("Menü, kısayol veya sorun ara…","Search menus, shortcuts or problems…")}">
      <select class="select" aria-label="${L("Bölüm","Category")}">${groups.map((v,i)=>`<option value="${i}">${esc(v)}</option>`).join("")}</select>
    </div><div class="guideSplit"><aside><div id="guideResults"></div>
      <footer><button class="btn" aria-label="${L("Önceki","Previous")}">‹</button><span aria-live="polite"></span><button class="btn" aria-label="${L("Sonraki","Next")}">›</button></footer>
    </aside><article id="guideArticle" tabindex="0"></article></div>`;
    const input=byId("guideSearch"),category=page.querySelector("select"),list=byId("guideResults"),article=byId("guideArticle");
    const [prev,next]=page.querySelectorAll("footer button");
    let filtered=topics,index=Math.max(0,topics.findIndex(t=>t.id===target));
    function draw(){
      const count=filtered.length, perPage=Math.max(1,Math.floor(list.clientHeight/43));
      const from=Math.floor(index/perPage)*perPage,end=Math.min(count,from+perPage);
      prev.disabled=from===0;
      next.disabled=end===count;
      page.querySelector("footer span").textContent=count?`${from+1}–${end} / ${count}`:"0";
      list.innerHTML=filtered.slice(from,end).map((item,i)=>`<button data-topic="${item.id}" aria-current="${i+from===index}" title="${esc(item.title)}">${esc(item.title)}</button>`).join("");
      const topic=filtered[index];
      if(!topic){
        article.innerHTML=`<h2>${L("Konu bulunamadı","No topic found")}</h2><p>${L("Daha kısa bir ifade deneyin veya bölüm seçimini kaldırın.","Try a shorter phrase or clear the category filter.")}</p><button class="btn">${L("Tümünü göster","Show all")}</button>`;
        article.querySelector("button").onclick=()=>{input.value="";category.value="0";filter();input.focus()};
      }else{
        article.innerHTML=`<small>${esc(topic.path)}${STATE.linux?L(" · Linux’ta süreç denetimi ve bazı araçlar kullanılamaz."," · Process control and some tools are unavailable on Linux."):""}</small><h2>${esc(topic.title)}</h2>
          <h3>${esc(topic.question)}</h3>
          <ol><li>${esc(topic.a)}</li><li>${esc(topic.b)}</li></ol>
          <p>${esc(topic.note)}</p>`;
      }
      article.scrollTop=0;
      prev.onclick=()=>select(from-perPage);
      next.onclick=()=>select(end);
    }
    function select(i){
      if(i<0||i>=filtered.length)return;
      const focusList=list.contains(document.activeElement);
      index=i;draw();
      if(focusList)list.querySelector("[aria-current=true]")?.focus();
    }
    function filter(){
      const query=guideKey(input.value);
      const terms=query.split(" ").filter(Boolean);
      filtered=topics.filter(t=>(!+category.value||t.group===+category.value)&&terms.every(w=>t.key.includes(w)||t.body.includes(w)));
      const score=t=>100*Number(t.heading===query)+15*Number(t.alias.startsWith(query))+
        terms.reduce((n,w)=>n+Number(t.key.includes(w))+2*Number(t.heading.includes(w)),0);
      if(terms.length)filtered.sort((a,b)=>score(b)-score(a));
      index=0;draw();
    }
    list.onclick=e=>{if(e.target.dataset.topic)select(filtered.findIndex(t=>t.id===e.target.dataset.topic))};
    input.oninput=category.onchange=filter;
    input.onkeydown=list.onkeydown=e=>{
      if(e.key==="ArrowDown"||e.key==="ArrowUp"){e.preventDefault();select(index+(e.key==="ArrowDown"?1:-1))}
      if(e.key==="Enter"&&e.target===input){e.preventDefault();article.focus()}
    };
    input.addEventListener("keydown",e=>{
      if(e.key==="Escape"&&input.value){e.preventDefault();input.value="";filter()}
    });
    observer=new ResizeObserver(draw);
    observer.observe(list);
    draw();input.focus();
  }
  for(const btn of dialog.querySelectorAll("[data-guide]"))btn.onclick=()=>display(btn.dataset.guide);
  display(target==="about"?"about":"help");
}
