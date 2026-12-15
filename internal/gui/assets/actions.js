// Delegated UI actions. The UI used to put JavaScript into inline onclick="..." attributes,
// which forces CSP script-src 'unsafe-inline'. Markup now carries the same text in
// data-onclick / data-ondblclick / data-oncontextmenu / data-onchange, and this file runs it
// through a tiny interpreter that can only (a) call an allow-listed function, (b) assign to
// STATE.<prop>, (c) call a few DOM methods. There is no eval and no Function constructor.
(function () {
  "use strict";
  const CALLS = new Set(["toggleProcGpu","addAppBudgetUI","addKillListUI","addProcmonRule","applyGovPreset","changeRules","chooseKind","closeCmdModal","closeHandleModal","closeHandleUI","closeProcModal","ctrlSvc","ctxAction","clearProcmonEvents","execDiskCleanUI","exportProcmonJSON","explainModalProcessAI","filterProcmonByProcess","flushDnsUI","freePortAction","inspectPeakSpike","inspectSelectedOrPrompt","jumpToHex","loadContainerLog","loadHexUI","loadPortsData","loadServicesData","markNow","openGuide","openProcModal","openProcModalTab","openReplay","pickAnother","previewReport","probePingUI","quarantinePID","quickSelectedAction","refreshInspector","removeAppBudgetUI","removeKillListUI","removeProcmonRule","renderContainersShell","renderDetections","collectTriageUI","renderForensics","forSetTab","forSnapSave","forDumpRun","forTriVerify","forSnapDiff","forScanRun","forRepRun","forExportRun","startNativeCaptureUI","stopNativeCaptureUI","renderIncidents","renderStartupShell","drawServicesRows","runAISystemAdvisorUI","runGlobalHandleSearch","runProfile","runRiskScanUI","saveAISettingsUI","scanStringsUI","selectPID","setProcMode","setProcSort","showProcContextMenu","switchView","threadAct","toggleKeepAwakeUI","toggleStartupIdx","togglePmCat","togglePmSummary","togglePrivUI","toggleProcmonCapture","Number","byId"]);
  const METHODS = new Set(["toggle", "close", "stopPropagation", "preventDefault"]);
  const BLOCKED = new Set(["constructor", "__proto__", "prototype"]);

  function tokenize(src) {
    const t = []; let i = 0;
    while (i < src.length) {
      const c = src[i];
      if (/\s/.test(c)) { i++; continue; }
      if (/[0-9]/.test(c)) { const m = /^[0-9]+(\.[0-9]+)?/.exec(src.slice(i)); t.push({ k: "num", v: Number(m[0]) }); i += m[0].length; continue; }
      if (/[A-Za-z_$]/.test(c)) { const m = /^[A-Za-z_$][A-Za-z0-9_$]*/.exec(src.slice(i)); t.push({ k: "id", v: m[0] }); i += m[0].length; continue; }
      if (c === '"' || c === "'") {
        let j = i + 1, s = "";
        while (j < src.length && src[j] !== c) {
          if (src[j] === "\\") {
            const n = src[j + 1];
            if (n === "u") { s += String.fromCharCode(parseInt(src.slice(j + 2, j + 6), 16)); j += 6; continue; }
            s += ({ n: "\n", t: "\t", r: "\r" })[n] || n; j += 2; continue;
          }
          s += src[j++];
        }
        if (j >= src.length) throw new Error("unterminated string");
        t.push({ k: "str", v: s }); i = j + 1; continue;
      }
      const p3 = src.slice(i, i + 3), p2 = src.slice(i, i + 2);
      if (p3 === "===" || p3 === "!==") { t.push({ k: "p", v: p3 }); i += 3; continue; }
      if (["&&", "||", ">=", "<=", "==", "!="].includes(p2)) { t.push({ k: "p", v: p2 }); i += 2; continue; }
      if ("().,;=!<>".includes(c)) { t.push({ k: "p", v: c }); i++; continue; }
      throw new Error("unexpected " + c);
    }
    return t;
  }

  const OPS = {
    ">": (a, b) => a > b, "<": (a, b) => a < b, ">=": (a, b) => a >= b, "<=": (a, b) => a <= b,
    "===": (a, b) => a === b, "!==": (a, b) => a !== b, "==": (a, b) => a == b, "!=": (a, b) => a != b,
  };

  // A node is {ev(ctx)->value, path?: [ident, .member...]} so calls and assignments can
  // check what they are applied to.
  function compile(src) {
    const t = tokenize(src); let i = 0;
    const isP = v => t[i] && t[i].k === "p" && t[i].v === v;
    const eat = v => { if (!isP(v)) throw new Error("expected " + v); i++; };

    function program() {
      const out = [];
      while (i < t.length) { out.push(stmt()); if (isP(";")) i++; else break; }
      if (i < t.length) throw new Error("trailing input");
      return out;
    }
    function stmt() {
      if (t[i] && t[i].k === "id" && t[i].v === "if") {
        i++; eat("("); const cond = expr(); eat(")"); const body = stmt();
        return ctx => { if (cond.ev(ctx)) body(ctx); };
      }
      const lhs = expr();
      if (isP("=")) {
        i++; const rhs = expr();
        const p = lhs.path;
        if (!p || p[0] !== "STATE" || p.length < 2) throw new Error("assignment only to STATE.<prop>");
        const props = p.slice(1, -1), last = p[p.length - 1];
        return ctx => { let o = STATE; for (const k of props) o = o[k]; o[last] = rhs.ev(ctx); };
      }
      if (!lhs.call) throw new Error("statement must be a call or assignment");
      return ctx => lhs.ev(ctx);
    }
    function expr() { return or(); }
    function or() { let l = and(); while (isP("||")) { i++; const a = l, b = and(); l = { ev: c => a.ev(c) || b.ev(c) }; } return l; }
    function and() { let l = cmp(); while (isP("&&")) { i++; const a = l, b = cmp(); l = { ev: c => a.ev(c) && b.ev(c) }; } return l; }
    function cmp() {
      const l = unary();
      for (const op of Object.keys(OPS)) {
        if (isP(op)) { i++; const r = unary(), f = OPS[op]; return { ev: c => f(l.ev(c), r.ev(c)) }; }
      }
      return l;
    }
    function unary() { if (isP("!")) { i++; const e = unary(); return { ev: c => !e.ev(c) }; } return postfix(); }
    function postfix() {
      let e = primary();
      while (isP(".") || isP("(")) {
        if (isP(".")) {
          i++; const id = t[i++];
          if (!id || id.k !== "id" || BLOCKED.has(id.v)) throw new Error("bad member");
          const base = e;
          e = { ev: c => base.ev(c)[id.v], path: base.path && base.path.concat(id.v), owner: base, member: id.v };
        } else {
          i++; const args = [];
          if (!isP(")")) { do { args.push(expr()); } while (isP(",") && ++i); }
          eat(")");
          const callee = e;
          if (callee.owner) {
            const m = callee.member;
            if (!METHODS.has(m) && m !== "getElementById") throw new Error("method not allowed: " + m);
            e = { call: true, ev: c => { const o = callee.owner.ev(c); return o[m](...args.map(a => a.ev(c))); } };
          } else {
            const name = callee.ident;
            if (!name || !CALLS.has(name)) throw new Error("call not allowed: " + name);
            const fn = name === "Number" ? Number : name === "byId" ? byId : window[name];
            e = { call: true, ev: c => fn(...args.map(a => a.ev(c))) };
          }
        }
      }
      return e;
    }
    function primary() {
      const x = t[i++];
      if (!x) throw new Error("unexpected end");
      if (x.k === "num" || x.k === "str") return { ev: () => x.v };
      if (x.k === "p" && x.v === "(") { const e = expr(); eat(")"); return e; }
      if (x.k === "id") {
        switch (x.v) {
          case "true": return { ev: () => true };
          case "false": return { ev: () => false };
          case "null": return { ev: () => null };
          case "event": return { ev: c => c.event };
          case "this": return { ev: c => c.el };
          case "document": return { ev: () => document };
          case "STATE": return { ev: () => STATE, path: ["STATE"] };
        }
        return { ev: () => { throw new Error("bare identifier " + x.v); }, ident: x.v };
      }
      throw new Error("unexpected token");
    }
    return program();
  }

  const cache = new Map();
  function run(src, el, event) {
    let prog = cache.get(src);
    if (!prog) { try { prog = compile(src); } catch (e) { console.error("OverTop action rejected:", src, e.message); prog = []; } cache.set(src, prog); }
    const ctx = { el, event };
    for (const s of prog) s(ctx);
  }

  for (const type of ["click", "dblclick", "contextmenu", "change"]) {
    const attr = "data-on" + type;
    document.addEventListener(type, ev => {
      let stopped = false;
      const origStop = ev.stopPropagation.bind(ev);
      ev.stopPropagation = () => { stopped = true; origStop(); };
      for (let el = ev.target instanceof Element ? ev.target : null; el && !stopped; el = el.parentElement) {
        const src = el.getAttribute(attr);
        if (src) { try { run(src, el, ev); } catch (e) { console.error("OverTop action failed:", e); } }
      }
    });
  }
  window.__overtopCompile = compile; // exposed for the self-test only
})();
