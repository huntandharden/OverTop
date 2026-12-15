package gui

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestInlineHandlersGone: no inline event-handler attribute may remain in the UI, because
// the CSP no longer allows inline script.
func TestInlineHandlersGone(t *testing.T) {
	re := regexp.MustCompile(`\son(click|dblclick|contextmenu|change|input|load|error|submit|keydown|keyup)\s*=`)
	files, _ := filepath.Glob("assets/*")
	for _, f := range files {
		if !strings.HasSuffix(f, ".js") && !strings.HasSuffix(f, ".html") || strings.HasSuffix(f, "actions.js") {
			continue
		}
		b, _ := os.ReadFile(f)
		if loc := re.FindIndex(b); loc != nil {
			t.Errorf("%s still has an inline handler near byte %d", f, loc[0])
		}
	}
	if strings.Contains(cspPolicy, "script-src 'self' 'unsafe-inline'") || strings.Contains(cspPolicy, "unsafe-eval") {
		t.Error("CSP script-src must not allow inline or eval")
	}
}

// TestDelegatedActions runs the real actions.js under node against every data-on*
// string found in the UI sources: each must compile, run against stubs, and only call
// allow-listed functions that really exist in the UI scripts.
func TestDelegatedActions(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	script := `
const fs = require("fs"), vm = require("vm");
const dir = "assets/";
const sources = fs.readdirSync(dir).filter(f => /\.(js|html)$/.test(f) && f !== "actions.js").map(f => fs.readFileSync(dir + f, "utf8"));
const all = sources.join("\n");
const calls = [];
const win = {};
const ctx = { window: win, console, Element: function(){}, STATE: {}, byId: () => ({ close() {} }), Number,
  document: { addEventListener() {}, body: { classList: { toggle() {} } }, getElementById: () => ({ close() {} }) } };
const actions = fs.readFileSync(dir + "actions.js", "utf8");
const names = new Set(actions.match(/const CALLS = new Set\(\[(.*?)\]\)/s)[1].match(/"([A-Za-z]+)"/g).map(s => s.slice(1, -1)));
for (const n of names) { if (n === "byId" || n === "Number") continue; win[n] = (...a) => calls.push(n); ctx[n] = win[n]; }
vm.createContext(ctx);
vm.runInContext(actions, ctx);
let n = 0;
for (const m of all.matchAll(/data-on(?:click|dblclick|contextmenu|change)=(["'])((?:(?!\1).)*)\1/gs)) {
  let src = m[2].replace(/\$\{[^}]*\}/g, "1");
  let prog; try { prog = ctx.window.__overtopCompile(src); for (const s of prog) s({ el: { value: "5" }, event: { stopPropagation() {}, preventDefault() {} } }); } catch (e) { throw new Error("handler [" + src + "]: " + e.message); }
  const el = { value: "5" };
  ctx.STATE.x = {};
  for (const s of prog) s({ el, event: { stopPropagation() {}, preventDefault() {} } });
  n++;
}
if (n < 90) throw new Error("only " + n + " handlers found");
for (const name of names) {
  if (name === "Number" || name === "byId") continue;
  if (!new RegExp("function\\s+" + name + "\\s*\\(").test(all)) throw new Error("allow-listed " + name + " is not a function declaration in the UI scripts");
}
// hostile strings must be rejected, not executed
for (const bad of ["alert(1)", "fetch('/x')", "window.location='x'", "STATE.constructor.constructor('1')()", "document.cookie", "eval('1')", "STATE.a.b=1;kill()"]) {
  let rejected = false;
  try { const p = ctx.window.__overtopCompile(bad); for (const s of p) s({ el: {}, event: {} }); } catch (e) { rejected = true; }
  if (!rejected) throw new Error("hostile action accepted: " + bad);
}
console.log("ok " + n);
`
	cmd := exec.Command(node, "-e", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}

func TestCSPNoInlineStyleElements(t *testing.T) {
	if strings.Contains(cspPolicy, "style-src 'self' 'unsafe-inline'") {
		t.Fatal("style-src must not allow inline <style> elements")
	}
	// A <style> element in the page's own scripts or HTML would now be blocked; the only
	// allowed occurrence is the self-contained report generated for download.
	for _, f := range []string{"assets/app.js", "assets/modals.js", "assets/inspector.js", "assets/help.js", "assets/index.html"} {
		if b, _ := os.ReadFile(f); strings.Contains(string(b), "<style") {
			t.Errorf("%s contains a <style> element", f)
		}
	}
}

// TestNoUnescapedStringFields is a lint for the innerHTML audit: a bare ${obj.field}
// where field names an OS- or user-derived string must go through esc()/jsq().
// Entries in allow were reviewed by hand (value never reaches innerHTML, or is a constant).
func TestNoUnescapedStringFields(t *testing.T) {
	strField := regexp.MustCompile(`^[A-Za-z_][\w]*(\?\.|\.)(name|path|command|command_line|cmd|user|username|target|description|summary|value|message|error|title|label|exe_path|vendor|model|version|publisher|state|status|source|operation|owner|author|image|host|hostname|text|note|reason|kind|category|protocol|address|ip)$`)
	allow := map[string]string{
		"res.status": "template for Error text, not HTML", "sys.hostname": "textContent",
		"res.target": "textContent", "res.note": "server constant, set via innerHTML of own string",
		"it.name": "toast text", "p.name": "command-palette label, escaped by esc(item.label) at render", "STATE.version": "build constant",
	}
	files, _ := filepath.Glob("assets/*.js")
	interp := regexp.MustCompile(`\$\{([^{}()]*)\}`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(raw), "\n") {
			for _, m := range interp.FindAllStringSubmatch(line, -1) {
				e := strings.TrimSpace(m[1])
				if strField.MatchString(e) && allow[e] == "" {
					t.Errorf("%s:%d: unescaped ${%s} (wrap in esc() or add a reviewed allow entry)", f, i+1, e)
				}
			}
		}
	}
}

// TestCSPForbidsAllInlineStyle: no style="" attribute may remain in the UI and the CSP must not
// re-allow them; dynamic styles go through data-st + style.js (allow-listed CSSOM).
func TestCSPForbidsAllInlineStyle(t *testing.T) {
	if strings.Contains(cspPolicy, "unsafe-inline") || strings.Contains(cspPolicy, "style-src-attr") {
		t.Fatalf("CSP must not allow inline styles: %s", cspPolicy)
	}
	files, _ := filepath.Glob("assets/*")
	attr := regexp.MustCompile(`\sstyle\s*=`)
	for _, f := range files {
		if !strings.HasSuffix(f, ".js") && !strings.HasSuffix(f, ".html") {
			continue
		}
		raw, _ := os.ReadFile(f)
		for i, line := range strings.Split(string(raw), "\n") {
			if attr.MatchString(line) {
				t.Errorf("%s:%d: style attribute (use data-st)", f, i+1)
			}
		}
	}
}

func TestStyleShimAllowList(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed")
	}
	script := `
global.document={documentElement:{nodeType:1,hasAttribute:()=>false,querySelectorAll:()=>[]}};
global.MutationObserver=class{observe(){}};global.window={};
require('fs');eval(require('fs').readFileSync('assets/style.js','utf8'));
const ok=(p,v)=>window.__overtopStyleAllowed(p,v);
const cases=[['width','42%',true],['background','var(--bg-elevated)',true],['padding','7px 10px',true],['color','#ff394c',true],
 ['position','fixed',false],['z-index','99999',false],['background','url(http://evil/x)',false],['width','1px;position:fixed',false],
 ['background','URL (x)',false],['color','red\\\\',false],['font-family','a@import',false],['pointer-events','none',false]];
for(const [p,v,want] of cases){ if(ok(p,v)!==want){console.error('FAIL',p,v,want);process.exit(1);} }
console.log('ok');`
	out, err := exec.Command("node", "-e", script).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "ok") {
		t.Fatalf("%v: %s", err, out)
	}
}
