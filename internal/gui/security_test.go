package gui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/procmon"
)

func newSecTestServer(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	env, err := portable.Resolve(true, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prov := platform.New()
	t.Cleanup(func() { prov.Close() })
	cfg := portable.DefaultConfig()
	eng := engine.New(env, cfg, core.NewSampler(prov, nil, 10), nil)
	srv, err := NewServer(env, cfg, eng)
	if err != nil {
		t.Fatal(err)
	}
	h, err := srv.BuildHandler()
	if err != nil {
		t.Fatal(err)
	}
	return srv, srv.secure(h)
}

func do(h http.Handler, method, target, host string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, nil)
	req.Host = host
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestTicketExchangeAndCookieAuth(t *testing.T) {
	srv, h := newSecTestServer(t)
	const host = "127.0.0.1:5555"

	// The session token itself must never be accepted in the query string.
	if rec := do(h, "GET", "/api/bootstrap?token="+srv.token, host, nil); rec.Code != 401 {
		t.Fatalf("query token accepted: %d", rec.Code)
	}
	// A wrong ticket sets no cookie.
	srv.newTicket()
	rec := do(h, "GET", "/?ticket=bad", host, nil)
	if rec.Code != http.StatusSeeOther || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("bad ticket: %d cookies=%v", rec.Code, rec.Result().Cookies())
	}
	tk := srv.newTicket()
	rec = do(h, "GET", "/?ticket="+tk, host, nil)
	cookies := rec.Result().Cookies()
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" || len(cookies) != 1 {
		t.Fatalf("exchange: %d loc=%q cookies=%v", rec.Code, rec.Header().Get("Location"), cookies)
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode {
		t.Fatalf("cookie flags: %+v", c)
	}
	// Ticket is single use.
	if rec := do(h, "GET", "/?ticket="+tk, host, nil); len(rec.Result().Cookies()) != 0 {
		t.Fatal("ticket reused")
	}
	cookie := c.Name + "=" + c.Value
	if rec := do(h, "GET", "/api/bootstrap", host, map[string]string{"Cookie": cookie}); rec.Code != 200 {
		t.Fatalf("cookie GET: %d", rec.Code)
	}
	// Cookie POST needs the CSRF header and a same-origin Origin.
	post := func(extra map[string]string) int {
		m := map[string]string{"Cookie": cookie}
		for k, v := range extra {
			m[k] = v
		}
		return do(h, "POST", "/api/ui/visibility", host, m).Code
	}
	if post(nil) != 401 {
		t.Fatal("cookie POST without CSRF header accepted")
	}
	if post(map[string]string{"X-OverTop-CSRF": "1", "Origin": "http://evil.example"}) != 401 {
		t.Fatal("cross-origin POST accepted")
	}
	if code := post(map[string]string{"X-OverTop-CSRF": "1", "Origin": "http://" + host}); code == 401 {
		t.Fatal("same-origin POST rejected")
	}
}

func TestHeadersHostAndMethods(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}

	if rec := do(h, "GET", "/", "evil.example:80", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("DNS-rebinding host accepted: %d", rec.Code)
	}
	rec := do(h, "GET", "/", "localhost:1", nil)
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") ||
		rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing hardening headers: %v", rec.Header())
	}
	for _, p := range []string{"/api/process/action", "/api/ports/free", "/api/handle/close", "/api/toolkit/disk-clean"} {
		if rec := do(h, "GET", p, "127.0.0.1:1", tok); rec.Code != http.StatusMethodNotAllowed && rec.Code != http.StatusNotImplemented {
			t.Fatalf("GET %s not rejected: %d", p, rec.Code)
		}
	}
}

// TestJSQ runs the real esc()/jsq() from app.js under node (skipped when node is absent)
// and checks that hostile process names cannot break out of an onclick attribute.
func TestJSQ(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not installed")
	}
	src, err := os.ReadFile("assets/app.js")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i, j := strings.Index(s, "function esc("), strings.Index(s, "function applyLanguage(")
	if i < 0 || j < i {
		t.Fatal("esc/jsq not found")
	}
	script := s[i:j] + `
const names = ["a');alert(1);//", 'x"><img src=x onerror=alert(1)>', "back\\slash'", "</script>"];
for (const n of names) {
  const attr = jsq(n);                       // as written into onclick="f(ATTR)"
  const decoded = attr.replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&lt;/g,"<").replace(/&gt;/g,">").replace(/&amp;/g,"&");
  if (/["'<>]/.test(attr)) throw new Error("unescaped char in attribute: " + attr);
  if (JSON.parse(decoded) !== n) throw new Error("round trip failed for " + n);
}
if (esc("it's") !== "it&#39;s") throw new Error("esc must escape single quote");
`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
}

func TestReadOnlyMode(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	srv.SetReadOnly(true)
	for _, p := range []string{"/api/process/action", "/api/settings", "/api/services/control", "/api/handle/close"} {
		if rec := do(h, "POST", p, "127.0.0.1:1", tok); rec.Code != http.StatusForbidden {
			t.Fatalf("%s allowed in read-only mode: %d", p, rec.Code)
		}
	}
	if rec := do(h, "GET", "/api/bootstrap", "127.0.0.1:1", tok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"read_only":true`) {
		t.Fatalf("read paths must keep working and report mode: %d", rec.Code)
	}
	srv.SetReadOnly(false)
	if rec := do(h, "POST", "/api/ui/visibility", "127.0.0.1:1", tok); rec.Code == http.StatusForbidden {
		t.Fatal("writable mode blocked")
	}
}

func TestDetectEndpoint(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	rec := do(h, "GET", "/api/detect", "127.0.0.1:1", tok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"findings":[`) || !strings.Contains(rec.Body.String(), "Heuristic") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, "GET", "/api/detect", "127.0.0.1:1", nil); rec.Code != 401 {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}
}

func TestTriageCollectEndpoint(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	if rec := do(h, "GET", "/api/triage/collect", "127.0.0.1:1", tok); rec.Code == 200 {
		t.Fatalf("GET must be refused: %d", rec.Code)
	}
	rec := do(h, "POST", "/api/triage/collect", "127.0.0.1:1", tok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "manifest_sha256") {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	// Collection is read-only, so forensic read-only mode must still allow it.
	srv.SetReadOnly(true)
	if rec := do(h, "POST", "/api/triage/collect", "127.0.0.1:1", tok); rec.Code != 200 {
		t.Fatalf("read-only mode blocked triage: %d %s", rec.Code, rec.Body.String())
	}
}

func post(h http.Handler, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", path, strings.NewReader(body))
	req.Host = "127.0.0.1:1"
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestForensicEndpoints(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}

	rec := post(h, "/api/snapshot/save", "", tok)
	if rec.Code != 200 {
		t.Fatalf("save: %d %s", rec.Code, rec.Body.String())
	}
	var sv struct{ Name string }
	if err := json.Unmarshal(rec.Body.Bytes(), &sv); err != nil || sv.Name == "" {
		t.Fatalf("bad save reply: %s", rec.Body.String())
	}
	if rec := do(h, "GET", "/api/snapshot/list", "127.0.0.1:1", tok); !strings.Contains(rec.Body.String(), sv.Name) {
		t.Fatalf("list: %s", rec.Body.String())
	}
	if rec := post(h, "/api/snapshot/diff", `{"name":"`+sv.Name+`"}`, tok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"changes":[`) {
		t.Fatalf("diff: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(h, "/api/snapshot/diff", `{"name":"../../etc/passwd"}`, tok); rec.Code != 400 {
		t.Fatalf("path traversal must be refused: %d", rec.Code)
	}

	// Export: a path-like dest must land under <data>/exports, never elsewhere.
	rec = post(h, "/api/export", `{"kind":"detections","format":"ocsf","dest":"../../evil.ndjson"}`, tok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "exports") || strings.Contains(rec.Body.String(), "..") {
		t.Fatalf("export: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(h, "/api/export", `{"kind":"x","format":"ecs","dest":"a"}`, tok); rec.Code != 400 {
		t.Fatalf("bad kind: %d", rec.Code)
	}

	// Scan a temp file.
	f := filepath.Join(t.TempDir(), "x.bin")
	os.WriteFile(f, []byte("hello MIMIKATZ"), 0o600)
	body, _ := json.Marshal(map[string]string{"target": f, "rules": `[{"name":"r","patterns":[{"text":"mimikatz","nocase":true}]}]`})
	if rec := post(h, "/api/scan", string(body), tok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"rule":"r"`) {
		t.Fatalf("scan: %d %s", rec.Code, rec.Body.String())
	}
	if rec := post(h, "/api/scan", `{"target":"`+filepath.ToSlash(f)+`","rules":"nope"}`, tok); rec.Code != 400 {
		t.Fatalf("bad rules: %d", rec.Code)
	}

	// Reputation (offline).
	body, _ = json.Marshal(map[string]any{"target": f})
	if rec := post(h, "/api/reputation", string(body), tok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"sha256"`) {
		t.Fatalf("reputation: %d %s", rec.Code, rec.Body.String())
	}

	// Read-only mode: file export allowed, remote export refused.
	srv.SetReadOnly(true)
	if rec := post(h, "/api/export", `{"kind":"detections","format":"ecs","dest":"https://example.invalid/x"}`, tok); rec.Code != 403 {
		t.Fatalf("remote export in read-only: %d", rec.Code)
	}
	if rec := post(h, "/api/export", `{"kind":"detections","format":"ecs","dest":"ok.ndjson"}`, tok); rec.Code != 200 {
		t.Fatalf("file export in read-only: %d %s", rec.Code, rec.Body.String())
	}
	// GET on POST-only endpoints must not work.
	if rec := do(h, "GET", "/api/scan", "127.0.0.1:1", tok); rec.Code == 200 {
		t.Fatal("GET /api/scan must be refused")
	}
}

func TestTriageVerifyEndpoint(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	rec := post(h, "/api/triage/collect", "", tok)
	var c struct{ Dir string }
	json.Unmarshal(rec.Body.Bytes(), &c)
	name := filepath.Base(c.Dir)
	if rec := post(h, "/api/triage/verify", `{"name":"`+name+`"}`, tok); !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("verify: %s", rec.Body.String())
	}
	// Tamper with one evidence file: verification must fail.
	ents, _ := os.ReadDir(c.Dir)
	for _, e := range ents {
		if e.Name() != "manifest.json" {
			os.WriteFile(filepath.Join(c.Dir, e.Name()), []byte("tampered"), 0o600)
			break
		}
	}
	if rec := post(h, "/api/triage/verify", `{"name":"`+name+`"}`, tok); !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("tamper not detected: %s", rec.Body.String())
	}
	srv.SetReadOnly(true) // verification only reads, so forensic read-only mode must allow it
	if rec := post(h, "/api/triage/verify", `{"name":"`+name+`"}`, tok); rec.Code == 403 {
		t.Fatal("read-only mode blocked triage verify")
	}
	srv.SetReadOnly(false)
	if rec := post(h, "/api/triage/verify", `{"name":"../x"}`, tok); rec.Code != 400 {
		t.Fatalf("traversal: %d", rec.Code)
	}
	if rec := do(h, "GET", "/api/triage/list", "127.0.0.1:1", tok); !strings.Contains(rec.Body.String(), name) {
		t.Fatalf("list: %s", rec.Body.String())
	}
}

func TestDetectLoadsSigmaRules(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	dir := filepath.Join(srv.env.DataDir, "rules")
	os.MkdirAll(dir, 0o700)
	os.WriteFile(filepath.Join(dir, "a.yml"), []byte("title: t\nlogsource: {category: process_creation}\ndetection: {s: {Image|endswith: '/nonexistent-xyz'}, condition: s}\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "b.yml"), []byte("title: bad\nlogsource: {category: dns}\ndetection: {s: {Image: a}, condition: s}\n"), 0o600)
	rec := do(h, "GET", "/api/detect", "127.0.0.1:1", tok)
	if !strings.Contains(rec.Body.String(), `"custom_rules":1`) || !strings.Contains(rec.Body.String(), "b.yml") {
		t.Fatalf("%s", rec.Body.String())
	}
}

func TestCaptureStartStopReflectedInDetect(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	state := func() string { return do(h, "GET", "/api/detect", "127.0.0.1:1", tok).Body.String() }
	if !strings.Contains(state(), `"capturing":false`) {
		t.Fatalf("initial: %s", state())
	}
	post(h, "/api/procmon/control", `{"action":"start"}`, tok)
	if !strings.Contains(state(), `"capturing":true`) {
		t.Fatalf("after start: %s", state())
	}
	post(h, "/api/procmon/control", `{"action":"pause"}`, tok)
	if !strings.Contains(state(), `"capturing":false`) {
		t.Fatalf("after pause: %s", state())
	}
}

func TestProcessDumpEndpoint(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	if rec := do(h, "GET", "/api/process/dump", "127.0.0.1:1", tok); rec.Code == 200 {
		t.Fatal("GET must be refused")
	}
	if rec := post(h, "/api/process/dump", `{"pid":4294967,"kind":"mini"}`, tok); rec.Code != 404 {
		t.Fatalf("unknown pid: %d", rec.Code)
	}
	// Own PID: allowed through the gate (no admin requirement); the Linux build reports
	// "not implemented" while Windows would write a file. Either way it is audited and
	// no partial file remains.
	body := `{"pid":` + strconv.Itoa(os.Getpid()) + `,"kind":"mini"}`
	rec := post(h, "/api/process/dump", body, tok)
	if rec.Code != 200 && rec.Code != 501 {
		t.Fatalf("own pid: %d %s", rec.Code, rec.Body.String())
	}
	// Read-only forensic mode must not block dumping (it changes no system state).
	srv.SetReadOnly(true)
	if rec := post(h, "/api/process/dump", body, tok); rec.Code == 403 {
		t.Fatal("read-only mode blocked a dump")
	}
}

func TestBootLogEndpoint(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	rec := do(h, "GET", "/api/bootlog", "127.0.0.1:1", tok)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"entries":[`) {
		t.Fatalf("%d %.200s", rec.Code, rec.Body.String())
	}
	if rec := do(h, "GET", "/api/bootlog", "127.0.0.1:1", nil); rec.Code != 401 {
		t.Fatalf("unauthenticated: %d", rec.Code)
	}
}

func TestDetectEventsAdapterAndRules(t *testing.T) {
	procs := []hal.ProcessSnapshot{{PID: 7, Name: "WINWORD.EXE", ExePath: `C:\Office\WINWORD.EXE`}}
	evs := []procmon.Event{
		{Category: procmon.CatNetwork, PID: 7, ProcessName: "WINWORD.EXE", Operation: "TCP Connect", Path: "10.1.2.3:4444"},
		{Category: procmon.CatNetwork, PID: 7, ProcessName: "WINWORD.EXE", Operation: "DNS Query", Path: "evil.example"},
		{Category: procmon.CatRegistry, PID: 7, ProcessName: "WINWORD.EXE", Operation: "RegSetValue", Path: `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\x`},
	}
	rule, err := detect.ParseSigma([]byte("title: office c2\nlogsource: {category: network_connection}\ndetection: {s: {Image|endswith: '\\winword.exe', DestinationIp: '10.1.2.3', DestinationPort: '4444'}, condition: s}"))
	if err != nil {
		t.Fatal(err)
	}
	fs := detect.EvaluateEvents(detectEvents(evs, procs), []detect.Rule{rule})
	if len(fs) != 1 || fs[0].PID != 7 || fs[0].CommandLine != "10.1.2.3:4444" {
		t.Fatalf("%+v", fs)
	}
}

func TestScanAcceptsYARA(t *testing.T) {
	srv, h := newSecTestServer(t)
	tok := map[string]string{"X-OverTop-Token": srv.token}
	f := filepath.Join(t.TempDir(), "x.bin")
	os.WriteFile(f, []byte("MZ.. hello EVIL payload"), 0o600)
	yar := `rule R { strings: $a = "evil" nocase condition: uint16(0) == 0x5A4D and $a }`
	body, _ := json.Marshal(map[string]string{"target": f, "rules": yar})
	if rec := post(h, "/api/scan", string(body), tok); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"rule":"R"`) {
		t.Fatalf("yara scan: %d %s", rec.Code, rec.Body.String())
	}
	body, _ = json.Marshal(map[string]string{"target": f, "rules": `import "pe" rule R { condition: true }`})
	if rec := post(h, "/api/scan", string(body), tok); rec.Code != 400 {
		t.Fatalf("unsupported YARA must be an explicit error: %d", rec.Code)
	}
}

func TestProcessGPUEndpointUnsupportedOnLinux(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("per-process GPU is supported on Windows")
	}
	srv, h := newSecTestServer(t)
	req := httptest.NewRequest("GET", "http://127.0.0.1/api/process/gpu", nil)
	req.Header.Set("X-OverTop-Token", srv.token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"procs":[]`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
}
