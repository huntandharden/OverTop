package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
)

type studioFixture struct {
	hal.Provider
	calls []bool
	fail  bool
}

func (p *studioFixture) Name() string { return "fixture" }
func (p *studioFixture) SampleSystem(context.Context) (*hal.SystemSample, error) {
	return &hal.SystemSample{Timestamp: time.Now(), ForegroundPID: 99}, nil
}
func (p *studioFixture) ListProcesses(context.Context) ([]hal.ProcessSnapshot, error) {
	out := make([]hal.ProcessSnapshot, 400)
	for i := range out {
		out[i] = hal.ProcessSnapshot{PID: uint32(50000 + i), StartTime: time.Unix(1720000000, 100), Name: fmt.Sprintf("test-%d", i), Priority: hal.PriorityNormal, Username: "private-user", ExePath: "private-path", CommandLine: "private-command", WorkingSetBytes: 2048, CPUPercent: 0.01}
	}
	out[399].IOReadPerSec = 1e8
	return out, nil
}
func (p *studioFixture) ProfilePriority(pid uint32, start int64, restore bool) error {
	p.calls = append(p.calls, restore)
	if p.fail && restore {
		return errors.New("restore failed")
	}
	return nil
}
func studioServer(t *testing.T) (*Server, *studioFixture, *core.WorkspaceSnapshot) {
	t.Helper()
	store, err := storage.Open(filepath.Join(t.TempDir(), "sample.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	prov := &studioFixture{}
	sampler := core.NewSampler(prov, store, 60)
	ws, err := sampler.Collect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	env := &portable.Environment{}
	cfg := portable.DefaultConfig()
	s, err := NewServer(env, cfg, engine.New(env, cfg, sampler, store))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Finish)
	return s, prov, ws
}
func requestStudio(t *testing.T, s *Server, verb, path, body string, status int) string {
	t.Helper()
	h, err := s.BuildHandler()
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(verb, path, strings.NewReader(body))
	if status != 401 {
		r.Header.Set("X-OverTop-Token", s.Token())
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != status {
		t.Fatalf("%s got %d instead of %d: %.100s", path, w.Code, status, w.Body.String())
	}
	return w.Body.String()
}
func TestStudioRecording(t *testing.T) {
	s, _, ws := studioServer(t)
	for _, path := range []string{"/api/process/index", "/api/workloads", "/api/incidents"} {
		requestStudio(t, s, http.MethodGet, path, "", 401)
	}
	requestStudio(t, s, "POST", "/api/profiles", "{}", 401)
	requestStudio(t, s, "POST", "/api/incidents/mark", "{}", 401)
	requestStudio(t, s, "POST", "/api/incidents/mark", "{}", 409)
	base := time.Now().Add(-time.Second)
	for i := -90; i <= 0; i++ {
		ws.System.Timestamp = base.Add(time.Duration(i) * time.Second)
		s.observe(ws, nil)
	}
	if len(s.studio.recent) != 61 {
		t.Fatal(len(s.studio.recent))
	}
	index := requestStudio(t, s, "GET", "/api/process/index", "", 200)
	var rows []sampleRow
	if json.Unmarshal([]byte(index), &rows) != nil || len(rows) != 400 || strings.Contains(index, "private-") {
		t.Fatal("incomplete or sensitive index")
	}
	requestStudio(t, s, "POST", "/api/incidents/mark", "{}", 200)
	requestStudio(t, s, "POST", "/api/incidents/mark", "{}", 409)
	id := s.studio.status().Marked
	for i := 1; i <= 15; i++ {
		ws.System.Timestamp = time.UnixMilli(id + int64(i)*1000)
		s.observe(ws, nil)
	}
	if s.studio.status().Saved != id {
		t.Fatal("capture not committed")
	}
	c, err := s.captureAt(context.Background(), id)
	if err != nil || len(c.Points) < 72 || len(c.Points) > 76 {
		t.Fatal("capture incomplete", err, len(c.Points))
	}
	encoded, _ := json.Marshal(c)
	if strings.Contains(string(encoded), "private-") {
		t.Fatal("private details persisted")
	}
	details := requestStudio(t, s, "GET", fmt.Sprintf("/api/incidents?id=%d", id), "", 200)
	if !strings.Contains(details, "test-399") || strings.Contains(details, "Rows") {
		t.Fatal("missing IO candidate or full table returned")
	}
	requestStudio(t, s, "GET", "/api/incidents?id=bad", "", 400)
	requestStudio(t, s, "GET", "/api/incidents?id=5", "", 404)
	store := s.eng.Sampler().Store()
	for i := 1; i <= 13; i++ {
		if err := store.SaveIncident(context.Background(), id+int64(i), []byte("x")); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := store.IncidentTimes(context.Background())
	if err != nil || len(ids) != 12 || ids[0] != id+13 || ids[11] != id+2 {
		t.Fatal("retention limit")
	}
}
func TestReplayIsolation(t *testing.T) {
	r := rule{Kind: "dev", Name: "worker", Threshold: 5, Seconds: 2}
	c := capture{}
	for i := 1; i <= 13; i++ {
		p := sampleRow{PID: 17, Start: 1, Name: "worker", CPU: 7}
		if i == 3 {
			p.FG = true
		}
		if i == 4 {
			p.CPU = 0
		}
		if i > 8 {
			p.Start = 2
		}
		at := int64(i * 1000)
		if i > 11 {
			at += 5000
		}
		c.Points = append(c.Points, point{At: at, Rows: []sampleRow{p}})
	}
	cfg := portable.DefaultConfig()
	result := replay(c, r, cfg)
	if result.Hits != 2 || result.Excluded != 1 || result.ActiveMS != 1000 || result.Processes != 2 || result.Gaps != 1 || result != replay(c, r, cfg) {
		t.Fatalf("replay %+v", result)
	}
	cfg.Governor.ExemptApps = []string{"worker"}
	if replay(c, r, cfg).Hits != 0 {
		t.Fatal("exemption ignored")
	}
}
func TestTimedSessionAndRestore(t *testing.T) {
	s, prov, ws := studioServer(t)
	row := &ws.Processes[0]
	row.CPUPercent = 10
	start := row.StartTime.UnixNano()
	body := fmt.Sprintf(`{"Kind":"game","Name":"%s","PID":%d,"Start":"%d","Threshold":4,"Seconds":1,"Minutes":1,"Action":"apply","Confirm":true}`, row.Name, row.PID, start)
	api := "/api/profiles"
	requestStudio(t, s, "POST", api, strings.Replace(body, "true", "false", 1), 409)
	requestStudio(t, s, "POST", api, strings.Replace(body, "game", "unknown", 1), 400)
	requestStudio(t, s, "POST", api, strings.Replace(body, "apply", "watch", 1), 200)
	for i := 0; i < 3; i++ {
		ws.System.Timestamp = ws.System.Timestamp.Add(time.Second)
		s.observe(ws, nil)
	}
	if len(prov.calls) != 0 || s.studio.profile.Hits != 1 {
		t.Fatal("observation applied changes")
	}
	s.stopProfile()
	requestStudio(t, s, "POST", api, body, 200)
	requestStudio(t, s, "POST", api, body, 409)
	for i := 0; i < 2; i++ {
		ws.System.Timestamp = ws.System.Timestamp.Add(time.Second)
		s.observe(ws, nil)
	}
	if !s.studio.profile.Applied {
		t.Fatal("not applied")
	}
	prov.fail = true
	row.IsForeground = true
	s.observe(ws, nil)
	if !s.studio.profile.Pending || s.studio.profile.Active {
		t.Fatal("failed restore lost")
	}
	prov.fail = false
	s.observe(ws, nil)
	if s.studio.profile.Pending || !slices.Equal(prov.calls, []bool{false, true, true}) {
		t.Fatal(prov.calls)
	}
	row.IsForeground = false
	requestStudio(t, s, "POST", api, body, 200)
	for i := 0; i < 2; i++ {
		ws.System.Timestamp = ws.System.Timestamp.Add(time.Second)
		s.observe(ws, nil)
	}
	ws.System.Timestamp = time.UnixMilli(s.studio.profile.Until)
	s.observe(ws, nil)
	if s.studio.profile.Active || s.studio.profile.Applied || s.studio.profile.Result != "expired" {
		t.Fatal("expiry")
	}
}
func TestWorkloadClassification(t *testing.T) {
	for name, want := range map[string]string{"ollama.exe": "AI", "LM Studio": "AI", "python.exe": "", "vmmemWSL": "WSL", "vmmem": "VM", "dockerd": "Docker", "fakeollama.exe": ""} {
		if workloadKind(name) != want {
			t.Error(name)
		}
	}
}
