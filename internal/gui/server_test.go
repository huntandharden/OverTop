package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/huntandharden/OverTop/internal/hal"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
)

func TestEmbeddedUIServerAuthAndEndpoints(t *testing.T) {
	env, err := portable.Resolve(true, t.TempDir())
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	cfg := portable.DefaultConfig()
	prov := platform.New()
	defer prov.Close()

	sampler := core.NewSampler(prov, nil, 30)
	eng := engine.New(env, cfg, sampler, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()

	if err := eng.Start(ctx, false); err != nil {
		t.Fatalf("eng.Start: %v", err)
	}
	defer eng.Stop()

	srv, err := NewServer(env, cfg, eng)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	handler, err := srv.BuildHandler()
	if err != nil {
		t.Fatalf("BuildHandler: %v", err)
	}

	// 1. Embedded static UI assets must render cleanly
	for _, asset := range []string{"/", "/styles.css", "/app.js", "/modals.js", "/i18n.js", "/guide-topics.js", "/help.js", "/help.css"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, asset, nil)
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.Len() < 100 {
			t.Fatalf("asset %s failed: status=%d len=%d", asset, rec.Code, rec.Body.Len())
		}
	}

	// 2. Unauthenticated API call must return 401 Unauthorized
	rec401 := httptest.NewRecorder()
	handler.ServeHTTP(rec401, httptest.NewRequest(http.MethodGet, "/api/bootstrap", nil))
	if rec401.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session token, got %d", rec401.Code)
	}

	// 3. Authenticated API endpoints must return 200 JSON
	for _, ep := range []string{"/api/bootstrap", "/api/procmon/events", "/api/toolkit/disk-scan"} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, ep, nil)
		req.Header.Set("X-OverTop-Token", srv.Token())
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
			t.Fatalf("endpoint %s failed: status=%d body=%s", ep, rec.Code, rec.Body.String())
		}
	}
}

func TestBootstrapAndLiveGroups(t *testing.T) {
	empty := uiFrame(nil, "")
	if empty["processes"] == nil || empty["apps"] == nil {
		t.Fatal("empty view missing fields")
	}
	env, err := portable.Resolve(true, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	prov := platform.New()
	defer prov.Close()
	cfg := portable.DefaultConfig()
	eng := engine.New(env, cfg, core.NewSampler(prov, nil, 10), nil)
	srv, err := NewServer(env, cfg, eng)
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan []byte, 2)
	srv.subscribers[ch] = "processes"
	for _, n := range []int{2, 1} {
		ps := []hal.ProcessSnapshot{{PID: 10, AppName: "Demo"}, {PID: 11, PPID: 10, AppName: "Demo"}}[:n]
		ws := &core.WorkspaceSnapshot{System: &hal.SystemSample{}, Processes: ps, Apps: core.GroupByApp(ps)}
		srv.broadcastTick(ws)
		var frame struct {
			Processes []hal.ProcessSnapshot
			Apps      []core.AppGroup
		}
		select {
		case b := <-ch:
			if err := json.Unmarshal(b, &frame); err != nil {
				t.Fatal(err)
			}
		default:
			t.Fatal("missing update")
		}
		if len(frame.Processes) != n || len(frame.Apps) != 1 || frame.Apps[0].ProcessCount != n || len(frame.Apps[0].Processes) > 0 || len(ws.Apps[0].Processes) != n {
			t.Fatal("incorrect or duplicated group data")
		}
	}
}

type fakeAction struct {
	hal.Provider
	fail  bool
	calls int
}

func (f *fakeAction) ListProcesses(context.Context) ([]hal.ProcessSnapshot, error) {
	return []hal.ProcessSnapshot{{PID: 701, Name: "example.exe"}}, nil
}
func (f *fakeAction) KillProcess(uint32, bool) error {
	f.calls++
	if f.fail {
		return errors.New("mock")
	}
	return nil
}

func TestQuarantineOutcomes(t *testing.T) {
	for _, killFails := range []bool{false, true} {
		for _, saveFails := range []bool{false, true} {
			t.Run(fmt.Sprintf("killFailure=%t/saveFailure=%t", killFails, saveFails), func(t *testing.T) {
				env, err := portable.Resolve(true, t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				if saveFails {
					env.ConfigPath = t.TempDir()
				}
				prov := &fakeAction{fail: killFails}
				cfg := portable.DefaultConfig()
				eng := engine.New(env, cfg, core.NewSampler(prov, nil, 10), nil)
				srv, err := NewServer(env, cfg, eng)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				srv.handleProcessAction(rec, httptest.NewRequest("POST", "/", strings.NewReader(`{"pid":701,"name":"example.exe","action":"quarantine"}`)))
				wantOK := !killFails && !saveFails
				if prov.calls != 1 || (rec.Code == 200) != wantOK || (len(eng.Config().Governor.BlockedProcesses) > 0) != wantOK {
					t.Fatalf("outcome %d %s", rec.Code, rec.Body.String())
				}
				if killFails && !strings.Contains(rec.Body.String(), "değiştirilmedi") {
					t.Fatal("missing skipped state")
				}
				if !killFails && saveFails && !strings.Contains(rec.Body.String(), "kaydedilemedi") {
					t.Fatal("missing partial result")
				}
			})
		}
	}
}
