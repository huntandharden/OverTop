package mcp

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/platform"
	"github.com/huntandharden/OverTop/internal/portable"
)

func TestMCPStdioReadOnlyAndControlGate(t *testing.T) {
	env, _ := portable.Resolve(true, t.TempDir())
	prov := platform.New()
	defer prov.Close()
	sampler := core.NewSampler(prov, nil, 10)

	srv := NewServer(env, sampler, nil, false) // read-only mode
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"kill_process","arguments":{"pid":99999}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(input), &out); err != nil {
		t.Fatalf("Serve failed: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "overtop-mcp") || !strings.Contains(got, "system_status") {
		t.Fatalf("missing initialize or tools/list response: %s", got)
	}
	if !strings.Contains(got, "--allow-control") {
		t.Fatalf("expected read-only MCP gate to reject kill_process: %s", got)
	}
}

func callMCP(t *testing.T, srv *Server, lines ...string) string {
	t.Helper()
	var out bytes.Buffer
	if err := srv.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestMCPAllowListAndPlanOnly(t *testing.T) {
	env, _ := portable.Resolve(true, t.TempDir())
	prov := platform.New()
	defer prov.Close()
	srv := NewServer(env, core.NewSampler(prov, nil, 10), nil, true)
	srv.Restrict([]string{"set_cpu_cap"}, false)

	list := callMCP(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}`)
	if !strings.Contains(list, "set_cpu_cap") || strings.Contains(list, "kill_process") || strings.Contains(list, "trim_process_memory") {
		t.Fatalf("allow-list not applied: %s", list)
	}
	// A tool outside the allow-list is refused even when called directly.
	if got := callMCP(t, srv, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"kill_process","arguments":{"pid":99999}}}`); !strings.Contains(got, "disabled") {
		t.Fatalf("kill_process not refused: %s", got)
	}
	// Allowed but not applying: plan only, nothing executed.
	if got := callMCP(t, srv, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"set_cpu_cap","arguments":{"pid":99999,"max_percent":10}}}`); !strings.Contains(got, "PLAN ONLY") {
		t.Fatalf("expected plan-only answer: %s", got)
	}
}

func TestRunDetectionsUsesSigmaRules(t *testing.T) {
	dir := t.TempDir()
	env, _ := portable.Resolve(true, dir)
	rules := filepath.Join(env.DataDir, "rules")
	os.MkdirAll(rules, 0o700)
	os.WriteFile(filepath.Join(rules, "any.yml"), []byte("title: any process\nid: any-1\nlogsource: {category: process_creation}\ndetection: {s: {Image|re: '.'}, condition: s}\n"), 0o600)
	prov := platform.New()
	defer prov.Close()
	srv := NewServer(env, core.NewSampler(prov, nil, 10), nil, false)
	got := callMCP(t, srv, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_detections","arguments":{}}}`)
	if !strings.Contains(got, "sigma:any-1") {
		t.Fatalf("Sigma rule not applied: %.300s", got)
	}
}
