package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"github.com/huntandharden/OverTop/internal/version"
	"io"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/docker"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/storage"
	"github.com/huntandharden/OverTop/internal/toolkit"
)

// Server implements a local stdio Model Context Protocol (MCP) JSON-RPC 2.0 server.
// Control/mutating tools require explicit opt-in via allowControl (--allow-control).
type Server struct {
	env          *portable.Environment
	sampler      *core.Sampler
	store        *storage.Store
	allowControl bool
	// allowed restricts control tools to a named subset (nil = all control tools when
	// allowControl is set). apply=false makes control tools plan-only: they record a
	// dry-run audit entry and change nothing.
	allowed map[string]bool
	apply   bool
}

// Restrict limits control tools to the given names and sets whether they really apply
// (apply=false: plan only). Call before Serve.
func (s *Server) Restrict(tools []string, apply bool) {
	s.apply = apply
	if len(tools) == 0 {
		return
	}
	s.allowed = map[string]bool{}
	for _, t := range tools {
		s.allowed[strings.TrimSpace(t)] = true
	}
}

func (s *Server) controlAllowed(name string) bool {
	return s.allowControl && (s.allowed == nil || s.allowed[name])
}

func NewServer(env *portable.Environment, sampler *core.Sampler, store *storage.Store, allowControl bool) *Server {
	return &Server{
		env:          env,
		sampler:      sampler,
		store:        store,
		allowControl: allowControl,
	}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type mcpToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

// Serve processes newline-delimited JSON-RPC 2.0 MCP messages over in/out (stdio).
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	scanner := bufio.NewScanner(in)
	buf := make([]byte, 128*1024)
	scanner.Buffer(buf, 4*1024*1024)
	enc := json.NewEncoder(out)

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		// Notifications have no ID and expect no response.
		if len(req.ID) == 0 || string(req.ID) == "null" {
			continue
		}
		resp := s.dispatch(ctx, req)
		if err := enc.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func (s *Server) dispatch(ctx context.Context, req rpcRequest) rpcResponse {
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"protocolVersion": "2024-11-05",
				"capabilities": map[string]any{
					"tools": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    "overtop-mcp",
					"version": version.Current,
				},
			},
		}

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: req.ID, Result: map[string]any{}}

	case "tools/list":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"tools": s.toolDefinitions(),
			},
		}

	case "tools/call":
		var callParams struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &callParams); err != nil {
			return rpcErr(req.ID, -32602, "invalid tools/call params")
		}
		text, isErr := s.executeTool(ctx, callParams.Name, callParams.Arguments)
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      req.ID,
			Result: map[string]any{
				"content": []map[string]any{
					{"type": "text", "text": text},
				},
				"isError": isErr,
			},
		}

	default:
		return rpcErr(req.ID, -32601, fmt.Sprintf("method %q not found", req.Method))
	}
}

func (s *Server) toolDefinitions() []mcpToolDef {
	tools := []mcpToolDef{
		{
			Name:        "system_status",
			Description: "Read live CPU, P/E-core usage, RAM pressure, Disk/Network I/O, GPUs, and OverTop portable runtime mode.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "list_processes",
			Description: "List active OS processes or grouped applications sorted by resource usage.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"sort":         map[string]any{"type": "string", "description": "cpu, mem, io, pid, or name"},
					"limit":        map[string]any{"type": "number", "description": "Max items (default 25)"},
					"filter":       map[string]any{"type": "string", "description": "Optional substring filter"},
					"group_by_app": map[string]any{"type": "boolean", "description": "Aggregate by application"},
				},
			},
		},
		{
			Name:        "inspect_process",
			Description: "Deep-inspect a PID's threads, wait chains, loaded modules, memory maps, privileges, and open handles/FDs.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pid": map[string]any{"type": "number"},
				},
				"required": []string{"pid"},
			},
		},
		{
			Name:        "list_ports",
			Description: "List active TCP/UDP listening ports and owning process IDs.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "recent_spikes",
			Description: "Attribute peak historical CPU/RAM spikes from portable SQLite to culprit processes.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"minutes": map[string]any{"type": "number", "description": "Lookback window in minutes (default 15)"},
				},
			},
		},
		{
			Name:        "governor_events",
			Description: "Fetch recent OverTop Resource Governor dry-run and enforced events.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "number"},
				},
			},
		},
		{
			Name:        "list_containers",
			Description: "Query local Docker containers and Compose projects via native OS socket without Docker CLI.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "process_forensics",
			Description: "Inspect PEB command line, CWD, SHA-256, digital signature, token integrity, mitigations, and RWX count for a PID.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"pid": map[string]any{"type": "number"}},
				"required":   []string{"pid"},
			},
		},
		{
			Name:        "find_handle_or_dll",
			Description: "Search open file/mutex/socket handles and loaded DLLs/dylibs across all processes.",
			InputSchema: map[string]any{
				"type":       "object",
				"properties": map[string]any{"query": map[string]any{"type": "string"}},
				"required":   []string{"query"},
			},
		},
		{
			Name:        "run_detections",
			Description: "Evaluate MITRE ATT&CK-tagged behavioral rules (Office->shell, encoded PowerShell, LOLBin abuse, reverse shells) over running processes. Heuristic, read-only.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "scan_security_risks",
			Description: "Scan active processes for masquerading, temp-folder execution, unsigned binaries, and unbacked RWX memory.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}},
		},
	}

	if s.allowControl {
		var control []mcpToolDef
		control = append(control,
			mcpToolDef{
				Name:        "set_efficiency_mode",
				Description: "Engage or disengage Efficiency Mode (Windows EcoQoS / macOS E-Core BG QoS) on a PID.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"pid":     map[string]any{"type": "number"},
						"enabled": map[string]any{"type": "boolean"},
					},
					"required": []string{"pid", "enabled"},
				},
			},
			mcpToolDef{
				Name:        "set_cpu_cap",
				Description: "Apply a hard CPU percentage ceiling to a PID.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"pid":         map[string]any{"type": "number"},
						"max_percent": map[string]any{"type": "number"},
					},
					"required": []string{"pid", "max_percent"},
				},
			},
			mcpToolDef{
				Name:        "trim_process_memory",
				Description: "Trim working set memory of a background PID.",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"pid": map[string]any{"type": "number"},
					},
					"required": []string{"pid"},
				},
			},
			mcpToolDef{
				Name:        "kill_process",
				Description: "Terminate a non-protected process (optionally its child tree).",
				InputSchema: map[string]any{
					"type": "object",
					"properties": map[string]any{
						"pid":  map[string]any{"type": "number"},
						"tree": map[string]any{"type": "boolean"},
					},
					"required": []string{"pid"},
				},
			},
		)
		for _, t := range control {
			if s.controlAllowed(t.Name) {
				tools = append(tools, t)
			}
		}
	}
	return tools
}

func (s *Server) executeTool(ctx context.Context, name string, args map[string]any) (string, bool) {
	tCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	switch name {
	case "system_status":
		ws, err := s.sampler.CollectPrimed(tCtx, 150*time.Millisecond)
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(map[string]any{
			"environment":   s.env,
			"system":        ws.System,
			"process_count": len(ws.Processes),
			"app_count":     len(ws.Apps),
		}), false

	case "list_processes":
		ws, err := s.sampler.CollectPrimed(tCtx, 150*time.Millisecond)
		if err != nil {
			return err.Error(), true
		}
		limit := numArg(args, "limit", 25)
		if boolArg(args, "group_by_app", false) {
			apps := ws.Apps
			if limit > 0 && len(apps) > limit {
				apps = apps[:limit]
			}
			return toJSONText(apps), false
		}
		procs := core.FilterProcesses(ws.Processes, strArg(args, "filter", ""))
		core.SortProcesses(procs, core.SortField(strArg(args, "sort", "cpu")))
		if limit > 0 && len(procs) > limit {
			procs = procs[:limit]
		}
		return toJSONText(procs), false

	case "inspect_process":
		pid := uint32(numArg(args, "pid", 0))
		if pid == 0 {
			return "pid is required", true
		}
		ins, err := s.sampler.Provider().InspectProcess(tCtx, pid)
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(ins), false

	case "list_ports":
		ports, err := s.sampler.Provider().ListPorts(tCtx)
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(ports), false

	case "recent_spikes":
		if s.store == nil {
			return "history store unavailable", true
		}
		mins := numArg(args, "minutes", 15)
		peak, err := s.store.Peak(tCtx, time.Now().Add(-time.Duration(mins)*time.Minute))
		if err != nil {
			return err.Error(), true
		}
		if peak == nil {
			return "no samples recorded in window", false
		}
		culprits, err := s.store.AttributeSpike(tCtx, peak.Timestamp, 4*time.Second)
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(map[string]any{"peak_point": peak, "culprits": culprits}), false

	case "governor_events":
		if s.store == nil {
			return "[]", false
		}
		evs, err := s.store.ListEvents(tCtx, numArg(args, "limit", 25))
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(evs), false

	case "list_containers":
		cli := docker.NewAuto()
		list, err := cli.ListContainers(tCtx, true, "")
		if err != nil {
			return fmt.Sprintf("Docker daemon not reachable (%s): %v", cli.Endpoint(), err), false
		}
		return toJSONText(list), false

	case "process_forensics":
		pid := uint32(numArg(args, "pid", 0))
		if pid == 0 {
			return "pid is required", true
		}
		pf, err := s.sampler.Provider().InspectProcessForensics(tCtx, pid)
		if err != nil {
			return err.Error(), true
		}
		for i := range pf.Environment {
			if pf.Environment[i].IsSecret {
				pf.Environment[i].Value = "[REDACTED]"
			}
		}
		return toJSONText(pf), false

	case "find_handle_or_dll":
		q := strArg(args, "query", "")
		res, err := s.sampler.Provider().FindHandlesAndDLLs(tCtx, q)
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(res), false

	case "run_detections":
		procs, err := s.sampler.Provider().ListProcesses(tCtx)
		if err != nil {
			return err.Error(), true
		}
		rules, _, _ := detect.AllRules(s.env.DataDir)
		return toJSONText(detect.Evaluate(procs, rules)), false

	case "scan_security_risks":
		res, err := toolkit.ScanSecurityRisks(tCtx, s.sampler.Provider())
		if err != nil {
			return err.Error(), true
		}
		return toJSONText(res), false

	case "set_efficiency_mode", "set_cpu_cap", "trim_process_memory", "kill_process":
		if !s.controlAllowed(name) {
			return "control tool disabled; start MCP server with `otop mcp --allow-control [--allow-tool name,...]`", true
		}
		pid := uint32(numArg(args, "pid", 0))
		if pid == 0 {
			return "valid pid required", true
		}
		if !s.apply {
			if s.store != nil {
				_ = s.store.RecordEvent(tCtx, storage.GovernorEvent{Category: "mcp", PID: pid, Action: name, DryRun: true, Details: "planned only (start with --apply to execute)"})
			}
			return fmt.Sprintf("PLAN ONLY: would run %s on PID %d. Nothing was changed; the operator must start `otop mcp --apply` to execute.", name, pid), false
		}
		var err error
		switch name {
		case "set_efficiency_mode":
			err = s.sampler.Provider().SetEcoMode(pid, boolArg(args, "enabled", true))
		case "set_cpu_cap":
			err = s.sampler.Provider().SetCPUCap(pid, floatArg(args, "max_percent", 25.0))
		case "trim_process_memory":
			err = s.sampler.Provider().TrimWorkingSet(pid)
		case "kill_process":
			err = s.sampler.Provider().KillProcess(pid, boolArg(args, "tree", false))
		}
		if err != nil {
			return err.Error(), true
		}
		if s.store != nil {
			_ = s.store.RecordEvent(tCtx, storage.GovernorEvent{
				Category: "mcp",
				PID:      pid,
				Action:   name,
				Details:  "applied via MCP",
			})
		}
		return fmt.Sprintf("Successfully executed %s on PID %d", name, pid), false

	default:
		return fmt.Sprintf("unknown tool %q", name), true
	}
}

func rpcErr(id json.RawMessage, code int, msg string) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error:   &rpcError{Code: code, Message: msg},
	}
}

func toJSONText(v any) string {
	raw, _ := json.MarshalIndent(v, "", "  ")
	return string(raw)
}

func strArg(m map[string]any, k, def string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return def
}

func numArg(m map[string]any, k string, def int) int {
	if v, ok := m[k].(float64); ok {
		return int(v)
	}
	return def
}

func floatArg(m map[string]any, k string, def float64) float64 {
	if v, ok := m[k].(float64); ok {
		return v
	}
	return def
}

func boolArg(m map[string]any, k string, def bool) bool {
	if v, ok := m[k].(bool); ok {
		return v
	}
	return def
}
