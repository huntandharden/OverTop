package gui

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/huntandharden/OverTop/internal/version"
	"io/fs"
	"net"
	"net/http"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/huntandharden/OverTop/internal/ai"
	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/docker"
	"github.com/huntandharden/OverTop/internal/engine"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
	"github.com/huntandharden/OverTop/internal/procmon"
	"github.com/huntandharden/OverTop/internal/service"
	"github.com/huntandharden/OverTop/internal/storage"
	"github.com/huntandharden/OverTop/internal/toolkit"
	"github.com/huntandharden/OverTop/internal/triage"
)

//go:embed assets/*
var embeddedAssets embed.FS

// Server drives the embedded UI, real-time SSE stream, Procmon monitor, and forensic endpoints.
type Server struct {
	env     *portable.Environment
	eng     *engine.Engine
	procMon *procmon.Monitor
	token   string
	studio  studio

	// readOnly (forensic mode): every state-changing endpoint answers 403 so that
	// inspecting a suspect machine cannot alter it or its evidence.
	readOnly atomic.Bool

	ticketMu  sync.Mutex
	ticket    string
	ticketExp time.Time

	mu          sync.RWMutex
	keepAwake   bool
	subscribers map[chan []byte]string
}

func NewServer(env *portable.Environment, cfg portable.Config, eng *engine.Engine) (*Server, error) {
	var rawTok [24]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		return nil, err
	}
	s := &Server{
		env:         env,
		eng:         eng,
		procMon:     procmon.NewMonitor(eng.Sampler().Provider(), 10000),
		token:       hex.EncodeToString(rawTok[:]),
		subscribers: make(map[chan []byte]string),
	}

	eng.SetTickCallback(func(ws *core.WorkspaceSnapshot, events []storage.GovernorEvent) {
		s.observe(ws, events)
		s.broadcastTick(ws)
	})
	return s, nil
}

// SetReadOnly switches forensic (read-only) mode. Safe to call before or after start.
func (s *Server) SetReadOnly(v bool) { s.readOnly.Store(v) }

func (s *Server) Token() string {
	return s.token
}

func (s *Server) Procmon() *procmon.Monitor {
	return s.procMon
}

// StartListener binds strictly to 127.0.0.1 (random ephemeral port when listenPort == 0).
func (s *Server) StartListener(ctx context.Context, listenPort int) (string, error) {
	addr := fmt.Sprintf("127.0.0.1:%d", listenPort)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return "", err
	}

	handler, err := s.BuildHandler()
	if err != nil {
		_ = ln.Close()
		return "", err
	}

	srv := &http.Server{Handler: s.secure(handler), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		s.procMon.Pause()
		s.stopProfile()
		_ = srv.Close()
	}()
	go func() {
		_ = srv.Serve(ln)
	}()

	url := fmt.Sprintf("http://%s/?ticket=%s", ln.Addr().String(), s.newTicket())
	return url, nil
}

// BuildHandler constructs the authenticated HTTP router serving embedded UI assets and telemetry APIs.
func (s *Server) BuildHandler() (http.Handler, error) {
	mux := http.NewServeMux()
	subFS, err := fs.Sub(embeddedAssets, "assets")
	if err != nil {
		return nil, err
	}
	fileServer := http.FileServer(http.FS(subFS))
	mux.Handle("/", s.exchangeTicket(fileServer))

	// Authenticated API endpoints
	mux.HandleFunc("GET /api/process/index", s.auth(s.processIndex))
	mux.HandleFunc("GET /api/process/gpu", s.auth(s.handleProcessGPU))
	mux.HandleFunc("GET /api/workloads", s.auth(s.workloads))
	mux.HandleFunc("GET /api/incidents", s.auth(s.incidents))
	mux.HandleFunc("POST /api/incidents/mark", s.auth(s.mark))
	mux.HandleFunc("POST /api/profiles", s.auth(s.profiles))
	mux.HandleFunc("/api/stream", s.auth(s.handleSSEStream))
	mux.HandleFunc("/api/ui/visibility", s.auth(s.handleVisibility))
	mux.HandleFunc("/api/bootstrap", s.auth(s.handleBootstrap))
	mux.HandleFunc("/api/process/action", s.auth(s.handleProcessAction))
	mux.HandleFunc("/api/process/forensics", s.auth(s.handleProcessForensics))
	mux.HandleFunc("/api/process/strings", s.auth(s.handleProcessStrings))
	mux.HandleFunc("/api/process/hexdump", s.auth(s.handleProcessHexDump))
	mux.HandleFunc("/api/thread/action", s.auth(s.handleThreadAction))
	mux.HandleFunc("/api/handle/close", s.auth(s.handleCloseHandle))
	mux.HandleFunc("/api/handles/search", s.auth(s.handleSearchHandles))
	mux.HandleFunc("/api/privilege/toggle", s.auth(s.handleTogglePrivilege))

	mux.HandleFunc("/api/procmon/events", s.auth(s.handleProcmonEvents))
	mux.HandleFunc("/api/procmon/summary", s.auth(s.handleProcmonSummary))
	mux.HandleFunc("/api/procmon/control", s.auth(s.handleProcmonControl))

	mux.HandleFunc("/api/spikes", s.auth(s.handleSpikes))
	mux.HandleFunc("/api/events", s.auth(s.handleGovernorEvents))
	mux.HandleFunc("/api/governor/update", s.auth(s.handleGovernorUpdate))

	mux.HandleFunc("/api/ports", s.auth(s.handlePorts))
	mux.HandleFunc("/api/ports/free", s.auth(s.handleFreePort))
	mux.HandleFunc("/api/services", s.auth(s.handleServices))
	mux.HandleFunc("/api/services/control", s.auth(s.handleServiceControl))
	mux.HandleFunc("/api/startup", s.auth(s.handleStartup))
	mux.HandleFunc("/api/startup/toggle", s.auth(s.handleStartupToggle))
	mux.HandleFunc("/api/tasks", s.auth(s.handleScheduledTasks))
	mux.HandleFunc("/api/users", s.auth(s.handleUsers))
	mux.HandleFunc("/api/apps", s.auth(s.handleInstalledApps))
	mux.HandleFunc("/api/docker", s.auth(s.handleDockerList))
	mux.HandleFunc("/api/docker/logs", s.auth(s.handleDockerLogs))
	mux.HandleFunc("/api/hardware", s.auth(s.handleHardware))

	mux.HandleFunc("GET /api/detect", s.auth(s.handleDetect))
	mux.HandleFunc("POST /api/triage/collect", s.auth(s.handleTriageCollect))
	mux.HandleFunc("GET /api/triage/list", s.auth(s.handleTriageList))
	mux.HandleFunc("POST /api/triage/verify", s.auth(s.handleTriageVerify))
	mux.HandleFunc("GET /api/bootlog", s.auth(s.handleBootLog))
	mux.HandleFunc("POST /api/process/dump", s.auth(s.handleProcessDump))
	mux.HandleFunc("POST /api/snapshot/save", s.auth(s.handleSnapshotSave))
	mux.HandleFunc("GET /api/snapshot/list", s.auth(s.handleSnapshotList))
	mux.HandleFunc("POST /api/snapshot/diff", s.auth(s.handleSnapshotDiff))
	mux.HandleFunc("POST /api/export", s.auth(s.handleExport))
	mux.HandleFunc("POST /api/scan", s.auth(s.handleScan))
	mux.HandleFunc("POST /api/reputation", s.auth(s.handleReputation))
	mux.HandleFunc("/api/toolkit/risk-scan", s.auth(s.handleRiskScan))
	mux.HandleFunc("/api/toolkit/clean-ram", s.auth(s.handleCleanRAM))
	mux.HandleFunc("/api/toolkit/disk-scan", s.auth(s.handleDiskScan))
	mux.HandleFunc("/api/toolkit/disk-clean", s.auth(s.handleDiskClean))
	mux.HandleFunc("/api/toolkit/network", s.auth(s.handleToolkitNet))
	mux.HandleFunc("/api/toolkit/flush-dns", s.auth(s.handleFlushDNS))
	mux.HandleFunc("/api/toolkit/ping", s.auth(s.handleTCPPing))

	mux.HandleFunc("/api/ai/explain", s.auth(s.handleAIExplain))
	mux.HandleFunc("/api/ai/advise", s.auth(s.handleAIAdvise))
	mux.HandleFunc("/api/settings", s.auth(s.handleSettings))

	return mux, nil
}

func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authorize(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if s.readOnly.Load() && mutatingPaths[r.URL.Path] && !roSafePaths[r.URL.Path] {
			writeErrResp(w, http.StatusForbidden, "read-only forensic mode: state-changing actions are disabled")
			return
		}
		if mutatingPaths[r.URL.Path] && r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeErrResp(w, http.StatusMethodNotAllowed, "POST required")
			return
		}
		if runtime.GOOS == "linux" {
			switch r.URL.Path {
			case "/api/toolkit/disk-clean", "/api/toolkit/clean-ram", "/api/governor/update":
				writeErrResp(w, http.StatusNotImplemented, "Linux portable monitor")
				return
			}
		}
		next(w, r)
	}
}

// Dashboard needs the nine leading groups and up to 80 commands for Ctrl+K.
// Detailed fields are serialized only while Explorer is open.
type processRow struct {
	PID        uint32  `json:"pid"`
	PPID       uint32  `json:"ppid,omitempty"`
	Name       string  `json:"name"`
	AppName    string  `json:"app_name,omitempty"`
	ExePath    string  `json:"exe_path,omitempty"`
	Username   string  `json:"username,omitempty"`
	CPU        float64 `json:"cpu_percent"`
	Memory     uint64  `json:"working_set_bytes"`
	Read       float64 `json:"io_read_per_sec,omitempty"`
	Write      float64 `json:"io_write_per_sec,omitempty"`
	Threads    uint32  `json:"thread_count,omitempty"`
	Foreground bool    `json:"is_foreground,omitempty"`
	Eco        bool    `json:"is_eco_mode,omitempty"`
	Protected  bool    `json:"is_protected,omitempty"`
}

func uiFrame(ws *core.WorkspaceSnapshot, view string) map[string]any {
	overview := view == "overview"
	if ws == nil {
		ws = &core.WorkspaceSnapshot{}
	}
	procs, apps := ws.Processes, ws.Apps
	if overview {
		procs = procs[:min(80, len(procs))]
		apps = apps[:min(9, len(apps))]
	}
	var processes any = procs
	if procs == nil {
		processes = []hal.ProcessSnapshot{}
	}
	if overview || view == "processes" {
		rows := make([]processRow, len(procs))
		for i := range procs {
			p := &procs[i]
			v := &rows[i]
			v.PID, v.Name, v.CPU, v.Memory = p.PID, p.Name, p.CPUPercent, p.WorkingSetBytes
			if !overview {
				v.PPID, v.AppName, v.ExePath, v.Username = p.PPID, p.AppName, p.ExePath, p.Username
				v.Read, v.Write, v.Threads = p.IOReadPerSec, p.IOWritePerSec, p.ThreadCount
				v.Foreground, v.Eco, v.Protected = p.IsForeground, p.IsEcoMode, p.IsProtected
			}
		}
		processes = rows
	}
	type group struct {
		core.AppGroup
		LeadPID uint32 `json:"lead_pid"`
	}
	groups := make([]group, len(apps))
	for i, a := range apps {
		if len(a.Processes) > 0 {
			groups[i].LeadPID = a.Processes[0].PID
		}
		a.Processes = nil
		groups[i].AppGroup = a
	}
	return map[string]any{"system": ws.System, "processes": processes, "apps": groups, "process_count": len(ws.Processes), "overview": overview}
}

func (s *Server) telemetry(ws *core.WorkspaceSnapshot, view string) []byte {
	frame := uiFrame(ws, view)
	s.mu.RLock()
	frame["keep_awake"] = s.keepAwake
	s.mu.RUnlock()
	frame["governor"] = s.eng.Status()
	frame["config"] = s.eng.Config()
	frame["procmon_active"] = s.procMon.IsCapturing()
	frame["procmon_buffered"] = s.procMon.Buffered()
	frame["studio"] = s.studio.status()
	frame["procmon_revision"] = s.procMon.Revision()
	data, err := json.Marshal(frame)
	if err != nil {
		return nil
	}
	return data
}

func (s *Server) broadcastTick(ws *core.WorkspaceSnapshot) {
	if ws == nil {
		return
	}
	s.mu.RLock()
	if len(s.subscribers) == 0 {
		s.mu.RUnlock()
		return
	}
	type subscriber struct {
		ch   chan []byte
		view string
	}
	clients := make([]subscriber, 0, len(s.subscribers))
	for ch, view := range s.subscribers {
		clients = append(clients, subscriber{ch, view})
	}
	s.mu.RUnlock()
	// Marshal once per requested view. A slow consumer only needs the latest sample.
	var full, summary, legacy []byte
	for _, client := range clients {
		data := &legacy
		switch client.view {
		case "overview":
			data = &summary
		case "processes":
			data = &full
		}
		if *data == nil {
			*data = s.telemetry(ws, client.view)
		}
		if *data == nil {
			continue
		}
		select {
		case client.ch <- *data:
		default:
			select {
			case <-client.ch:
			default:
			}
			select {
			case client.ch <- *data:
			default:
			}
		}
	}
}

func (s *Server) handleSSEStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	view := r.URL.Query().Get("view")
	ch := make(chan []byte, 1)
	s.mu.Lock()
	s.subscribers[ch] = view
	s.eng.SetIdle(false)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.subscribers, ch)
		last := len(s.subscribers) == 0
		if last {
			s.eng.SetIdle(true)
		}
		s.mu.Unlock()
		if last {
			go debug.FreeOSMemory() // window hidden/closed: hand the freed heap back to the OS
		}
	}()

	// Push immediate snapshot on connect
	if ws := s.eng.Sampler().Latest(); ws != nil {
		if data := s.telemetry(ws, view); data != nil {
			if _, err := fmt.Fprintf(w, "data: %s\n\n", data); err != nil {
				return
			}
			flusher.Flush()
		}
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			if _, err := w.Write(append(append(append(make([]byte, 0, len(msg)+8), "data: "...), msg...), '\n', '\n')); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

func (s *Server) handleVisibility(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Visible bool `json:"visible"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return
	}
	// Hidden/minimized window: drop to low-power sampling; visible again: instant full-rate refresh.
	s.eng.SetIdle(!req.Visible)
	writeJSONResp(w, map[string]any{"ok": true, "idle": s.eng.IsIdle()})
}

func (s *Server) handleBootstrap(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	prov := s.eng.Sampler().Provider()
	hw, _ := prov.HardwareInfo(ctx)
	sensors, _ := prov.ReadSensors(ctx)
	ws := s.eng.Sampler().Latest()
	hist := s.eng.Sampler().RecentHistory()

	var events []storage.GovernorEvent
	if st := s.eng.Sampler().Store(); st != nil {
		events, _ = st.ListEvents(ctx, 80)
	}

	svcInstalled, svcState := service.Status()
	tmEnabled, tmTarget := service.TaskManagerReplacementStatus()

	cfg := s.eng.Config()
	s.mu.RLock()
	keep := s.keepAwake
	s.mu.RUnlock()

	writeJSONResp(w, map[string]any{
		"env":            s.env,
		"read_only":      s.readOnly.Load(),
		"version":        version.Current,
		"config":         cfg,
		"governor":       s.eng.Status(),
		"snapshot":       uiFrame(ws, r.URL.Query().Get("view")),
		"history":        hist,
		"hardware":       hw,
		"sensors":        sensors,
		"events":         events,
		"procmon_filter": s.procMon.GetFilter(),
		"procmon_active": s.procMon.IsCapturing(),
		"keep_awake":     keep,
		"service_info": map[string]any{
			"installed":       svcInstalled,
			"state":           svcState,
			"taskmgr_enabled": tmEnabled,
			"taskmgr_target":  tmTarget,
		},
	})
}

func (s *Server) handleProcessAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID      uint32  `json:"pid"`
		Name     string  `json:"name"`
		Action   string  `json:"action"`
		Value    string  `json:"value"`
		Percent  float64 `json:"percent"`
		CoreMask uint64  `json:"core_mask"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PID == 0 {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return
	}

	prov := s.eng.Sampler().Provider()
	var err error
	switch req.Action {
	case "kill":
		err = prov.KillProcess(req.PID, false)
	case "kill_tree":
		err = prov.KillProcess(req.PID, true)
	case "suspend":
		err = prov.SuspendProcess(req.PID)
	case "resume":
		err = prov.ResumeProcess(req.PID)
	case "eco_on":
		err = prov.SetEcoMode(req.PID, true)
	case "eco_off":
		err = prov.SetEcoMode(req.PID, false)
	case "priority":
		err = prov.SetPriority(req.PID, hal.PriorityClass(req.Value))
	case "affinity":
		err = prov.SetAffinity(req.PID, req.CoreMask)
	case "cpu_cap":
		err = prov.SetCPUCap(req.PID, req.Percent)
	case "clear_cap":
		err = prov.ClearCPUCap(req.PID)
	case "trim":
		err = prov.TrimWorkingSet(req.PID)
	case "quarantine":
		name := strings.TrimSpace(req.Name)
		if name == "" || strings.ContainsAny(name, `*?[]/\`) {
			writeErrResp(w, 400, "Geçerli süreç adı gerekli")
			return
		}
		procs, listErr := prov.ListProcesses(r.Context())
		matched := false
		for _, p := range procs {
			if p.PID == req.PID && p.Name == name && !p.IsProtected && p.PID > 4 {
				matched = true
				break
			}
		}
		if listErr != nil || !matched {
			writeErrResp(w, 409, "Süreç doğrulanamadı. İşlem yapılmadı.")
			return
		}
		if killErr := prov.KillProcess(req.PID, true); killErr != nil {
			writeErrResp(w, 500, "Sonlandırma tamamlanamadı. Engel listesi değiştirilmedi. "+killErr.Error())
			return
		}
		_, err = s.eng.UpdateConfig(func(cfg *portable.Config) error {
			cfg.Governor.BlockedProcesses = appendUnique(cfg.Governor.BlockedProcesses, name)
			return nil
		})
		if err != nil {
			writeErrResp(w, 500, "Süreç sonlandırıldı. Engel kuralı kaydedilemedi. "+err.Error())
			return
		}
	default:
		writeErrResp(w, http.StatusBadRequest, "unknown action")
		return
	}

	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st := s.eng.Sampler().Store(); st != nil {
		_ = st.RecordEvent(r.Context(), storage.GovernorEvent{
			Category:    "gui_manual",
			PID:         req.PID,
			ProcessName: req.Name,
			Action:      req.Action,
			Details:     req.Value,
		})
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleProcessForensics(w http.ResponseWriter, r *http.Request) {
	pid64, _ := strconv.ParseUint(r.URL.Query().Get("pid"), 10, 32)
	if pid64 == 0 {
		writeErrResp(w, http.StatusBadRequest, "pid required")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()

	prov := s.eng.Sampler().Provider()
	pf, err := prov.InspectProcessForensics(ctx, uint32(pid64))
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	allPorts, _ := prov.ListPorts(ctx)
	var pidPorts []hal.PortBinding
	for _, pb := range allPorts {
		if pb.PID == uint32(pid64) {
			pidPorts = append(pidPorts, pb)
		}
	}
	writeJSONResp(w, map[string]any{
		"forensics": pf,
		"ports":     pidPorts,
	})
}

func (s *Server) handleProcessStrings(w http.ResponseWriter, r *http.Request) {
	pid64, _ := strconv.ParseUint(r.URL.Query().Get("pid"), 10, 32)
	minLen, _ := strconv.Atoi(r.URL.Query().Get("min"))
	filter := r.URL.Query().Get("filter")
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()

	res, err := s.eng.Sampler().Provider().ScanProcessStrings(ctx, uint32(pid64), minLen, filter, 400)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"strings": res})
}

func (s *Server) handleProcessHexDump(w http.ResponseWriter, r *http.Request) {
	pid64, _ := strconv.ParseUint(r.URL.Query().Get("pid"), 10, 32)
	addr := r.URL.Query().Get("addr")
	size, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
	dump, err := s.eng.Sampler().Provider().ReadProcessMemoryHex(uint32(pid64), addr, size)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, dump)
}

func (s *Server) handleThreadAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TID    uint32 `json:"tid"`
		Action string `json:"action"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.TID == 0 {
		writeErrResp(w, http.StatusBadRequest, "tid required")
		return
	}
	var err error
	if req.Action == "suspend" {
		err = s.eng.Sampler().Provider().SuspendThread(req.TID)
	} else {
		err = s.eng.Sampler().Provider().ResumeThread(req.TID)
	}
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleCloseHandle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID    uint32 `json:"pid"`
		Handle string `json:"handle"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.PID == 0 {
		writeErrResp(w, http.StatusBadRequest, "pid and handle required")
		return
	}
	if err := s.eng.Sampler().Provider().CloseRemoteHandle(req.PID, req.Handle); err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleSearchHandles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	matches, err := s.eng.Sampler().Provider().FindHandlesAndDLLs(ctx, q)
	if err != nil {
		writeErrResp(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"matches": matches})
}

func (s *Server) handleTogglePrivilege(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID       uint32 `json:"pid"`
		Privilege string `json:"privilege"`
		Enabled   bool   `json:"enabled"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.PID == 0 {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.eng.Sampler().Provider().SetProcessPrivilege(req.PID, req.Privilege, req.Enabled); err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleProcmonEvents(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 400
	}
	evs, total := s.procMon.Query(limit)
	writeJSONResp(w, map[string]any{
		"capturing": s.procMon.IsCapturing(),
		"total":     total,
		"events":    evs,
		"filter":    s.procMon.GetFilter(),
	})
}

func (s *Server) handleProcmonSummary(w http.ResponseWriter, _ *http.Request) {
	writeJSONResp(w, map[string]any{"summary": s.procMon.Summarize()})
}

func (s *Server) handleProcmonControl(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string                `json:"action"` // start, pause, clear, set_filter
		Filter *procmon.FilterConfig `json:"filter,omitempty"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return
	}
	switch req.Action {
	case "start":
		s.procMon.Start(context.Background())
	case "pause":
		s.procMon.Pause()
	case "clear":
		s.procMon.Clear()
	case "set_filter":
		if req.Filter != nil {
			s.procMon.SetFilter(*req.Filter)
		}
	}
	writeJSONResp(w, map[string]any{
		"ok":        true,
		"capturing": s.procMon.IsCapturing(),
		"filter":    s.procMon.GetFilter(),
	})
}

func (s *Server) handleSpikes(w http.ResponseWriter, r *http.Request) {
	st := s.eng.Sampler().Store()
	if st == nil {
		writeJSONResp(w, map[string]any{"culprits": []any{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()

	var target time.Time
	if atMs, err := strconv.ParseInt(r.URL.Query().Get("at_ms"), 10, 64); err == nil && atMs > 0 {
		target = time.UnixMilli(atMs)
	} else {
		peak, err := st.Peak(ctx, time.Now().Add(-30*time.Minute))
		if err != nil {
			writeErrResp(w, 500, err.Error())
			return
		}
		if peak == nil {
			writeJSONResp(w, map[string]any{"culprits": []any{}})
			return
		}
		target = peak.Timestamp
	}
	culprits, err := st.AttributeSpike(ctx, target, 4*time.Second)
	if err != nil {
		writeErrResp(w, 500, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{
		"timestamp": target,
		"culprits":  culprits,
	})
}

func (s *Server) handleGovernorEvents(w http.ResponseWriter, r *http.Request) {
	st := s.eng.Sampler().Store()
	if st == nil {
		writeJSONResp(w, map[string]any{"events": []any{}})
		return
	}
	evs, _ := st.ListEvents(r.Context(), 120)
	writeJSONResp(w, map[string]any{"events": evs})
}

func (s *Server) handleGovernorUpdate(w http.ResponseWriter, r *http.Request) {
	if profile := s.studio.status().Session; profile.Pending || profile.Live && profile.Active {
		writeErrResp(w, 409, "Stop the active profile first")
		return
	}
	var req struct {
		Action     string                  `json:"action"` // preset, set_dry_run, add_budget, remove_budget, add_kill, remove_kill, keep_awake
		Preset     string                  `json:"preset"` // off, gentle, balanced, strict
		DryRun     *bool                   `json:"dry_run"`
		Budget     *portable.AppBudgetRule `json:"budget,omitempty"`
		AppName    string                  `json:"app_name,omitempty"`
		KillTarget string                  `json:"kill_target,omitempty"`
		KeepAwake  *bool                   `json:"keep_awake"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return
	}

	if req.Action == "keep_awake" {
		if req.KeepAwake == nil {
			writeErrResp(w, 400, "keep_awake required")
			return
		}
		if err := s.eng.Sampler().Provider().SetKeepAwake(*req.KeepAwake); err != nil {
			writeErrResp(w, 500, err.Error())
			return
		}
		s.mu.Lock()
		s.keepAwake = *req.KeepAwake
		s.mu.Unlock()
		writeJSONResp(w, map[string]any{"ok": true, "keep_awake": req.KeepAwake})
		return
	}
	cfgCopy, err := s.eng.UpdateConfig(func(cfg *portable.Config) error {
		switch req.Action {
		case "set_dry_run":
			if req.DryRun == nil {
				return fmt.Errorf("dry_run required")
			}
			cfg.Governor.DryRun = *req.DryRun
		case "preset":
			switch req.Preset {
			case "off":
				cfg.Governor.Enabled = false
			case "gentle":
				cfg.Governor.Enabled = true
				cfg.Governor.HighCPUPercent = 92.0
				cfg.Governor.SustainedSeconds = 15
				cfg.Memory.TriggerUsedPercent = 92.0
			case "balanced":
				cfg.Governor.Enabled = true
				cfg.Governor.HighCPUPercent = 85.0
				cfg.Governor.SustainedSeconds = 8
				cfg.Memory.TriggerUsedPercent = 88.0
			case "strict":
				cfg.Governor.Enabled = true
				cfg.Governor.HighCPUPercent = 70.0
				cfg.Governor.SustainedSeconds = 4
				cfg.Memory.TriggerUsedPercent = 80.0
			default:
				return fmt.Errorf("unknown preset")
			}
		case "add_budget":
			if req.Budget == nil || strings.TrimSpace(req.Budget.AppMatch) == "" || req.Budget.MaxCPUPercent < 0 || req.Budget.MaxCPUPercent > 100 || (req.Budget.MaxCPUPercent == 0 && req.Budget.MaxMemoryMB == 0 && !req.Budget.EnforceEcoMode) {
				return fmt.Errorf("invalid application budget")
			}
			req.Budget.AppMatch = strings.TrimSpace(req.Budget.AppMatch)
			{
				replaced := false
				for i := range cfg.Governor.AppBudgets {
					if strings.EqualFold(cfg.Governor.AppBudgets[i].AppMatch, req.Budget.AppMatch) {
						cfg.Governor.AppBudgets[i] = *req.Budget
						replaced = true
						break
					}
				}
				if !replaced {
					cfg.Governor.AppBudgets = append(cfg.Governor.AppBudgets, *req.Budget)
				}
			}
		case "remove_budget":
			var kept []portable.AppBudgetRule
			for _, b := range cfg.Governor.AppBudgets {
				if !strings.EqualFold(b.AppMatch, req.AppName) {
					kept = append(kept, b)
				}
			}
			cfg.Governor.AppBudgets = kept
		case "add_kill":
			if strings.TrimSpace(req.KillTarget) == "" {
				return fmt.Errorf("process name required")
			}
			if strings.TrimSpace(req.KillTarget) != "" {
				cfg.Governor.BlockedProcesses = appendUnique(cfg.Governor.BlockedProcesses, strings.TrimSpace(req.KillTarget))
			}
		case "remove_kill":
			var kept []string
			for _, k := range cfg.Governor.BlockedProcesses {
				if !strings.EqualFold(k, req.KillTarget) {
					kept = append(kept, k)
				}
			}
			cfg.Governor.BlockedProcesses = kept
		default:
			return fmt.Errorf("unknown governor action")
		}
		return nil
	})
	if err != nil {
		writeErrResp(w, 500, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true, "config": cfgCopy, "governor": s.eng.Status()})
}

func (s *Server) handlePorts(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	ports, err := s.eng.Sampler().Provider().ListPorts(ctx)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ports": ports})
}

func (s *Server) handleFreePort(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Port uint16 `json:"port"`
		PID  uint32 `json:"pid"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return
	}
	prov := s.eng.Sampler().Provider()
	if req.PID > 4 {
		if err := prov.KillProcess(req.PID, false); err != nil {
			writeErrResp(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSONResp(w, map[string]any{"ok": true})
		return
	}
	ports, _ := prov.ListPorts(r.Context())
	for _, pb := range ports {
		if pb.LocalPort == req.Port && pb.PID > 4 {
			if err := prov.KillProcess(pb.PID, false); err != nil {
				writeErrResp(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	svcs, err := s.eng.Sampler().Provider().ListServices(ctx)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"services": svcs})
}

func (s *Server) handleServiceControl(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name   string `json:"name"`
		Action string `json:"action"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.Name == "" {
		writeErrResp(w, http.StatusBadRequest, "service name required")
		return
	}
	if err := s.eng.Sampler().Provider().ControlService(req.Name, req.Action); err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleStartup(w http.ResponseWriter, r *http.Request) {
	items, err := s.eng.Sampler().Provider().ListStartupItems(r.Context())
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"items": items})
}

func (s *Server) handleStartupToggle(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.ID == "" {
		writeErrResp(w, http.StatusBadRequest, "id required")
		return
	}
	if err := s.eng.Sampler().Provider().SetStartupItemEnabled(req.ID, req.Enabled); err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleScheduledTasks(w http.ResponseWriter, r *http.Request) {
	tasks, err := s.eng.Sampler().Provider().ListScheduledTasks(r.Context())
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"tasks": tasks})
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	users, err := s.eng.Sampler().Provider().ListUserSessions(r.Context())
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"users": users})
}

func (s *Server) handleInstalledApps(w http.ResponseWriter, r *http.Request) {
	apps, err := s.eng.Sampler().Provider().ListInstalledApps(r.Context())
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"apps": apps})
}

func (s *Server) handleDockerList(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	cli := docker.NewAuto()
	containers, err := cli.ListContainers(ctx, true, "")
	if err != nil {
		writeJSONResp(w, map[string]any{
			"reachable":  false,
			"endpoint":   cli.Endpoint(),
			"error":      err.Error(),
			"containers": []any{},
			"compose":    []any{},
		})
		return
	}
	writeJSONResp(w, map[string]any{
		"reachable":  true,
		"endpoint":   cli.Endpoint(),
		"containers": containers,
		"compose":    docker.GroupByCompose(containers),
	})
}

func (s *Server) handleDockerLogs(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	cli := docker.NewAuto()
	lines, err := cli.TailLogs(ctx, id, 200)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"lines": lines})
}

func (s *Server) handleHardware(w http.ResponseWriter, r *http.Request) {
	prov := s.eng.Sampler().Provider()
	hw, _ := prov.HardwareInfo(r.Context())
	sens, _ := prov.ReadSensors(r.Context())
	writeJSONResp(w, map[string]any{"hardware": hw, "sensors": sens})
}

func (s *Server) handleRiskScan(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	findings, err := toolkit.ScanSecurityRisks(ctx, s.eng.Sampler().Provider())
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"findings": findings})
}

// handleDetect runs the behavioral rules (MITRE-tagged, heuristic) over the live process list.
func (s *Server) handleDetect(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	procs, err := s.eng.Sampler().Provider().ListProcesses(ctx)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	rules, ruleErrs, custom := detect.AllRules(s.env.DataDir)
	findings := detect.Evaluate(procs, rules)
	buffered, _ := s.procMon.Query(2000) // newest captured events; empty while capture is off
	findings = append(findings, detect.EvaluateEvents(detectEvents(buffered, procs), rules)...)
	if findings == nil {
		findings = []detect.Finding{}
	}
	writeJSONResp(w, map[string]any{"findings": findings, "scanned": len(procs), "events_scanned": len(buffered),
		"custom_rules": custom, "rule_errors": ruleErrs, "rules_dir": detect.RulesDir(s.env.DataDir), "native_events": s.procMon.NativeSource(), "capturing": s.procMon.IsCapturing(), "native_error": s.procMon.NativeError(), "read_only": s.readOnly.Load(), "os": runtime.GOOS,
		"note": "Heuristic findings, not verdicts. Short-lived processes between samples are not seen."})
}

func (s *Server) handleCleanRAM(w http.ResponseWriter, r *http.Request) {
	rep, err := toolkit.CleanSystemRAM(r.Context(), s.eng.Sampler().Provider())
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	if st := s.eng.Sampler().Store(); st != nil {
		_ = st.RecordEvent(r.Context(), storage.GovernorEvent{
			Category:    "toolkit",
			ProcessName: "System",
			Action:      "ram_clean",
			Details:     fmt.Sprintf("Trimmed %d processes, reclaimed %d MiB", rep.TrimmedProcesses, rep.ReclaimedBytes/(1024*1024)),
		})
	}
	writeJSONResp(w, rep)
}

func (s *Server) handleDiskScan(w http.ResponseWriter, _ *http.Request) {
	writeJSONResp(w, map[string]any{"targets": toolkit.ScanDiskCleanup()})
}

func (s *Server) handleDiskClean(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets []string `json:"targets"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	files, freed := toolkit.ExecuteDiskCleanup(req.Targets)
	writeJSONResp(w, map[string]any{"deleted_files": files, "freed_bytes": freed})
}

func (s *Server) handleToolkitNet(w http.ResponseWriter, _ *http.Request) {
	writeJSONResp(w, map[string]any{"adapters": toolkit.ListNetworkAdapters()})
}

func (s *Server) handleFlushDNS(w http.ResponseWriter, _ *http.Request) {
	if err := s.eng.Sampler().Provider().FlushDNSCache(); err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true})
}

func (s *Server) handleTCPPing(w http.ResponseWriter, r *http.Request) {
	target := strings.TrimSpace(r.URL.Query().Get("target"))
	if target == "" {
		target = "1.1.1.1:443"
	}
	if !strings.Contains(target, ":") {
		target += ":443"
	}
	lat, err := toolkit.ProbeTCPPortLatency(target, 2500*time.Millisecond)
	if err != nil {
		writeErrResp(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"target": target, "latency_ms": float64(lat.Microseconds()) / 1000.0})
}

func (s *Server) handleAIExplain(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID uint32 `json:"pid"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil || req.PID == 0 {
		writeErrResp(w, http.StatusBadRequest, "pid required")
		return
	}
	cfg := s.eng.Config()

	var target hal.ProcessSnapshot
	if ws := s.eng.Sampler().Latest(); ws != nil {
		for _, p := range ws.Processes {
			if p.PID == req.PID {
				target = p
				break
			}
		}
	}
	if target.PID == 0 {
		target.PID = req.PID
	}
	ins, _ := s.eng.Sampler().Provider().InspectProcess(r.Context(), req.PID)
	cli := ai.NewClient(cfg.AI, cfg.General.Language)
	ans, _ := cli.ExplainProcess(r.Context(), target, ins)
	writeJSONResp(w, map[string]any{"reply": ans})
}

func (s *Server) handleAIAdvise(w http.ResponseWriter, r *http.Request) {
	cfg := s.eng.Config()

	ws := s.eng.Sampler().Latest()
	var culprits []storage.SpikeCulprit
	var events []storage.GovernorEvent
	if st := s.eng.Sampler().Store(); st != nil {
		events, _ = st.ListEvents(r.Context(), 20)
	}
	cli := ai.NewClient(cfg.AI, cfg.General.Language)
	ans, _ := cli.AdviseSystem(r.Context(), ws, culprits, events)
	writeJSONResp(w, map[string]any{"reply": ans})
}

func (s *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Language string             `json:"language"`
		Theme    string             `json:"theme"`
		AI       *portable.AIConfig `json:"ai,omitempty"`
	}
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeErrResp(w, http.StatusBadRequest, "invalid settings payload")
		return
	}
	cfgCopy, err := s.eng.UpdateConfig(func(cfg *portable.Config) error {
		if req.Language != "" {
			switch req.Language {
			case "tr", "en", "de", "fr", "es":
				cfg.General.Language = req.Language
			default:
				return fmt.Errorf("unknown language")
			}
		}
		if req.Theme != "" {
			switch req.Theme {
			case "dark", "light", "system":
				cfg.General.Theme = req.Theme
			default:
				return fmt.Errorf("unknown theme")
			}
		}
		if req.AI != nil {
			cfg.AI = *req.AI
		}
		return nil
	})
	if err != nil {
		writeErrResp(w, 500, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"ok": true, "config": cfgCopy})
}

func writeJSONResp(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func writeErrResp(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": msg})
}

func appendUnique(slice []string, item string) []string {
	for _, existing := range slice {
		if strings.EqualFold(existing, item) {
			return slice
		}
	}
	return append(slice, item)
}

// handleTriageCollect writes an evidence bundle (read-only collection, manifest with SHA-256)
// under <data>/triage/<UTC time>. Collection changes no system state, so it is allowed in
// read-only forensic mode.
func (s *Server) handleTriageCollect(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	dir := filepath.Join(s.env.DataDir, "triage", time.Now().UTC().Format("20060102T150405.000Z"))
	m, err := triage.Collect(ctx, s.eng.Sampler().Provider(), dir, s.env.IsElevated)
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	h, _ := triage.ManifestHash(dir)
	writeJSONResp(w, map[string]any{"dir": dir, "files": len(m.Files), "host": m.Host,
		"manifest_sha256": h, "limitations": m.Limitations})
}
