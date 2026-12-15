package gui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/bootlog"
	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/dump"
	"github.com/huntandharden/OverTop/internal/export"
	"github.com/huntandharden/OverTop/internal/gpuproc"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/procmon"
	"github.com/huntandharden/OverTop/internal/reputation"
	"github.com/huntandharden/OverTop/internal/scan"
	"github.com/huntandharden/OverTop/internal/snapshot"
	"github.com/huntandharden/OverTop/internal/storage"
	"github.com/huntandharden/OverTop/internal/triage"
)

// roSafePaths are POST endpoints that change no system state (they only write files under
// the data directory or read), so forensic read-only mode keeps them available.
var roSafePaths = map[string]bool{
	"/api/ui/visibility":  true,
	"/api/triage/collect": true,
	"/api/snapshot/save":  true,
	"/api/snapshot/diff":  true,
	"/api/scan":           true,
	"/api/reputation":     true,
	"/api/triage/verify":  true,
	"/api/process/dump":   true,
	"/api/bootlog":        true,
	"/api/export":         true, // remote destinations are refused in read-only mode by the handler
}

var snapNameRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{3}Z\.json$`)

func (s *Server) snapDir() string { return filepath.Join(s.env.DataDir, "snapshots") }

func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(v); err != nil {
		writeErrResp(w, http.StatusBadRequest, "invalid request")
		return false
	}
	return true
}

func (s *Server) handleSnapshotSave(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cur := snapshot.Capture(ctx, s.eng.Sampler().Provider())
	raw, err := json.MarshalIndent(cur, "", "  ")
	if err == nil {
		err = os.MkdirAll(s.snapDir(), 0o700)
	}
	name := time.Now().UTC().Format("20060102T150405.000Z") + ".json"
	if err == nil {
		err = os.WriteFile(filepath.Join(s.snapDir(), name), raw, 0o600)
	}
	if err != nil {
		writeErrResp(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"name": name, "errors": cur.Errors})
}

func (s *Server) handleSnapshotList(w http.ResponseWriter, r *http.Request) {
	ents, _ := os.ReadDir(s.snapDir())
	names := []string{}
	for _, e := range ents {
		if snapNameRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	writeJSONResp(w, map[string]any{"snapshots": names})
}

func (s *Server) handleSnapshotDiff(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if !snapNameRe.MatchString(req.Name) { // blocks path traversal
		writeErrResp(w, http.StatusBadRequest, "invalid snapshot name")
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.snapDir(), req.Name))
	if err != nil {
		writeErrResp(w, http.StatusNotFound, "snapshot not found")
		return
	}
	var base snapshot.Snapshot
	if json.Unmarshal(raw, &base) != nil {
		writeErrResp(w, http.StatusInternalServerError, "snapshot file is corrupt")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	cur := snapshot.Capture(ctx, s.eng.Sampler().Provider())
	changes := snapshot.Diff(&base, cur)
	if changes == nil {
		changes = []snapshot.Change{}
	}
	writeJSONResp(w, map[string]any{"changes": changes, "baseline_at": base.TakenAt, "errors": cur.Errors})
}

// handleExport sends detections or the audit log as ECS/OCSF NDJSON. A bare file name is
// written under <data>/exports; http(s) and syslog destinations are refused in read-only mode.
func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind   string `json:"kind"`   // detections | audit
		Format string `json:"format"` // ecs | ocsf
		Dest   string `json:"dest"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if (req.Kind != "detections" && req.Kind != "audit") || (req.Format != "ecs" && req.Format != "ocsf") || strings.TrimSpace(req.Dest) == "" {
		writeErrResp(w, http.StatusBadRequest, "kind, format and dest are required")
		return
	}
	dest := strings.TrimSpace(req.Dest)
	remote := strings.HasPrefix(dest, "http://") || strings.HasPrefix(dest, "https://") || strings.HasPrefix(dest, "syslog+")
	if remote && s.readOnly.Load() {
		writeErrResp(w, http.StatusForbidden, "read-only forensic mode: remote export is disabled")
		return
	}
	if !remote { // never let the UI write outside the data directory
		dir := filepath.Join(s.env.DataDir, "exports")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			writeErrResp(w, http.StatusInternalServerError, err.Error())
			return
		}
		dest = filepath.Join(dir, filepath.Base(filepath.ToSlash(dest)))
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	host, _ := os.Hostname()
	var docs []export.Doc
	if req.Kind == "detections" {
		procs, err := s.eng.Sampler().Provider().ListProcesses(ctx)
		if err != nil {
			writeErrResp(w, http.StatusInternalServerError, err.Error())
			return
		}
		now := time.Now()
		rules, _, _ := detect.AllRules(s.env.DataDir)
		for _, f := range detect.Evaluate(procs, rules) {
			if req.Format == "ocsf" {
				docs = append(docs, export.OCSFFromFinding(f, host, now))
			} else {
				docs = append(docs, export.FromFinding(f, host, now))
			}
		}
	} else {
		st := s.eng.Sampler().Store()
		if st == nil {
			writeErrResp(w, http.StatusServiceUnavailable, "audit store unavailable")
			return
		}
		evs, err := st.ListEvents(ctx, 1000)
		if err != nil {
			writeErrResp(w, http.StatusInternalServerError, err.Error())
			return
		}
		for _, e := range evs {
			if req.Format == "ocsf" {
				docs = append(docs, export.OCSFFromGovernorEvent(e, host))
			} else {
				docs = append(docs, export.FromGovernorEvent(e, host))
			}
		}
	}
	if err := export.Send(ctx, dest, docs); err != nil {
		writeErrResp(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"count": len(docs), "dest": dest})
}

// resolveTarget accepts a PID or a file path and returns an executable/file path.
func (s *Server) resolveTarget(ctx context.Context, target string) (string, bool) {
	target = strings.TrimSpace(target)
	if pid, err := strconv.ParseUint(target, 10, 32); err == nil {
		procs, err := s.eng.Sampler().Provider().ListProcesses(ctx)
		if err != nil {
			return "", false
		}
		for _, p := range procs {
			if p.PID == uint32(pid) && p.ExePath != "" {
				return p.ExePath, true
			}
		}
		return "", false
	}
	return target, target != ""
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules  string `json:"rules"`  // JSON rule file content
		Target string `json:"target"` // PID or path
	}
	if !decodeBody(w, r, &req) {
		return
	}
	scanFile, err := scan.ParseAny([]byte(req.Rules)) // JSON rules or YARA source
	if err != nil {
		writeErrResp(w, http.StatusBadRequest, err.Error())
		return
	}
	path, ok := s.resolveTarget(r.Context(), req.Target)
	if !ok {
		writeErrResp(w, http.StatusBadRequest, "target not found (PID has no visible executable path, or path empty)")
		return
	}
	ms, err := scanFile(path)
	if err != nil {
		writeErrResp(w, http.StatusBadRequest, err.Error())
		return
	}
	if ms == nil {
		ms = []scan.Match{}
	}
	writeJSONResp(w, map[string]any{"path": path, "matches": ms})
}

func (s *Server) handleReputation(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Target string `json:"target"`
		Online bool   `json:"online"` // sends only the SHA-256 to VirusTotal; needs VT_API_KEY
	}
	if !decodeBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	path, ok := s.resolveTarget(ctx, req.Target)
	if !ok {
		writeErrResp(w, http.StatusBadRequest, "target not found")
		return
	}
	sum, err := reputation.HashFile(path)
	if err != nil {
		writeErrResp(w, http.StatusBadRequest, err.Error())
		return
	}
	out := map[string]any{"path": path, "sha256": sum}
	if st := s.eng.Sampler().Store(); st != nil {
		if first, isNew, err := st.NoteBinary(ctx, sum, path, time.Now()); err == nil {
			out["first_seen"] = first
			out["new_on_machine"] = isNew
		}
	}
	if req.Online {
		if v, err := reputation.LookupVirusTotal(ctx, "https://www.virustotal.com", sum); err != nil {
			out["online_error"] = err.Error()
		} else {
			out["online"] = v
		}
	}
	writeJSONResp(w, out)
}

// handleTriageVerify re-hashes every file of a bundle under <data>/triage and reports mismatches.
func (s *Server) handleTriageVerify(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	if !triageNameRe.MatchString(req.Name) { // blocks path traversal
		writeErrResp(w, http.StatusBadRequest, "invalid bundle name")
		return
	}
	dir := filepath.Join(s.env.DataDir, "triage", req.Name)
	problems, err := triage.Verify(dir)
	if err != nil {
		writeErrResp(w, http.StatusBadRequest, err.Error())
		return
	}
	h, _ := triage.ManifestHash(dir)
	if problems == nil {
		problems = []string{}
	}
	writeJSONResp(w, map[string]any{"ok": len(problems) == 0, "problems": problems, "manifest_sha256": h})
}

func (s *Server) handleTriageList(w http.ResponseWriter, r *http.Request) {
	ents, _ := os.ReadDir(filepath.Join(s.env.DataDir, "triage"))
	names := []string{}
	for _, e := range ents {
		if e.IsDir() && triageNameRe.MatchString(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	writeJSONResp(w, map[string]any{"bundles": names})
}

var triageNameRe = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}\.[0-9]{3}Z$`)

// handleProcessDump writes a memory dump to <data>/dumps. No OverTop-level admin gate (the
// OS decides which processes this account can open); every dump is audit-logged, and
// credential-store processes need an explicit second confirmation.
func (s *Server) handleProcessDump(w http.ResponseWriter, r *http.Request) {
	var req struct {
		PID              uint32 `json:"pid"`
		Kind             string `json:"kind"` // mini | full
		ConfirmSensitive bool   `json:"confirm_sensitive"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	name := ""
	if procs, err := s.eng.Sampler().Provider().ListProcesses(ctx); err == nil {
		for _, p := range procs {
			if p.PID == req.PID {
				name = p.Name
			}
		}
	}
	if name == "" {
		writeErrResp(w, http.StatusNotFound, "process not found")
		return
	}
	if dump.Sensitive(name) && !req.ConfirmSensitive {
		writeErrResp(w, http.StatusConflict, "sensitive process: this dump contains machine-wide credentials; resend with confirm_sensitive=true")
		return
	}
	path, size, err := dump.Write(filepath.Join(s.env.DataDir, "dumps"), req.PID, name, dump.Kind(req.Kind))
	outcome := "ok"
	if err != nil {
		outcome = "failed: " + err.Error() // includes the exact Windows error and likely cause
	}
	if st := s.eng.Sampler().Store(); st != nil {
		_ = st.RecordEvent(r.Context(), storage.GovernorEvent{Category: "manual", PID: req.PID, ProcessName: name,
			Action: "memory_dump", Details: fmt.Sprintf("kind=%s sensitive=%v result=%s path=%s", req.Kind, dump.Sensitive(name), outcome, path)})
	}
	if err != nil {
		code := http.StatusBadRequest
		if errors.Is(err, dump.ErrUnsupported) {
			code = http.StatusNotImplemented
		}
		var diag *dump.Diagnosis
		if errors.As(err, &diag) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": err.Error(), "diagnosis": diag})
			return
		}
		writeErrResp(w, code, err.Error())
		return
	}
	writeJSONResp(w, map[string]any{"path": path, "bytes": size, "process": name})
}

// handleBootLog returns what the OS itself logged about the last boot (read-only).
func (s *Server) handleBootLog(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	writeJSONResp(w, bootlog.Collect(ctx))
}

// detectEvents adapts captured Procmon events to Sigma event categories. Image is resolved
// from the live process list so "Image|endswith: \\winword.exe" style rules work.
func detectEvents(evs []procmon.Event, procs []hal.ProcessSnapshot) []detect.Event {
	exe := map[uint32]string{}
	for _, p := range procs {
		if p.ExePath != "" {
			exe[p.PID] = p.ExePath
		}
	}
	var out []detect.Event
	for _, e := range evs {
		img := exe[e.PID]
		if img == "" {
			img = e.ProcessName
		}
		fields := map[string]string{"Image": img}
		cat := ""
		switch {
		case e.Category == procmon.CatNetwork && strings.HasPrefix(e.Operation, "DNS "):
			cat, fields["QueryName"] = "dns_query", e.Path
		case e.Category == procmon.CatNetwork:
			cat = "network_connection"
			host, port := e.Path, ""
			if i := strings.LastIndex(e.Path, ":"); i > 0 {
				host, port = strings.Trim(e.Path[:i], "[]"), e.Path[i+1:]
			}
			fields["DestinationIp"], fields["DestinationPort"] = host, port
		case e.Category == procmon.CatFileSystem:
			cat, fields["TargetFilename"] = "file_event", e.Path
		case e.Category == procmon.CatRegistry:
			cat, fields["TargetObject"] = "registry_set", e.Path
		case e.Category == procmon.CatProcess && e.Operation == "Image Load":
			cat, fields["ImageLoaded"] = "image_load", e.Path
		default:
			continue
		}
		out = append(out, detect.Event{Category: cat, PID: e.PID, Process: e.ProcessName, Fields: fields})
	}
	return out
}

// handleProcessGPU reports per-process GPU usage. It runs only when the UI asks
// (the GPU panel is open), never on the sampling tick, to keep idle cost low.
func (s *Server) handleProcessGPU(w http.ResponseWriter, r *http.Request) {
	prov, ok := s.eng.Sampler().Provider().(hal.ProcessGPUProvider)
	if !ok {
		writeJSONResp(w, map[string]any{"supported": false, "procs": []gpuproc.Proc{}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	procs, err := prov.ProcessGPU(ctx)
	if err != nil {
		writeJSONResp(w, map[string]any{"supported": true, "error": err.Error(), "procs": []gpuproc.Proc{}})
		return
	}
	if len(procs) > 50 {
		procs = procs[:50]
	}
	writeJSONResp(w, map[string]any{"supported": true, "procs": procs})
}
