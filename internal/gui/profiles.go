package gui

import (
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/portable"
)

// Profiles only target one chosen process lifetime. The persistent Governor
// configuration is never rewritten. Simulation and intervention share the rule.
type rule struct {
	Kind      string
	Name      string
	Threshold float64
	Seconds   int
}
type profileRequest struct {
	rule
	Action  string
	Marked  int64
	PID     uint32
	Start   int64 `json:",string"`
	Minutes int
	Confirm bool
}
type windowStats struct {
	Count                int
	CPU, Target, IO, RAM float64
}

func (v *windowStats) add(cpu, mem float64, row sampleRow) {
	v.Count++
	n := float64(v.Count)
	v.CPU += (cpu - v.CPU) / n
	v.RAM += (mem - v.RAM) / n
	v.Target += (row.CPU - v.Target) / n
	v.IO += (row.IO - v.IO) / n
}

type session struct {
	Active, Live, Applied, Pending bool
	Kind, Name, Result             string
	PID                            uint32
	Until                          int64
	Hits                           int
	Before, During                 windowStats
	request                        profileRequest
	gate                           gate
	timer                          *time.Timer
}
type gate struct {
	since, last int64
	on          bool
}

func (g *gate) step(at int64, eligible bool, seconds int) bool {
	if !eligible {
		*g = gate{}
		return false
	}
	if g.last == 0 || at-g.last > 3500 || at < g.last {
		g.since = at
		g.on = false
	}
	g.last = at
	g.on = at-g.since >= int64(seconds)*1000
	return g.on
}
func (r rule) valid() bool {
	switch r.Kind {
	case "game", "meeting", "dev", "ai", "video", "battery":
	default:
		return false
	}
	return strings.TrimSpace(r.Name) != "" && len(r.Name) <= 512 && r.Threshold >= 0.1 && r.Threshold <= 100 && r.Seconds >= 1 && r.Seconds <= 60
}
func shielded(name, app string, cfg portable.Config) bool {
	for _, list := range [][]string{cfg.Governor.ExemptApps, cfg.Rescue.ShieldedProcesses} {
		for _, e := range list {
			base := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e)), ".exe")
			if base != "" && (base == strings.TrimSuffix(strings.ToLower(name), ".exe") || strings.EqualFold(base, app)) {
				return true
			}
		}
	}
	return false
}

type replayResult struct {
	Samples, Matched, Excluded, Hits, Gaps, Missing int
	ActiveMS                                        int64
	First, Last                                     int64
	Processes                                       int
}

func replay(c capture, r rule, cfg portable.Config) replayResult {
	type identity struct {
		pid   uint32
		start int64
	}
	gates := map[identity]gate{}
	var out replayResult
	for _, pt := range c.Points {
		if out.Samples == 0 {
			out.First = pt.At
		} else if pt.At-out.Last > 3500 {
			out.Gaps++
		}
		out.Samples++
		out.Missing += pt.Omitted
		active := false
		for _, row := range pt.Rows {
			if !strings.EqualFold(row.Name, r.Name) {
				continue
			}
			out.Matched++
			blocked := row.FG || row.Protected || row.Start == 0 || shielded(row.Name, row.App, cfg)
			if blocked {
				out.Excluded++
			}
			id := identity{row.PID, row.Start}
			g := gates[id]
			if g.last != out.Last || pt.At-g.last > 3500 {
				g = gate{}
			}
			was := g.on
			if g.step(pt.At, !blocked && row.CPU >= r.Threshold, r.Seconds) {
				if !was {
					out.Hits++
				} else {
					active = true
				}
			}
			gates[id] = g
		}
		if active {
			out.ActiveMS += pt.At - out.Last
		}
		out.Last = pt.At
	}
	out.Processes = len(gates)
	return out
}

// The Windows implementation compares identity and priority on the same
// handle before changing it. Other platforms can still observe and replay.
type reversiblePriority interface {
	ProfilePriority(pid uint32, start int64, restore bool) error
}

func (s *Server) releaseProfile(reason string) {
	p := &s.studio.profile
	if p.timer != nil {
		p.timer.Stop()
	}
	p.Active = false
	if p.Applied {
		v, ok := s.eng.Sampler().Provider().(reversiblePriority)
		if !ok || v.ProfilePriority(p.PID, p.request.Start, true) != nil {
			p.Result = "pending"
			p.Pending = true
			return
		}
		p.Applied = false
		p.Pending = false
	}
	p.Result = reason
}
func (s *Server) stopProfile() {
	s.studio.Lock()
	defer s.studio.Unlock()
	if s.studio.profile.Active || s.studio.profile.Pending {
		s.releaseProfile("stopped")
	}
}
func (s *Server) advance(ws *core.WorkspaceSnapshot) {
	p := &s.studio.profile
	if p.Pending {
		s.releaseProfile("stopped")
		return
	}
	req := p.request
	t := ws.System.Timestamp.UnixMilli()
	if t >= p.Until {
		s.releaseProfile("expired")
		return
	}
	cfg := s.eng.Config()
	if p.Live && cfg.Governor.Enabled && !cfg.Governor.DryRun {
		s.releaseProfile("conflict")
		return
	}
	for i := range ws.Processes {
		v := &ws.Processes[i]
		if v.PID != p.PID {
			continue
		}
		row := basicRow(v)
		if row.Start != req.Start || row.Name != req.Name {
			break
		}
		p.During.add(ws.System.CPUTotalPercent, ws.System.Memory.UsedPercent, row)
		if row.Protected || row.FG || ws.System.ForegroundPID == p.PID || shielded(row.Name, v.AppName, cfg) {
			s.releaseProfile("protected")
			return
		}
		was := p.gate.on
		on := p.gate.step(t, row.CPU >= req.Threshold, req.Seconds)
		if on && !was {
			p.Hits++
		}
		if p.Live && on != p.Applied {
			v, ok := s.eng.Sampler().Provider().(reversiblePriority)
			if !ok || v.ProfilePriority(p.PID, req.Start, !on) != nil {
				s.releaseProfile("failed")
				return
			}
			p.Applied = on
		}
		return
	}
	s.releaseProfile("gone")
}
func (s *Server) profiles(w http.ResponseWriter, r *http.Request) {
	var req profileRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		writeErrResp(w, 400, "Invalid request")
		return
	}
	if req.Action == "stop" {
		s.stopProfile()
		writeJSONResp(w, s.studio.status())
		return
	}
	if !req.valid() {
		writeErrResp(w, 400, "Invalid profile")
		return
	}
	cfg := s.eng.Config()
	if req.Action == "replay" {
		c, err := s.captureAt(r.Context(), req.Marked)
		if err != nil {
			writeErrResp(w, 404, "Recording unavailable")
			return
		}
		writeJSONResp(w, replay(c, req.rule, cfg))
		return
	}
	live := req.Action == "apply"
	if (!live && req.Action != "watch") || req.Minutes < 1 || req.Minutes > 60 || req.Start <= 0 || req.PID <= 4 || req.PID == uint32(os.Getpid()) {
		writeErrResp(w, 400, "Invalid session")
		return
	}
	if live {
		_, ok := s.eng.Sampler().Provider().(reversiblePriority)
		if !ok || !req.Confirm || r.Header.Get("X-OverTop-Token") != s.token || cfg.Governor.Enabled && !cfg.Governor.DryRun || s.eng.Status().PendingRestores > 0 {
			writeErrResp(w, 409, "Use observation mode or stop active rules")
			return
		}
	}
	st := &s.studio
	st.Lock()
	defer st.Unlock()
	if st.profile.Active || st.profile.Pending {
		writeErrResp(w, 409, "Profile already running")
		return
	}
	ws := s.eng.Sampler().Latest()
	found := false
	if ws != nil && ws.System != nil && time.Since(ws.System.Timestamp) < 6*time.Second {
		for i := range ws.Processes {
			v := &ws.Processes[i]
			row := basicRow(v)
			if row.PID == req.PID && row.Start == req.Start && row.Name == req.Name && !row.FG && row.PID != ws.System.ForegroundPID && !row.Protected && !shielded(v.Name, v.AppName, cfg) && (!live || v.Priority == hal.PriorityNormal) {
				found = true
				break
			}
		}
	}
	if !found {
		writeErrResp(w, 409, "Process protected, foreground or unavailable")
		return
	}
	duration := time.Duration(req.Minutes) * time.Minute
	p := session{Active: true, Live: live, PID: req.PID, Kind: req.Kind, Name: req.Name, request: req, Until: time.Now().Add(duration).UnixMilli()}
	for _, pt := range st.recent {
		for _, v := range pt.Rows {
			if v.PID == req.PID && v.Start == req.Start {
				p.Before.add(pt.CPU, pt.RAM, v)
				break
			}
		}
	}
	p.timer = time.AfterFunc(duration, func() {
		st.Lock()
		defer st.Unlock()
		if st.profile.Active && st.profile.Until == p.Until {
			s.releaseProfile("expired")
		}
	})
	st.profile = p
	writeJSONResp(w, p)
}
