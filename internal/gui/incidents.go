package gui

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/huntandharden/OverTop/internal/core"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/storage"
)

// The in-memory recorder is independent of the dashboard stream. Keep only
// counters and identity, never command lines, paths, users or environment.
type sampleRow struct {
	PID           uint32
	Start         int64 `json:",string"`
	Name, App     string
	CPU           float64
	RAM           uint64
	IO            float64
	FG, Protected bool
}
type point struct {
	At             int64
	CPU, RAM, Disk float64
	Rows           []sampleRow `json:",omitempty"`
	Omitted        int
	Changes        []string `json:",omitempty"`
}
type capture struct {
	Marked int64
	Points []point
}
type studio struct {
	sync.Mutex
	recent  []point
	pending *capture
	saved   int64
	failed  bool
	profile session
}
type studioStatus struct {
	Marked, Saved int64
	Failed        bool
	Session       session
}

func (st *studio) status() studioStatus {
	st.Lock()
	defer st.Unlock()
	out := studioStatus{Saved: st.saved, Failed: st.failed, Session: st.profile}
	if st.pending != nil {
		out.Marked = st.pending.Marked
	}
	return out
}
func basicRow(p *hal.ProcessSnapshot) sampleRow {
	var start int64
	if !p.StartTime.IsZero() {
		start = p.StartTime.UnixNano()
	}
	return sampleRow{PID: p.PID, Name: p.Name, App: p.AppName, Start: start, CPU: p.CPUPercent, RAM: p.WorkingSetBytes, IO: p.IOReadPerSec + p.IOWritePerSec, FG: p.IsForeground, Protected: p.IsProtected || p.PID <= 4 || start == 0}
}
func (s *Server) processIndex(w http.ResponseWriter, r *http.Request) {
	ws := s.eng.Sampler().Latest()
	if ws == nil {
		writeErrResp(w, 503, "No sample")
		return
	}
	rows := make([]sampleRow, len(ws.Processes))
	for i := range ws.Processes {
		rows[i] = basicRow(&ws.Processes[i])
	}
	writeJSONResp(w, rows)
}

func (st *studio) record(ws *core.WorkspaceSnapshot, events []storage.GovernorEvent) *capture {
	sys := ws.System
	at := sys.Timestamp.UnixMilli()
	// At most about one retained sample per second even for a fast UI.
	if n := len(st.recent); n > 0 && at >= st.recent[n-1].At && at-st.recent[n-1].At < 950 && len(events) == 0 {
		return nil
	}
	count := min(1024, len(ws.Processes))
	pt := point{At: at, CPU: sys.CPUTotalPercent, RAM: sys.Memory.UsedPercent, Disk: sys.Disk.ReadBytesPerSec + sys.Disk.WriteBytesPerSec, Rows: make([]sampleRow, count), Omitted: len(ws.Processes) - count}
	for i := range ws.Processes[:count] {
		pt.Rows[i] = basicRow(&ws.Processes[i])
		if sys.ForegroundPID == pt.Rows[i].PID {
			pt.Rows[i].FG = true
		}
	}
	for _, ev := range events {
		mode := "live"
		if ev.DryRun {
			mode = "sim"
		}
		pt.Changes = append(pt.Changes, mode+" · "+ev.Category+" · "+ev.Action)
		if len(pt.Changes) == 16 {
			break
		}
	}
	if st.profile.Active && st.profile.Applied {
		pt.Changes = append(pt.Changes, "profile · priority")
	}
	for len(st.recent) > 0 && (len(st.recent) >= 80 || st.recent[0].At < at-60000 || st.recent[0].At > at) {
		st.recent[0] = point{}
		st.recent = st.recent[1:]
	}
	st.recent = append(st.recent, pt)
	if st.pending != nil {
		c := st.pending
		if at >= c.Marked && at <= c.Marked+15000 && len(c.Points) < 100 {
			c.Points = append(c.Points, pt)
		}
		if at >= c.Marked+15000 {
			st.pending = nil
			return c
		}
	}
	return nil
}
func (s *Server) observe(ws *core.WorkspaceSnapshot, events []storage.GovernorEvent) {
	if ws == nil || ws.System == nil {
		return
	}
	st := &s.studio
	st.Lock()
	if st.profile.Active || st.profile.Pending {
		s.advance(ws)
	}
	done := st.record(ws, events)
	st.Unlock()
	if done != nil {
		s.persist(done)
	}
}
func (s *Server) persist(c *capture) {
	store := s.eng.Sampler().Store()
	var b bytes.Buffer
	z, _ := gzip.NewWriterLevel(&b, gzip.BestSpeed)
	err := json.NewEncoder(z).Encode(c)
	if e := z.Close(); err == nil {
		err = e
	}
	if store == nil {
		err = errors.New("history unavailable")
	}
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		err = store.SaveIncident(ctx, c.Marked, b.Bytes())
	}
	s.studio.Lock()
	defer s.studio.Unlock()
	s.studio.failed = err != nil
	if err == nil {
		s.studio.saved = c.Marked
	}
}

// Finish a partially collected incident on a normal application exit.
func (s *Server) Finish() {
	s.stopProfile()
	s.studio.Lock()
	pending := s.studio.pending
	s.studio.pending = nil
	s.studio.Unlock()
	if pending != nil {
		s.persist(pending)
	}
}
func (s *Server) mark(w http.ResponseWriter, r *http.Request) {
	st := &s.studio
	st.Lock()
	defer st.Unlock()
	if s.eng.Sampler().Store() == nil || len(st.recent) == 0 {
		writeErrResp(w, 409, "No recording yet")
		return
	}
	if st.pending != nil {
		writeErrResp(w, 409, "Already recording")
		return
	}
	now := time.Now().UnixMilli()
	c := &capture{Marked: now}
	for _, pt := range st.recent {
		if pt.At >= now-60000 && pt.At <= now {
			c.Points = append(c.Points, pt)
		}
	}
	if len(c.Points) == 0 {
		writeErrResp(w, 409, "Sample unavailable")
		return
	}
	st.pending = c
	st.failed = false
	writeJSONResp(w, map[string]int64{"Marked": now})
}
func (s *Server) captureAt(ctx context.Context, id int64) (capture, error) {
	if id == 0 {
		s.studio.Lock()
		defer s.studio.Unlock()
		return capture{Marked: time.Now().UnixMilli(), Points: slices.Clone(s.studio.recent)}, nil
	}
	var c capture
	store := s.eng.Sampler().Store()
	if store == nil {
		return c, errors.New("history unavailable")
	}
	data, err := store.LoadIncident(ctx, id)
	if err != nil {
		return c, err
	}
	z, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return c, err
	}
	defer z.Close()
	decoded, err := io.ReadAll(io.LimitReader(z, 32<<20))
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(decoded, &c)
	return c, err
}

type candidate struct {
	Name    string
	PID     uint32
	CPU, IO float64
	RAM     uint64
	FG      bool
}
type findings struct {
	Points         []point
	Gaps, Omitted  int
	CPU, RAM, Disk float64
	Leaders        []candidate
}

func analyze(c capture) findings {
	type key struct {
		pid   uint32
		start int64
		name  string
	}
	all := map[key]*candidate{}
	out := findings{Points: make([]point, 0, len(c.Points))}
	var last int64
	for _, pt := range c.Points {
		if last != 0 && pt.At-last > 3500 {
			out.Gaps++
		}
		last = pt.At
		out.CPU = max(out.CPU, pt.CPU)
		out.Disk = max(out.Disk, pt.Disk)
		out.RAM = max(out.RAM, pt.RAM)
		out.Omitted += pt.Omitted
		for _, row := range pt.Rows {
			if row.PID <= 4 {
				continue
			}
			id := key{row.PID, row.Start, row.Name}
			v := all[id]
			if v == nil {
				v = &candidate{Name: row.Name, PID: row.PID}
				all[id] = v
			}
			v.CPU = max(v.CPU, row.CPU)
			v.RAM = max(v.RAM, row.RAM)
			v.IO = max(v.IO, row.IO)
			v.FG = v.FG || row.FG
		}
		pt.Rows = nil
		out.Points = append(out.Points, pt)
	}
	// Include leaders for each dimension, even if they used little CPU.
	pool := make([]*candidate, 0, len(all))
	for _, v := range all {
		pool = append(pool, v)
	}
	seen := map[*candidate]bool{}
	for _, score := range []func(*candidate) float64{
		func(v *candidate) float64 { return v.CPU }, func(v *candidate) float64 { return v.IO }, func(v *candidate) float64 { return float64(v.RAM) }, func(v *candidate) float64 {
			if v.FG {
				return 1
			}
			return 0
		},
	} {
		slices.SortFunc(pool, func(a, b *candidate) int {
			if score(a) > score(b) {
				return -1
			}
			if score(a) < score(b) {
				return 1
			}
			return int(a.PID) - int(b.PID)
		})
		for _, v := range pool[:min(3, len(pool))] {
			if score(v) > 0 && !seen[v] {
				seen[v] = true
				out.Leaders = append(out.Leaders, *v)
			}
		}
	}
	return out
}
func (s *Server) incidents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("id")
	var id int64
	if q != "" {
		v, err := strconv.ParseInt(q, 10, 64)
		if err != nil || v < 0 {
			writeErrResp(w, 400, "Invalid recording")
			return
		}
		id = v
	}
	c, err := s.captureAt(r.Context(), id)
	if err != nil {
		writeErrResp(w, 404, "Recording unavailable")
		return
	}
	var list []int64
	if store := s.eng.Sampler().Store(); store != nil {
		list, err = store.IncidentTimes(r.Context())
		if err != nil {
			writeErrResp(w, 500, "History unavailable")
			return
		}
	}
	writeJSONResp(w, map[string]any{"History": list, "Marked": c.Marked, "Data": analyze(c), "Status": s.studio.status()})
}
