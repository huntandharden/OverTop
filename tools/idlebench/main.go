// Command idlebench measures OverTop's idle cost against the project targets
// (< 1% of one CPU core on average, < 150 MB working set) on the current OS.
//
//	idlebench -bin ./overtop -duration 60s [-sse]   # starts a headless instance and measures its process tree
//	idlebench -pid 1234 -duration 60s               # attaches to a running instance (e.g. the desktop window;
//	                                                # on Windows the WebView2 children are counted too)
//
// CPU is the average over the window, as percent of ONE core, from cumulative CPU time.
// Memory is the peak of the summed working set (RSS) of the process tree.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/platform"
)

const (
	cpuTargetPct = 1.0
	memTargetMB  = 150.0
)

// tree returns pid and all descendants from one process listing.
func tree(procs []hal.ProcessSnapshot, root uint32) []hal.ProcessSnapshot {
	kids := map[uint32][]uint32{}
	by := map[uint32]hal.ProcessSnapshot{}
	for _, p := range procs {
		kids[p.PPID] = append(kids[p.PPID], p.PID)
		by[p.PID] = p
	}
	var out []hal.ProcessSnapshot
	seen := map[uint32]bool{}
	var walk func(uint32)
	walk = func(id uint32) {
		if seen[id] {
			return
		}
		seen[id] = true
		if p, ok := by[id]; ok {
			out = append(out, p)
		}
		for _, k := range kids[id] {
			walk(k)
		}
	}
	walk(root)
	return out
}

// ProcStat is one process of the tree at the end of the window.
type ProcStat struct {
	Name         string
	PID          uint32
	CPUPercent   float64 // average over the window, percent of one core
	WorkingSetMB float64 // includes pages shared with other processes (summing overcounts)
	PrivateMB    float64 // private bytes (commit); what Process Explorer calls Private Bytes
}

// Result of one measurement window.
type Result struct {
	CPUPercentOfOneCore float64
	PeakWorkingSetMB    float64
	PeakPrivateMB       float64
	Processes           int
	Breakdown           []ProcStat
}

func (r Result) Pass() bool {
	return r.CPUPercentOfOneCore < cpuTargetPct && r.PeakWorkingSetMB < memTargetMB
}

// summarize computes the window result from cumulative CPU ns at start/end and the peak RSS.
func summarize(cpuStartNs, cpuEndNs uint64, wall time.Duration, peakBytes uint64, n int) Result {
	var pct float64
	if wall > 0 && cpuEndNs >= cpuStartNs {
		pct = float64(cpuEndNs-cpuStartNs) / float64(wall.Nanoseconds()) * 100
	}
	return Result{CPUPercentOfOneCore: pct, PeakWorkingSetMB: float64(peakBytes) / (1 << 20), Processes: n}
}

func privateSum(ps []hal.ProcessSnapshot) (n uint64) {
	for _, p := range ps {
		n += p.PrivateBytes
	}
	return
}

func cpuNs(ps []hal.ProcessSnapshot) (ns, ws uint64) {
	for _, p := range ps {
		ns += p.CPUTimeUserNs + p.CPUTimeKernelNs
		ws += p.WorkingSetBytes
	}
	return
}

func measure(ctx context.Context, prov hal.Provider, pid uint32, d time.Duration) (Result, error) {
	list := func() ([]hal.ProcessSnapshot, error) {
		all, err := prov.ListProcesses(ctx)
		if err != nil {
			return nil, err
		}
		return tree(all, pid), nil
	}
	first, err := list()
	if err != nil || len(first) == 0 {
		return Result{}, fmt.Errorf("process %d not found (%v)", pid, err)
	}
	startNs, _ := cpuNs(first)
	startCPU := map[uint32]uint64{}
	for _, p := range first {
		startCPU[p.PID] = p.CPUTimeUserNs + p.CPUTimeKernelNs
	}
	var lastTree []hal.ProcessSnapshot
	var peakPriv uint64
	t0 := time.Now()
	var peak uint64
	var lastNs uint64 = startNs
	n := len(first)
	for time.Since(t0) < d {
		select {
		case <-ctx.Done():
			return Result{}, ctx.Err()
		case <-time.After(2 * time.Second):
		}
		cur, err := list()
		if err != nil || len(cur) == 0 {
			return Result{}, fmt.Errorf("process tree vanished during measurement")
		}
		lastTree = cur
		if pv := privateSum(cur); pv > peakPriv {
			peakPriv = pv
		}
		ns, ws := cpuNs(cur)
		if ns > lastNs {
			lastNs = ns
		}
		if ws > peak {
			peak = ws
		}
		if len(cur) > n {
			n = len(cur)
		}
	}
	wall := time.Since(t0)
	r := summarize(startNs, lastNs, wall, peak, n)
	r.PeakPrivateMB = float64(peakPriv) / (1 << 20)
	for _, p := range lastTree {
		st := ProcStat{Name: p.Name, PID: p.PID, WorkingSetMB: float64(p.WorkingSetBytes) / (1 << 20), PrivateMB: float64(p.PrivateBytes) / (1 << 20)}
		if base, ok := startCPU[p.PID]; ok && wall > 0 {
			if now := p.CPUTimeUserNs + p.CPUTimeKernelNs; now >= base {
				st.CPUPercent = float64(now-base) / float64(wall.Nanoseconds()) * 100
			}
		}
		r.Breakdown = append(r.Breakdown, st)
	}
	sort.Slice(r.Breakdown, func(i, j int) bool { return r.Breakdown[i].PrivateMB > r.Breakdown[j].PrivateMB })
	return r, nil
}

// attachSSE opens the UI event stream the way a window would (ticket -> cookie -> /api/stream).
func attachSSE(ctx context.Context, url string) {
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Jar: jar}
	if resp, err := cl.Get(url); err == nil {
		resp.Body.Close()
	}
	base := url
	if i := strings.Index(url, "/?"); i > 0 {
		base = url[:i]
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", base+"/api/stream?view=overview", nil)
	if resp, err := cl.Do(req); err == nil {
		go func() { defer resp.Body.Close(); io.Copy(io.Discard, resp.Body) }()
	}
}

func main() {
	bin := flag.String("bin", "", "overtop binary to start headless")
	pid := flag.Int("pid", 0, "attach to a running overtop PID instead")
	dur := flag.Duration("duration", 60*time.Second, "measurement window")
	warm := flag.Duration("warmup", 10*time.Second, "settle time before measuring")
	sse := flag.Bool("sse", true, "with -bin: keep a UI event stream open like a real window")
	port := flag.Int("port", 18998, "preview port for -bin")
	flag.Parse()
	if (*bin == "") == (*pid == 0) {
		fmt.Fprintln(os.Stderr, "give exactly one of -bin or -pid")
		os.Exit(2)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	prov := platform.New()
	defer prov.Close()

	target := uint32(*pid)
	if *bin != "" {
		dir, _ := os.MkdirTemp("", "idlebench")
		defer os.RemoveAll(dir)
		cmd := exec.CommandContext(ctx, *bin, "--portable", "--data-dir", dir, "--preview-port", fmt.Sprint(*port))
		out, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			fmt.Fprintln(os.Stderr, "start:", err)
			os.Exit(1)
		}
		defer func() { cancel(); cmd.Wait() }()
		target = uint32(cmd.Process.Pid)
		buf := make([]byte, 512)
		n, _ := out.Read(buf)
		if *sse {
			if line := strings.TrimSpace(strings.TrimPrefix(string(buf[:n]), "OVERTOP_UI_URL=")); strings.HasPrefix(line, "http") {
				attachSSE(ctx, strings.Fields(line)[0])
			}
		}
		go io.Copy(io.Discard, out)
	}
	time.Sleep(*warm)
	tBefore := threadSnapshot(target)
	r, err := measure(ctx, prov, target, *dur)
	if err == nil {
		printThreads(tBefore, threadSnapshot(target), *dur)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "measure:", err)
		os.Exit(1)
	}
	verdict := "PASS"
	if !r.Pass() {
		verdict = "FAIL"
	}
	fmt.Printf("per process (sorted by private MB):\n")
	for _, b := range r.Breakdown {
		fmt.Printf("  %-28s pid %-6d cpu %5.2f%%  private %6.1f MB  working set %6.1f MB\n", b.Name, b.PID, b.CPUPercent, b.PrivateMB, b.WorkingSetMB)
	}
	fmt.Printf("sum of private bytes at peak: %.1f MB (working-set sum counts shared pages once per process, so it overstates)\n", r.PeakPrivateMB)
	fmt.Printf("idle cost over %s (%d process(es) in tree)\n  CPU  : %.2f%% of one core (target < %.0f%%)\n  RAM  : %.1f MB peak working set (target < %.0f MB)\n  => %s\n",
		*dur, r.Processes, r.CPUPercentOfOneCore, cpuTargetPct, r.PeakWorkingSetMB, memTargetMB, verdict)
	if !r.Pass() {
		os.Exit(1)
	}
}
