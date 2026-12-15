// Package bootlog answers "what happened during the last boot" without a driver: it reads
// what the operating system already logged (Windows event log via wevtutil, Linux journal
// or kernel ring buffer, macOS unified log). Unlike Procmon boot logging it cannot see
// file/registry activity that was never logged; it shows the system's own record of
// errors, warnings, service failures and boot-time performance events.
package bootlog

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Entry struct {
	Time    time.Time `json:"time"`
	Source  string    `json:"source"`
	Level   string    `json:"level"` // critical, error, warning, info
	ID      string    `json:"id,omitempty"`
	Message string    `json:"message"`
}

type Report struct {
	OS        string    `json:"os"`
	BootTime  time.Time `json:"boot_time,omitempty"`
	Entries   []Entry   `json:"entries"`
	Notes     []string  `json:"notes,omitempty"`
	Collector string    `json:"collector"`
}

const maxEntries = 400

// Collect gathers boot-time problems for the current OS. Missing tools are reported in
// Notes, never fatal.
func Collect(ctx context.Context) *Report {
	r := &Report{OS: runtime.GOOS}
	switch runtime.GOOS {
	case "windows":
		collectWindows(ctx, r)
	case "linux":
		collectLinux(ctx, r)
	case "darwin":
		collectDarwin(ctx, r)
	default:
		r.Notes = append(r.Notes, "boot log is not implemented on "+runtime.GOOS)
	}
	sort.SliceStable(r.Entries, func(i, j int) bool { return r.Entries[i].Time.Before(r.Entries[j].Time) })
	if len(r.Entries) > maxEntries {
		r.Notes = append(r.Notes, fmt.Sprintf("showing the first %d of %d entries", maxEntries, len(r.Entries)))
		r.Entries = r.Entries[:maxEntries]
	}
	if r.Entries == nil {
		r.Entries = []Entry{}
	}
	return r
}

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %v %s", name, err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// ---- Windows (UNVERIFIED on a real host: parser tested with synthetic XML only) ----

// Event IDs: 12 Kernel-General OS start; System log: 41 unexpected reboot, 6008 unexpected
// shutdown, 7000/7001/7009/7011/7023/7024/7031/7034 service start/crash failures,
// 1074 planned restart; Diagnostics-Performance/Operational 100-110 boot/shutdown degradation.
const winSystemCond = `((Level>=1 and Level<=3) or EventID=41 or EventID=6008 or EventID=1074)`

type winEvents struct {
	Events []struct {
		System struct {
			Provider struct {
				Name string `xml:"Name,attr"`
			} `xml:"Provider"`
			EventID     string `xml:"EventID"`
			Level       int    `xml:"Level"`
			TimeCreated struct {
				SystemTime string `xml:"SystemTime,attr"`
			} `xml:"TimeCreated"`
		} `xml:"System"`
		EventData struct {
			Data []string `xml:"Data"`
		} `xml:"EventData"`
		RenderingInfo struct {
			Message string `xml:"Message"`
		} `xml:"RenderingInfo"`
	} `xml:"Event"`
}

// ParseWevtutilXML parses `wevtutil qe ... /f:RenderedXml` output (concatenated <Event>
// elements without a root).
func ParseWevtutilXML(raw []byte) ([]Entry, error) {
	var w winEvents
	if err := xml.Unmarshal([]byte("<Events>"+string(raw)+"</Events>"), &w); err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range w.Events {
		t, _ := time.Parse(time.RFC3339Nano, e.System.TimeCreated.SystemTime)
		msg := strings.TrimSpace(e.RenderingInfo.Message)
		if msg == "" {
			msg = strings.Join(trimAll(e.EventData.Data), " | ")
		}
		out = append(out, Entry{Time: t, Source: e.System.Provider.Name, ID: strings.TrimSpace(e.System.EventID),
			Level: winLevel(e.System.Level), Message: msg})
	}
	return out, nil
}

func trimAll(in []string) []string {
	var o []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			o = append(o, s)
		}
	}
	return o
}

func winLevel(l int) string {
	switch l {
	case 1:
		return "critical"
	case 2:
		return "error"
	case 3:
		return "warning"
	}
	return "info"
}

func collectWindows(ctx context.Context, r *Report) {
	r.Collector = "wevtutil (Windows Event Log)"
	// Find the last OS start (Kernel-General event 12) to bound the query to this boot.
	since := ""
	if raw, err := run(ctx, "wevtutil", "qe", "System", "/q:*[System[Provider[@Name='Microsoft-Windows-Kernel-General'] and EventID=12]]", "/c:1", "/rd:true", "/f:xml"); err == nil {
		if es, perr := ParseWevtutilXML(raw); perr == nil && len(es) > 0 && !es[0].Time.IsZero() {
			r.BootTime = es[0].Time
			since = es[0].Time.UTC().Format("2006-01-02T15:04:05.000Z")
		}
	} else {
		r.Notes = append(r.Notes, "could not read the last boot time: "+err.Error())
	}
	q := fmt.Sprintf(`*[System[%s]]`, winSystemCond)
	if since != "" {
		q = fmt.Sprintf(`*[System[TimeCreated[@SystemTime>='%s'] and %s]]`, since, winSystemCond)
	}
	for _, src := range [][2]string{{"System", q}, {"Microsoft-Windows-Diagnostics-Performance/Operational", `*[System[(EventID>=100 and EventID<=110)]]`}} {
		raw, err := run(ctx, "wevtutil", "qe", src[0], "/q:"+src[1], "/c:300", "/rd:false", "/f:RenderedXml")
		if err != nil {
			r.Notes = append(r.Notes, src[0]+": "+err.Error()+" (reading some logs needs administrator rights)")
			continue
		}
		es, err := ParseWevtutilXML(raw)
		if err != nil {
			r.Notes = append(r.Notes, src[0]+": cannot parse output: "+err.Error())
			continue
		}
		for _, e := range es {
			if !r.BootTime.IsZero() && e.Time.Before(r.BootTime) && src[0] == "System" {
				continue
			}
			r.Entries = append(r.Entries, e)
		}
	}
}

// ---- Linux ----

type journalLine struct {
	Realtime string `json:"__REALTIME_TIMESTAMP"`
	Priority string `json:"PRIORITY"`
	Ident    string `json:"SYSLOG_IDENTIFIER"`
	Unit     string `json:"_SYSTEMD_UNIT"`
	Message  any    `json:"MESSAGE"`
}

// ParseJournalJSON parses `journalctl -o json` output (one JSON object per line).
func ParseJournalJSON(raw []byte) []Entry {
	var out []Entry
	for _, line := range bytes.Split(raw, []byte("\n")) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var j journalLine
		if json.Unmarshal(line, &j) != nil {
			continue
		}
		us, _ := strconv.ParseInt(j.Realtime, 10, 64)
		pr, _ := strconv.Atoi(j.Priority)
		lvl := "info"
		switch {
		case pr <= 2:
			lvl = "critical"
		case pr == 3:
			lvl = "error"
		case pr == 4:
			lvl = "warning"
		}
		src := j.Unit
		if src == "" {
			src = j.Ident
		}
		out = append(out, Entry{Time: time.UnixMicro(us).UTC(), Source: src, Level: lvl, Message: fmt.Sprint(j.Message)})
	}
	return out
}

func collectLinux(ctx context.Context, r *Report) {
	if raw, err := run(ctx, "journalctl", "-b", "-p", "warning", "-o", "json", "--no-pager", "-n", "1000"); err == nil {
		r.Collector = "journalctl -b -p warning"
		r.Entries = ParseJournalJSON(raw)
		return
	} else {
		r.Notes = append(r.Notes, "journalctl unavailable: "+err.Error())
	}
	if raw, err := run(ctx, "dmesg", "--level=err,warn,crit,alert,emerg", "--time-format=iso"); err == nil {
		r.Collector = "dmesg (kernel ring buffer)"
		for _, l := range strings.Split(string(raw), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				r.Entries = append(r.Entries, Entry{Source: "kernel", Level: "warning", Message: l})
			}
		}
		return
	} else {
		r.Notes = append(r.Notes, "dmesg unavailable: "+err.Error()+" (reading the kernel log may need root)")
	}
}

// ---- macOS ----

func collectDarwin(ctx context.Context, r *Report) {
	r.Collector = "log show --last boot (unified log)"
	raw, err := run(ctx, "log", "show", "--last", "boot", "--style", "ndjson", "--predicate", `messageType == error OR messageType == fault`)
	if err != nil {
		r.Notes = append(r.Notes, "unified log unavailable: "+err.Error())
		return
	}
	for _, line := range bytes.Split(raw, []byte("\n")) {
		var j struct {
			Timestamp   string `json:"timestamp"`
			MessageType string `json:"messageType"`
			Process     string `json:"processImagePath"`
			Message     string `json:"eventMessage"`
		}
		if json.Unmarshal(line, &j) != nil || j.Message == "" {
			continue
		}
		t, _ := time.Parse("2006-01-02 15:04:05.000000-0700", j.Timestamp)
		lvl := "error"
		if strings.EqualFold(j.MessageType, "fault") {
			lvl = "critical"
		}
		r.Entries = append(r.Entries, Entry{Time: t, Source: j.Process, Level: lvl, Message: j.Message})
	}
}
