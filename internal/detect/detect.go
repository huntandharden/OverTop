// Package detect evaluates simple, explainable rules over process-creation facts
// (process, parent, command line) and tags findings with MITRE ATT&CK techniques.
// Findings are heuristics with a stated confidence, never verdicts; coverage is limited
// to what the sampler observed (short-lived processes between polls can be missed).
package detect

import (
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/huntandharden/OverTop/internal/hal"
)

type Confidence string

const (
	Low    Confidence = "low"
	Medium Confidence = "medium"
	High   Confidence = "high"
)

// Rule matches a process by lower-cased image name, optional parent name set and an
// optional command-line regexp. Empty fields match anything.
type Rule struct {
	ID         string
	Title      string
	Technique  string // MITRE ATT&CK id, e.g. T1059.001
	Confidence Confidence
	Image      []string // base names, lower-case
	Parent     []string // base names, lower-case
	CmdRegexp  *regexp.Regexp
	Rationale  string
	Category   string              // Sigma logsource category; "" or process_creation = process rules
	custom     func(procView) bool // set for compiled Sigma rules; replaces the field matchers
}

// Finding is one rule hit with the evidence that caused it.
type Finding struct {
	RuleID      string     `json:"rule_id"`
	Title       string     `json:"title"`
	Technique   string     `json:"technique"`
	Confidence  Confidence `json:"confidence"`
	PID         uint32     `json:"pid"`
	Process     string     `json:"process"`
	Parent      string     `json:"parent,omitempty"`
	CommandLine string     `json:"command_line,omitempty"`
	Rationale   string     `json:"rationale"`
}

func base(s string) string {
	s = strings.ReplaceAll(s, `\`, "/")
	return strings.ToLower(filepath.Base(s))
}

func in(set []string, v string) bool {
	if len(set) == 0 {
		return true
	}
	for _, s := range set {
		if s == v {
			return true
		}
	}
	return false
}

var office = []string{"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "msaccess.exe", "microsoft word", "microsoft excel", "microsoft powerpoint"}
var shells = []string{"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "sh", "bash", "zsh", "osascript"}

// DefaultRules is the built-in rule set.
func DefaultRules() []Rule {
	return []Rule{
		{ID: "ot-office-shell", Title: "Office application spawned a script interpreter", Technique: "T1566.001", Confidence: High,
			Parent: office, Image: shells, Rationale: "Document-borne malware commonly launches shells or script hosts from Office."},
		{ID: "ot-service-cmd", Title: "Service host spawned a command shell", Technique: "T1543.003", Confidence: Medium,
			Parent: []string{"services.exe"}, Image: []string{"cmd.exe", "powershell.exe", "pwsh.exe"},
			Rationale: "Services launching interactive shells is typical of remote execution tools (PsExec-style) and malicious services."},
		{ID: "ot-ps-encoded", Title: "PowerShell with encoded or hidden command", Technique: "T1059.001", Confidence: Medium,
			Image: []string{"powershell.exe", "pwsh.exe"}, CmdRegexp: regexp.MustCompile(`(?i)\s-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}|-w(indowstyle)?\s+hidden`),
			Rationale: "Encoded or hidden PowerShell is a common obfuscation; legitimate admin scripts rarely need it."},
		{ID: "ot-certutil-download", Title: "certutil used to download or decode a file", Technique: "T1105", Confidence: High,
			Image: []string{"certutil.exe"}, CmdRegexp: regexp.MustCompile(`(?i)-(urlcache|decode|verifyctl)`), Rationale: "certutil is a known living-off-the-land downloader."},
		{ID: "ot-mshta-url", Title: "mshta executing remote or inline script", Technique: "T1218.005", Confidence: High,
			Image: []string{"mshta.exe"}, CmdRegexp: regexp.MustCompile(`(?i)(https?://|javascript:|vbscript:)`), Rationale: "mshta running a URL or inline script bypasses many application controls."},
		{ID: "ot-rundll32-js", Title: "rundll32 running script or from user-writable path", Technique: "T1218.011", Confidence: Medium,
			Image: []string{"rundll32.exe"}, CmdRegexp: regexp.MustCompile(`(?i)(javascript:|\\(temp|appdata|downloads)\\)`), Rationale: "rundll32 loading DLLs from user-writable directories is a common proxy-execution pattern."},
		{ID: "ot-regsvr32-remote", Title: "regsvr32 loading remote scriptlet", Technique: "T1218.010", Confidence: High,
			Image: []string{"regsvr32.exe"}, CmdRegexp: regexp.MustCompile(`(?i)(/i:https?://|scrobj\.dll)`), Rationale: "Squiblydoo technique."},
		{ID: "ot-browser-shell", Title: "Web browser spawned a shell or script host", Technique: "T1189", Confidence: Medium,
			Parent:    []string{"chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "chrome", "firefox", "google chrome", "safari"},
			Image:     []string{"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "bash", "sh", "zsh"},
			Rationale: "A browser launching a shell suggests drive-by exploitation or a malicious download handler."},
		{ID: "ot-scripthost-lolbin", Title: "Script host spawned a living-off-the-land binary", Technique: "T1218", Confidence: Medium,
			Parent:    []string{"wscript.exe", "cscript.exe", "mshta.exe"},
			Image:     []string{"rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe", "powershell.exe", "cmd.exe"},
			Rationale: "Script hosts chaining into LOLBAS binaries is a common second-stage pattern."},
		{ID: "ot-wmi-spawn", Title: "WMI provider host spawned a shell", Technique: "T1047", Confidence: Medium,
			Parent: []string{"wmiprvse.exe"}, Image: []string{"cmd.exe", "powershell.exe", "pwsh.exe"},
			Rationale: "Remote command execution via WMI (wmic /node, Invoke-WmiMethod) runs under WmiPrvSE."},
		{ID: "ot-taskeng-shell", Title: "Task Scheduler spawned a shell from a task", Technique: "T1053.005", Confidence: Low,
			Parent: []string{"taskeng.exe", "taskhostw.exe"}, Image: []string{"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe"},
			Rationale: "Scheduled tasks are a common persistence mechanism; many are legitimate, so verify the task."},
		{ID: "ot-webserver-shell", Title: "Web or application server spawned a shell", Technique: "T1505.003", Confidence: High,
			Parent:    []string{"nginx", "apache2", "httpd", "php-fpm", "php-cgi", "tomcat", "java", "node", "w3wp.exe", "httpd.exe", "tomcat9.exe"},
			Image:     []string{"sh", "bash", "zsh", "dash", "cmd.exe", "powershell.exe", "pwsh.exe"},
			Rationale: "A server process executing a shell is the signature of a web shell or remote code execution; java/node may be benign build tooling, verify."},
		{ID: "ot-sql-shell", Title: "Database server spawned a shell", Technique: "T1190", Confidence: High,
			Parent:    []string{"sqlservr.exe", "mysqld", "postgres", "mysqld.exe", "mongod"},
			Image:     []string{"sh", "bash", "cmd.exe", "powershell.exe", "pwsh.exe"},
			Rationale: "xp_cmdshell, UDF or COPY PROGRAM abuse starts a shell under the database process."},
		{ID: "ot-lsass-child", Title: "LSASS or winlogon spawned an unexpected child", Technique: "T1055", Confidence: High,
			Parent: []string{"lsass.exe"}, Image: []string{"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe"},
			Rationale: "lsass.exe does not launch interactive tools; this indicates injection or exploitation."},
		{ID: "ot-curl-pipe-sh", Title: "Download piped into a shell", Technique: "T1059.004", Confidence: Medium,
			Image: []string{"sh", "bash", "zsh"}, CmdRegexp: regexp.MustCompile(`(curl|wget)[^|]*\|\s*(sudo\s+)?(ba|z)?sh`), Rationale: "Remote code executed without inspection."},
		{ID: "ot-reverse-shell", Title: "Reverse shell one-liner", Technique: "T1059", Confidence: High,
			CmdRegexp: regexp.MustCompile(`(/dev/tcp/\d|bash -i >&|nc(\.exe)? .*-e\s*(/bin/)?(ba)?sh|socat .*exec:)`), Rationale: "Command line matches well-known reverse shell constructs."},
	}
}

var userWritable = regexp.MustCompile(`(?i)(^|[/\\])(tmp|temp|downloads|appdata|\.cache|shared)([/\\]|$)|^/dev/shm/|^/var/tmp/`)

// Evaluate runs rules over procs. Parent is resolved through PPID in the same list.
func Evaluate(procs []hal.ProcessSnapshot, rules []Rule) []Finding {
	byPID := make(map[uint32]*hal.ProcessSnapshot, len(procs))
	for i := range procs {
		byPID[procs[i].PID] = &procs[i]
	}
	var out []Finding
	for i := range procs {
		p := &procs[i]
		img := base(p.Name)
		if p.ExePath != "" {
			img = base(p.ExePath)
		}
		parent := ""
		if pp := byPID[p.PPID]; pp != nil && p.PPID != p.PID {
			parent = base(pp.Name)
		}
		for _, r := range rules {
			if r.custom != nil {
				if r.Category != "" && r.Category != "process_creation" {
					continue // event rules run in EvaluateEvents
				}
				if r.custom(viewOf(p, byPID[p.PPID])) {
					out = append(out, Finding{RuleID: r.ID, Title: r.Title, Technique: r.Technique, Confidence: r.Confidence,
						PID: p.PID, Process: p.Name, Parent: parent, CommandLine: p.CommandLine, Rationale: r.Rationale})
				}
				continue
			}
			if !in(r.Image, img) || !in(r.Parent, parent) {
				continue
			}
			if len(r.Parent) > 0 && parent == "" {
				continue
			}
			if r.CmdRegexp != nil && !r.CmdRegexp.MatchString(p.CommandLine) {
				continue
			}
			if len(r.Image) == 0 && len(r.Parent) == 0 && r.CmdRegexp == nil {
				continue
			}
			out = append(out, Finding{RuleID: r.ID, Title: r.Title, Technique: r.Technique, Confidence: r.Confidence,
				PID: p.PID, Process: p.Name, Parent: parent, CommandLine: p.CommandLine, Rationale: r.Rationale})
		}
		// Executing from a user-writable location is weak on its own: Low confidence.
		if p.ExePath != "" && userWritable.MatchString(filepath.ToSlash(p.ExePath)) && !strings.HasPrefix(p.ExePath, "/tmp/go-build") {
			out = append(out, Finding{RuleID: "ot-exec-userdir", Title: "Process runs from a user-writable directory", Technique: "T1036.005", Confidence: Low,
				PID: p.PID, Process: p.Name, Parent: parent, CommandLine: p.CommandLine,
				Rationale: "Legitimate software is normally installed to protected paths; many droppers run from Temp/Downloads. Many portable tools do too."})
		}
	}
	rank := map[Confidence]int{High: 0, Medium: 1, Low: 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Confidence] < rank[out[j].Confidence] })
	return out
}
