package detect

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/huntandharden/OverTop/internal/hal"
)

// Sigma subset (https://sigmahq.io): logsource category process_creation, fields Image,
// ParentImage, CommandLine, ParentCommandLine, User; modifiers contains, startswith,
// endswith, re, all; conditions with and/or/not, parentheses and "1 of x*", "all of x*",
// "1 of them", "all of them". Anything else is a load error so a rule can never silently
// stop matching. Matching is case-insensitive and treats \ and / alike.

type sigmaFile struct {
	Title       string         `yaml:"title"`
	ID          string         `yaml:"id"`
	Description string         `yaml:"description"`
	Level       string         `yaml:"level"`
	Tags        []string       `yaml:"tags"`
	Logsource   map[string]any `yaml:"logsource"`
	Detection   map[string]any `yaml:"detection"`
}

// procView holds the Sigma-named fields of one event ("Image", "CommandLine", "DestinationIp", ...).
type procView map[string]string

// categoryFields lists the Sigma fields supported per logsource category. Anything else in a
// selection is a load error.
var categoryFields = map[string][]string{
	"process_creation":   {"Image", "ParentImage", "CommandLine", "ParentCommandLine", "User"},
	"network_connection": {"Image", "DestinationIp", "DestinationPort"},
	"dns_query":          {"Image", "QueryName"},
	"file_event":         {"Image", "TargetFilename"},
	"registry_set":       {"Image", "TargetObject"},
	"registry_event":     {"Image", "TargetObject"},
	"image_load":         {"Image", "ImageLoaded"},
}

type sigmaMatcher func(v procView) bool

// ParseSigma compiles one Sigma YAML document into a Rule.
func ParseSigma(raw []byte) (Rule, error) {
	var f sigmaFile
	if err := yaml.Unmarshal(raw, &f); err != nil {
		return Rule{}, fmt.Errorf("sigma yaml: %w", err)
	}
	if f.Title == "" {
		return Rule{}, fmt.Errorf("sigma rule has no title")
	}
	cat, _ := f.Logsource["category"].(string)
	allowed := map[string]bool{}
	for _, n := range categoryFields[cat] {
		allowed[n] = true
	}
	if len(allowed) == 0 {
		return Rule{}, fmt.Errorf("%q: logsource category %q is not supported (process_creation, network_connection, dns_query, file_event, registry_set, registry_event, image_load)", f.Title, cat)
	}
	condRaw, ok := f.Detection["condition"].(string)
	if !ok || strings.TrimSpace(condRaw) == "" {
		return Rule{}, fmt.Errorf("%q: detection.condition must be a string", f.Title)
	}
	sels := map[string]sigmaMatcher{}
	for name, def := range f.Detection {
		if name == "condition" || name == "timeframe" {
			continue
		}
		m, err := compileSelection(def, allowed)
		if err != nil {
			return Rule{}, fmt.Errorf("%q selection %s: %w", f.Title, name, err)
		}
		sels[name] = m
	}
	cond, err := parseCondition(condRaw, sels)
	if err != nil {
		return Rule{}, fmt.Errorf("%q: %w", f.Title, err)
	}
	conf := map[string]Confidence{"critical": High, "high": High, "medium": Medium, "low": Low, "informational": Low}[strings.ToLower(f.Level)]
	if conf == "" {
		conf = Medium
	}
	tech := ""
	for _, t := range f.Tags {
		if lt := strings.ToLower(t); strings.HasPrefix(lt, "attack.t") {
			tech = strings.ToUpper(strings.TrimPrefix(lt, "attack."))
			break
		}
	}
	id := f.ID
	if id == "" {
		id = f.Title
	}
	return Rule{ID: "sigma:" + id, Category: cat, Title: f.Title, Technique: tech, Confidence: conf,
		Rationale: firstNonEmptyStr(f.Description, "Matched user-supplied Sigma rule."),
		custom:    func(v procView) bool { return cond(v) }}, nil
}

func firstNonEmptyStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func norm(s string) string { return strings.ToLower(strings.ReplaceAll(s, `\`, "/")) }

func fieldOf(v procView, name string) (string, bool) { s, ok := v[name]; return s, ok }

// compileSelection handles a map (AND of fields), or a list of maps (OR of maps).
func compileSelection(def any, allowed map[string]bool) (sigmaMatcher, error) {
	switch d := def.(type) {
	case map[string]any:
		return compileMap(d, allowed)
	case []any:
		var ms []sigmaMatcher
		for _, e := range d {
			mm, ok := e.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("keyword-list selections are not supported")
			}
			m, err := compileMap(mm, allowed)
			if err != nil {
				return nil, err
			}
			ms = append(ms, m)
		}
		return func(v procView) bool {
			for _, m := range ms {
				if m(v) {
					return true
				}
			}
			return false
		}, nil
	}
	return nil, fmt.Errorf("unsupported selection type %T", def)
}

func compileMap(d map[string]any, allowed map[string]bool) (sigmaMatcher, error) {
	var parts []sigmaMatcher
	for key, val := range d {
		fields := strings.Split(key, "|")
		name := fields[0]
		if !allowed[name] {
			return nil, fmt.Errorf("unsupported field %q for this logsource category", name)
		}
		op, all := "equals", false
		for _, mod := range fields[1:] {
			switch mod {
			case "contains", "startswith", "endswith", "re":
				op = mod
			case "all":
				all = true
			default:
				return nil, fmt.Errorf("unsupported modifier %q", mod)
			}
		}
		var vals []string
		switch x := val.(type) {
		case string:
			vals = []string{x}
		case []any:
			for _, e := range x {
				vals = append(vals, fmt.Sprint(e))
			}
		case nil:
			vals = []string{""}
		default:
			vals = []string{fmt.Sprint(x)}
		}
		var tests []func(string) bool
		for _, want := range vals {
			t, err := valueTest(op, want)
			if err != nil {
				return nil, err
			}
			tests = append(tests, t)
		}
		fname := name
		parts = append(parts, func(v procView) bool {
			got, _ := fieldOf(v, fname)
			g := norm(got)
			hit := 0
			for _, t := range tests {
				if t(g) {
					hit++
				}
			}
			if all {
				return hit == len(tests)
			}
			return hit > 0
		})
	}
	return func(v procView) bool {
		for _, p := range parts {
			if !p(v) {
				return false
			}
		}
		return len(parts) > 0
	}, nil
}

func valueTest(op, want string) (func(string) bool, error) {
	if op == "re" {
		re, err := regexp.Compile("(?i)" + want)
		if err != nil {
			return nil, fmt.Errorf("bad regexp %q: %w", want, err)
		}
		return func(g string) bool { return re.MatchString(g) }, nil
	}
	w := norm(want)
	// Sigma wildcards: * and ? in plain values.
	if op == "equals" && strings.ContainsAny(w, "*?") {
		pat := regexp.QuoteMeta(w)
		pat = strings.ReplaceAll(strings.ReplaceAll(pat, `\*`, `.*`), `\?`, `.`)
		re2, err := regexp.Compile("^" + pat + "$")
		if err != nil {
			return nil, err
		}
		return func(g string) bool { return re2.MatchString(g) }, nil
	}
	switch op {
	case "contains":
		return func(g string) bool { return strings.Contains(g, w) }, nil
	case "startswith":
		return func(g string) bool { return strings.HasPrefix(g, w) }, nil
	case "endswith":
		return func(g string) bool { return strings.HasSuffix(g, w) }, nil
	}
	return func(g string) bool { return g == w }, nil
}

// ---- condition grammar: or > and > not > atom ----

type condParser struct {
	toks []string
	pos  int
	sels map[string]sigmaMatcher
	err  error
}

var condTok = regexp.MustCompile(`\(|\)|[^\s()]+`)

func parseCondition(s string, sels map[string]sigmaMatcher) (sigmaMatcher, error) {
	p := &condParser{toks: condTok.FindAllString(s, -1), sels: sels}
	m := p.or()
	if p.err != nil {
		return nil, p.err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("unexpected %q in condition", p.toks[p.pos])
	}
	return m, nil
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return strings.ToLower(p.toks[p.pos])
	}
	return ""
}
func (p *condParser) fail(f string, a ...any) sigmaMatcher {
	if p.err == nil {
		p.err = fmt.Errorf(f, a...)
	}
	return func(procView) bool { return false }
}

func (p *condParser) or() sigmaMatcher {
	l := p.and()
	for p.peek() == "or" {
		p.pos++
		r := p.and()
		a, b := l, r
		l = func(v procView) bool { return a(v) || b(v) }
	}
	return l
}
func (p *condParser) and() sigmaMatcher {
	l := p.not()
	for p.peek() == "and" {
		p.pos++
		r := p.not()
		a, b := l, r
		l = func(v procView) bool { return a(v) && b(v) }
	}
	return l
}
func (p *condParser) not() sigmaMatcher {
	if p.peek() == "not" {
		p.pos++
		m := p.not()
		return func(v procView) bool { return !m(v) }
	}
	return p.atom()
}
func (p *condParser) atom() sigmaMatcher {
	t := p.peek()
	switch {
	case t == "":
		return p.fail("condition ends unexpectedly")
	case t == "(":
		p.pos++
		m := p.or()
		if p.peek() != ")" {
			return p.fail("missing )")
		}
		p.pos++
		return m
	case t == "1" || t == "all":
		quant := t
		if p.pos+2 < len(p.toks) && strings.ToLower(p.toks[p.pos+1]) == "of" {
			pat := p.toks[p.pos+2]
			p.pos += 3
			var ms []sigmaMatcher
			var names []string
			for n := range p.sels {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				if pat == "them" || (strings.HasSuffix(pat, "*") && strings.HasPrefix(n, strings.TrimSuffix(pat, "*"))) || n == pat {
					ms = append(ms, p.sels[n])
				}
			}
			if len(ms) == 0 {
				return p.fail("%q matches no selection", pat)
			}
			return func(v procView) bool {
				for _, m := range ms {
					if m(v) != (quant == "all") {
						return quant != "all"
					}
				}
				return quant == "all"
			}
		}
		return p.fail("unsupported quantifier %q", t)
	}
	name := p.toks[p.pos]
	m, ok := p.sels[name]
	if !ok {
		return p.fail("unknown selection %q", name)
	}
	p.pos++
	return m
}

// LoadSigmaDir compiles every *.yml / *.yaml file in dir. Files that fail are reported in
// errs (one per file) and skipped; a missing directory is not an error.
func LoadSigmaDir(dir string) (rules []Rule, errs []string) {
	var files []string
	for _, pat := range []string{"*.yml", "*.yaml"} {
		m, _ := filepath.Glob(filepath.Join(dir, pat))
		files = append(files, m...)
	}
	sort.Strings(files)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err == nil && len(raw) > 256<<10 {
			err = fmt.Errorf("rule file larger than 256 KiB")
		}
		if err != nil {
			errs = append(errs, filepath.Base(f)+": "+err.Error())
			continue
		}
		r, err := ParseSigma(raw)
		if err != nil {
			errs = append(errs, filepath.Base(f)+": "+err.Error())
			continue
		}
		rules = append(rules, r)
	}
	return rules, errs
}

func viewOf(p, parent *hal.ProcessSnapshot) procView {
	img := p.ExePath
	if img == "" {
		img = p.Name
	}
	v := procView{"Image": img, "CommandLine": p.CommandLine, "User": p.Username}
	if parent != nil {
		pi := parent.ExePath
		if pi == "" {
			pi = parent.Name
		}
		v["ParentImage"], v["ParentCommandLine"] = pi, parent.CommandLine
	}
	return v
}

// Event is one observed system event (from the live capture) in a Sigma-neutral shape.
type Event struct {
	Category string // network_connection, dns_query, file_event, registry_set, image_load
	PID      uint32
	Process  string
	Fields   map[string]string // Sigma field names
}

// EvaluateEvents runs the non-process Sigma rules over captured events.
func EvaluateEvents(evs []Event, rules []Rule) []Finding {
	var out []Finding
	for _, e := range evs {
		for _, r := range rules {
			if r.custom == nil || r.Category == "" || r.Category == "process_creation" {
				continue
			}
			cat := r.Category
			if cat == "registry_event" {
				cat = "registry_set"
			}
			if cat != e.Category {
				continue
			}
			if r.custom(procView(e.Fields)) {
				out = append(out, Finding{RuleID: r.ID, Title: r.Title, Technique: r.Technique, Confidence: r.Confidence,
					PID: e.PID, Process: e.Process, CommandLine: eventSummary(e), Rationale: r.Rationale})
			}
		}
	}
	return out
}

func eventSummary(e Event) string {
	for _, k := range []string{"TargetFilename", "TargetObject", "QueryName", "ImageLoaded", "DestinationIp"} {
		if v := e.Fields[k]; v != "" {
			if k == "DestinationIp" {
				return v + ":" + e.Fields["DestinationPort"]
			}
			return v
		}
	}
	return ""
}

// RulesDir is the directory under the data dir that holds user Sigma rules.
func RulesDir(dataDir string) string { return filepath.Join(dataDir, "rules") }

// AllRules returns the built-in rules plus the Sigma rules found in <dataDir>/rules.
func AllRules(dataDir string) (rules []Rule, loadErrors []string, custom int) {
	rules = DefaultRules()
	extra, errs := LoadSigmaDir(RulesDir(dataDir))
	return append(rules, extra...), errs, len(extra)
}
