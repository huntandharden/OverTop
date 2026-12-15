// Package scan is a small, dependency-free pattern scanner (a YARA subset): a rule lists
// text or hex byte patterns and matches when any/all of them occur in the file. It is meant
// for IOC sweeps with user-supplied rule files, not as a replacement for full YARA.
package scan

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type Pattern struct {
	Text   string `json:"text,omitempty"` // literal ASCII/UTF-8
	Hex    string `json:"hex,omitempty"`  // e.g. "4D 5A 90 00"
	Wide   bool   `json:"wide,omitempty"` // also match UTF-16LE form of Text
	NoCase bool   `json:"nocase,omitempty"`
}

type Rule struct {
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Patterns    []Pattern `json:"patterns"`
	Condition   string    `json:"condition,omitempty"` // "any" (default) or "all"
}

type Match struct {
	Rule string `json:"rule"`
	Hits int    `json:"hits"`
}

const MaxFileBytes = 256 << 20

// ParseRules reads a JSON array of rules and validates every pattern.
func ParseRules(raw []byte) ([]Rule, error) {
	var rules []Rule
	if err := json.Unmarshal(raw, &rules); err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	for i, r := range rules {
		if r.Name == "" || len(r.Patterns) == 0 {
			return nil, fmt.Errorf("rule %d: name and at least one pattern are required", i)
		}
		if r.Condition != "" && r.Condition != "any" && r.Condition != "all" {
			return nil, fmt.Errorf("rule %q: condition must be any or all", r.Name)
		}
		for _, p := range r.Patterns {
			if _, err := p.compile(); err != nil {
				return nil, fmt.Errorf("rule %q: %w", r.Name, err)
			}
		}
	}
	return rules, nil
}

func (p Pattern) compile() ([][]byte, error) {
	switch {
	case p.Text != "" && p.Hex == "":
		b := []byte(p.Text)
		if p.NoCase {
			b = bytes.ToLower(b)
		}
		out := [][]byte{b}
		if p.Wide {
			w := make([]byte, 0, len(b)*2)
			for _, c := range b {
				w = append(w, c, 0)
			}
			out = append(out, w)
		}
		return out, nil
	case p.Hex != "" && p.Text == "":
		b, err := hex.DecodeString(strings.ReplaceAll(strings.ReplaceAll(p.Hex, " ", ""), "\n", ""))
		if err != nil || len(b) == 0 {
			return nil, fmt.Errorf("invalid hex pattern %q", p.Hex)
		}
		return [][]byte{b}, nil
	}
	return nil, fmt.Errorf("a pattern needs exactly one of text or hex")
}

// ScanBytes evaluates rules against data.
func ScanBytes(data []byte, rules []Rule) []Match {
	lower := bytes.ToLower(data) // computed once, used by nocase patterns
	var out []Match
	for _, r := range rules {
		hits := 0
		for _, p := range r.Patterns {
			forms, _ := p.compile()
			hay := data
			if p.NoCase {
				hay = lower
			}
			for _, f := range forms {
				if bytes.Contains(hay, f) {
					hits++
					break
				}
			}
		}
		if (r.Condition == "all" && hits == len(r.Patterns)) || (r.Condition != "all" && hits > 0) {
			out = append(out, Match{Rule: r.Name, Hits: hits})
		}
	}
	return out
}

// ScanFile reads a regular file (up to MaxFileBytes) and scans it.
func ScanFile(path string, rules []Rule) ([]Match, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%s exceeds the %d MiB scan limit", path, MaxFileBytes>>20)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes))
	if err != nil {
		return nil, err
	}
	return ScanBytes(data, rules), nil
}
