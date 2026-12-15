// Package triage writes an evidence bundle: a directory of JSON artifacts plus a
// manifest.json that records, for every file, its SHA-256, size and collection time
// (UTC), and who collected it on which host. Verify re-hashes the bundle and reports
// any file that changed, vanished or was added after collection.
package triage

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"time"

	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/hal"
	"github.com/huntandharden/OverTop/internal/snapshot"
	"github.com/huntandharden/OverTop/internal/version"
)

const ManifestName = "manifest.json"

type FileEntry struct {
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	Size        int64  `json:"size"`
	CollectedAt string `json:"collected_at"` // RFC 3339, UTC
	Error       string `json:"error,omitempty"`
}

type Manifest struct {
	Tool        string      `json:"tool"`
	Version     string      `json:"version"`
	Host        string      `json:"host"`
	Collector   string      `json:"collector"` // user running the collection
	Elevated    bool        `json:"elevated"`
	StartedAt   string      `json:"started_at"`
	FinishedAt  string      `json:"finished_at"`
	ReadOnly    bool        `json:"read_only"` // collection performed no state-changing action
	Files       []FileEntry `json:"files"`
	Limitations []string    `json:"limitations,omitempty"`
}

type artifact struct {
	name string
	get  func(ctx context.Context) (any, error)
}

// Collect gathers the artifacts into dir (created, must not already hold a manifest).
// A failing collector is recorded in the manifest, never silently skipped.
func Collect(ctx context.Context, prov hal.Provider, dir string, elevated bool) (*Manifest, error) {
	if _, err := os.Stat(filepath.Join(dir, ManifestName)); err == nil {
		return nil, fmt.Errorf("%s already contains a triage bundle", dir)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	who := "unknown"
	if u, err := user.Current(); err == nil {
		who = u.Username
	}
	m := &Manifest{Tool: "overtop", Version: version.Current, Host: host, Collector: who, Elevated: elevated,
		StartedAt: time.Now().UTC().Format(time.RFC3339), ReadOnly: true}

	var procs []hal.ProcessSnapshot
	arts := []artifact{
		{"processes.json", func(c context.Context) (any, error) {
			p, err := prov.ListProcesses(c)
			procs = p
			return p, err
		}},
		{"ports.json", func(c context.Context) (any, error) { return prov.ListPorts(c) }},
		{"services.json", func(c context.Context) (any, error) { return prov.ListServices(c) }},
		{"startup_items.json", func(c context.Context) (any, error) { return prov.ListStartupItems(c) }},
		{"scheduled_tasks.json", func(c context.Context) (any, error) { return prov.ListScheduledTasks(c) }},
		{"user_sessions.json", func(c context.Context) (any, error) { return prov.ListUserSessions(c) }},
		{"snapshot.json", func(c context.Context) (any, error) { return snapshot.Capture(c, prov), nil }},
		{"detections.json", func(c context.Context) (any, error) {
			if procs == nil {
				return nil, fmt.Errorf("process list unavailable")
			}
			return detect.Evaluate(procs, detect.DefaultRules()), nil
		}},
	}
	for _, a := range arts {
		entry := FileEntry{Name: a.name, CollectedAt: time.Now().UTC().Format(time.RFC3339)}
		v, err := a.get(ctx)
		if err != nil {
			entry.Error = err.Error()
			m.Limitations = append(m.Limitations, a.name+": "+err.Error())
			m.Files = append(m.Files, entry)
			continue
		}
		raw, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(dir, a.name), raw, 0o600); err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		entry.SHA256, entry.Size = hex.EncodeToString(sum[:]), int64(len(raw))
		m.Files = append(m.Files, entry)
	}
	m.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	raw, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, ManifestName), raw, 0o600); err != nil {
		return nil, err
	}
	// Self-hash of the manifest, printed by the caller so it can be recorded out of band.
	return m, nil
}

// ManifestHash returns the SHA-256 of manifest.json; record it separately (ticket,
// chain-of-custody form) so the manifest itself cannot be silently rewritten.
func ManifestHash(dir string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Verify re-hashes the bundle against its manifest and lists every discrepancy.
func Verify(dir string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("parse manifest: %w", err)
	}
	var problems []string
	known := map[string]bool{ManifestName: true}
	for _, f := range m.Files {
		known[f.Name] = true
		if f.Error != "" {
			continue
		}
		if filepath.Base(f.Name) != f.Name {
			problems = append(problems, f.Name+": unsafe file name in manifest")
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name))
		if err != nil {
			problems = append(problems, f.Name+": missing")
			continue
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 || int64(len(b)) != f.Size {
			problems = append(problems, f.Name+": hash mismatch (modified after collection)")
		}
	}
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if !known[e.Name()] {
			problems = append(problems, e.Name()+": not in manifest (added after collection)")
		}
	}
	sort.Strings(problems)
	return problems, nil
}
