// Command sbom writes a CycloneDX 1.5 JSON software bill of materials for the Go modules
// that make up a build:  go run ./tools/sbom > overtop-1.0.0.cdx.json
// It uses `go list -m -json all`, so the output reflects go.mod/go.sum exactly.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"time"
)

type goModule struct {
	Path     string
	Version  string
	Main     bool
	Replace  *goModule
	Indirect bool
	Sum      string
}

type component struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	PURL    string `json:"purl,omitempty"`
	Scope   string `json:"scope,omitempty"`
}

func decode(out []byte) ([]goModule, error) {
	dec := json.NewDecoder(bytes.NewReader(out))
	var mods []goModule
	for dec.More() {
		var m goModule
		if err := dec.Decode(&m); err != nil {
			return nil, err
		}
		mods = append(mods, m)
	}
	return mods, nil
}

func build(mods []goModule, version string, now time.Time) map[string]any {
	var comps []component
	for _, m := range mods {
		if m.Main {
			continue
		}
		indirect := m.Indirect // the replacement entry does not carry this flag
		if m.Replace != nil {
			m = *m.Replace
		}
		scope := "required"
		if indirect {
			scope = "optional"
		}
		comps = append(comps, component{Type: "library", Name: m.Path, Version: m.Version,
			PURL: fmt.Sprintf("pkg:golang/%s@%s", m.Path, m.Version), Scope: scope})
	}
	return map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
		"metadata": map[string]any{
			"timestamp": now.UTC().Format(time.RFC3339),
			"component": component{Type: "application", Name: "overtop", Version: version},
		},
		"components": comps,
	}
}

func main() {
	out, err := exec.Command("go", "list", "-m", "-json", "all").Output()
	if err != nil {
		fmt.Fprintln(os.Stderr, "go list:", err)
		os.Exit(1)
	}
	mods, err := decode(out)
	if err != nil {
		fmt.Fprintln(os.Stderr, "parse:", err)
		os.Exit(1)
	}
	ver, _ := os.ReadFile("internal/version/VERSION")
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(build(mods, string(bytes.TrimSpace(ver)), time.Now()))
}
