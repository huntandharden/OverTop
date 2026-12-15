package main

import (
	"testing"
	"time"
)

func TestBuildSBOM(t *testing.T) {
	mods, err := decode([]byte(`{"Path":"github.com/huntandharden/OverTop","Main":true}
{"Path":"golang.org/x/sys","Version":"v0.51.0"}
{"Path":"example.com/old","Version":"v1.0.0","Indirect":true,"Replace":{"Path":"example.com/new","Version":"v2.0.0"}}`))
	if err != nil || len(mods) != 3 {
		t.Fatalf("decode: %v %d", err, len(mods))
	}
	bom := build(mods, "1.0.0", time.Unix(0, 0))
	comps := bom["components"].([]component)
	if len(comps) != 2 || comps[0].PURL != "pkg:golang/golang.org/x/sys@v0.51.0" || comps[1].Name != "example.com/new" || comps[1].Scope != "optional" {
		t.Fatalf("%+v", comps)
	}
	if bom["bomFormat"] != "CycloneDX" {
		t.Fatal("format")
	}
}
