package snapshot

import "testing"

func TestDiff(t *testing.T) {
	old := &Snapshot{Sections: map[string]map[string]string{
		SecServices: {"a": "x", "b": "y", "c": "z"},
		SecPorts:    {"tcp/0.0.0.0:80": "pid=1"},
	}}
	cur := &Snapshot{Sections: map[string]map[string]string{
		SecServices: {"a": "x", "b": "CHANGED", "d": "new"},
		// ports section not captured this time: must not be reported as removed
	}}
	got := Diff(old, cur)
	want := []Change{
		{Section: SecServices, Kind: "added", Key: "d", After: "new"},
		{Section: SecServices, Kind: "changed", Key: "b", Before: "y", After: "CHANGED"},
		{Section: SecServices, Kind: "removed", Key: "c", Before: "z"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("change %d: got %+v want %+v", i, got[i], want[i])
		}
	}
	if len(Diff(old, old)) != 0 {
		t.Fatal("identical snapshots differ")
	}
}
