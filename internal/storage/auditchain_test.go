package storage

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestEventChain(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	for i := 0; i < 5; i++ {
		if err := st.RecordEvent(ctx, GovernorEvent{Category: "manual", PID: uint32(i), ProcessName: "p", Action: "kill", Details: "d"}); err != nil {
			t.Fatal(err)
		}
	}
	if n, bad, err := st.VerifyEventChain(ctx); err != nil || n != 5 || bad != 0 {
		t.Fatalf("clean chain: n=%d bad=%d err=%v", n, bad, err)
	}
	// Tamper with a middle row.
	if _, err := st.db.Exec(`UPDATE governor_events SET action='noop' WHERE id=3`); err != nil {
		t.Fatal(err)
	}
	if _, bad, _ := st.VerifyEventChain(ctx); bad != 3 {
		t.Fatalf("edit not detected, bad=%d", bad)
	}
	// Restore, then delete a middle row.
	_, _ = st.db.Exec(`UPDATE governor_events SET action='kill' WHERE id=3`)
	if _, err := st.db.Exec(`DELETE FROM governor_events WHERE id=3`); err != nil {
		t.Fatal(err)
	}
	if _, bad, _ := st.VerifyEventChain(ctx); bad != 4 {
		t.Fatalf("deletion not detected, bad=%d", bad)
	}
}

func TestNoteBinaryFirstSeen(t *testing.T) {
	ctx := context.Background()
	st, err := Open(filepath.Join(t.TempDir(), "h.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	t0 := time.Unix(1000, 0)
	first, isNew, err := st.NoteBinary(ctx, "aa", "/bin/x", t0)
	if err != nil || !isNew || !first.Equal(t0) {
		t.Fatalf("first sighting: %v %v %v", first, isNew, err)
	}
	first, isNew, err = st.NoteBinary(ctx, "aa", "/bin/x", t0.Add(time.Hour))
	if err != nil || isNew || !first.Equal(t0) {
		t.Fatalf("second sighting must keep first-seen: %v %v %v", first, isNew, err)
	}
	if _, isNew, _ := st.NoteBinary(ctx, "aa", "/tmp/x", t0); !isNew {
		t.Fatal("same hash at a new path is a new sighting")
	}
}
