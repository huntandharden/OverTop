package reputation

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHashFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(p, []byte("abc"), 0o600)
	h, err := HashFile(p)
	if err != nil || h != "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" {
		t.Fatalf("%s %v", h, err)
	}
	if _, err := HashFile(t.TempDir()); err == nil {
		t.Fatal("directory hashed")
	}
}

func TestVirusTotalLookup(t *testing.T) {
	var gotKey, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotPath = r.Header.Get("x-apikey"), r.URL.Path
		if strings.HasSuffix(r.URL.Path, strings.Repeat("0", 64)) {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":1,"harmless":10,"undetected":50}}}}`))
	}))
	defer srv.Close()
	hash := strings.Repeat("a", 64)

	t.Setenv("VT_API_KEY", "")
	if _, err := LookupVirusTotal(context.Background(), srv.URL, hash); err != ErrNoKey {
		t.Fatalf("expected ErrNoKey, got %v", err)
	}
	t.Setenv("VT_API_KEY", "k")
	v, err := LookupVirusTotal(context.Background(), srv.URL, hash)
	if err != nil || !v.Known || v.Malicious != 5 || gotKey != "k" || gotPath != "/api/v3/files/"+hash {
		t.Fatalf("%+v %v key=%q path=%q", v, err, gotKey, gotPath)
	}
	if v, _ := LookupVirusTotal(context.Background(), srv.URL, strings.Repeat("0", 64)); v == nil || v.Known {
		t.Fatalf("404 must mean unknown: %+v", v)
	}
	if _, err := LookupVirusTotal(context.Background(), srv.URL, "short"); err == nil {
		t.Fatal("bad hash accepted")
	}
}
