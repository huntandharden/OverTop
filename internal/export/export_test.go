package export

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/huntandharden/OverTop/internal/detect"
	"github.com/huntandharden/OverTop/internal/storage"
)

func docs() []Doc {
	f := detect.Finding{RuleID: "r1", Title: "T", Technique: "T1059", Confidence: detect.High, PID: 7, Process: "p", Parent: "q", CommandLine: "p -x"}
	return []Doc{FromFinding(f, "h", time.Unix(0, 0)), FromGovernorEvent(storage.GovernorEvent{Action: "kill", PID: 7, ProcessName: "p", DryRun: true}, "h")}
}

func TestECSShape(t *testing.T) {
	d := docs()[0]
	if d["@timestamp"] != "1970-01-01T00:00:00Z" || d["event"].(Doc)["kind"] != "alert" || d["rule"].(Doc)["id"] != "r1" {
		t.Fatalf("%v", d)
	}
	if d["threat"].(Doc)["technique"].(Doc)["id"].([]string)[0] != "T1059" {
		t.Fatal("technique missing")
	}
	b, _ := NDJSON(docs())
	if strings.Count(string(b), "\n") != 2 {
		t.Fatalf("not NDJSON: %q", b)
	}
}

func TestSendFileHTTPSyslog(t *testing.T) {
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "o.ndjson")
	if err := Send(ctx, p, docs()); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(p); strings.Count(string(b), "\n") != 2 {
		t.Fatal("file output")
	}

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = r.Header.Get("Content-Type") + "|" + string(b)
	}))
	defer srv.Close()
	if err := Send(ctx, srv.URL, docs()); err != nil || !strings.HasPrefix(got, "application/x-ndjson|") {
		t.Fatalf("http: %v %q", err, got)
	}
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) }))
	defer bad.Close()
	if Send(ctx, bad.URL, docs()) == nil {
		t.Fatal("HTTP 500 not reported")
	}

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	lines := make(chan string, 4)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r := bufio.NewReader(c)
		b, _ := io.ReadAll(r)
		lines <- string(b)
	}()
	if err := Send(ctx, "syslog+tcp://"+ln.Addr().String(), docs()); err != nil {
		t.Fatal(err)
	}
	select {
	case s := <-lines:
		if !strings.Contains(s, "<134>1 ") || !strings.Contains(s, "overtop") {
			t.Fatalf("syslog: %q", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no syslog data")
	}
	if Send(ctx, "syslog+ftp://x:1", docs()) == nil {
		t.Fatal("bad transport accepted")
	}
}

func TestOCSFShape(t *testing.T) {
	f := detect.Finding{RuleID: "r1", Title: "T", Technique: "T1059", Confidence: detect.High, PID: 7, Process: "p"}
	d := OCSFFromFinding(f, "h", time.UnixMilli(1500))
	if d["class_uid"] != 2004 || d["severity_id"] != 4 || d["time"] != int64(1500) || d["type_uid"] != 200401 {
		t.Fatalf("%v", d)
	}
	if d["finding_info"].(Doc)["attacks"].([]Doc)[0]["technique"].(Doc)["uid"] != "T1059" {
		t.Fatal("technique")
	}
	a := OCSFFromGovernorEvent(storage.GovernorEvent{Action: "kill", PID: 3, Timestamp: time.UnixMilli(9)}, "h")
	if a["class_uid"] != 1007 || a["activity_name"] != "kill" || a["time"] != int64(9) {
		t.Fatalf("%v", a)
	}
}
