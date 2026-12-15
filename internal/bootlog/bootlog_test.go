package bootlog

import (
	"context"
	"strings"
	"testing"
)

const sampleXML = `<Event><System><Provider Name="Service Control Manager"/><EventID Qualifiers="49152">7000</EventID><Level>2</Level><TimeCreated SystemTime="2026-12-15T05:00:03.123456700Z"/></System>
<EventData><Data>FooSvc</Data><Data>%%1275</Data></EventData><RenderingInfo Culture="en-US"><Message>The FooSvc service failed to start.</Message></RenderingInfo></Event>
<Event><System><Provider Name="Microsoft-Windows-Kernel-Power"/><EventID>41</EventID><Level>1</Level><TimeCreated SystemTime="2026-12-15T05:00:01Z"/></System><EventData><Data>0x0</Data></EventData></Event>`

func TestParseWevtutilXML(t *testing.T) {
	es, err := ParseWevtutilXML([]byte(sampleXML))
	if err != nil || len(es) != 2 {
		t.Fatalf("%v %+v", err, es)
	}
	if es[0].ID != "7000" || es[0].Level != "error" || !strings.Contains(es[0].Message, "failed to start") || es[0].Time.IsZero() {
		t.Fatalf("event 0: %+v", es[0])
	}
	if es[1].Level != "critical" || es[1].Message != "0x0" { // no rendered message: falls back to data
		t.Fatalf("event 1: %+v", es[1])
	}
	if _, err := ParseWevtutilXML([]byte("<Event><System>")); err == nil {
		t.Fatal("broken xml must be an error")
	}
}

func TestParseJournalJSON(t *testing.T) {
	raw := `{"__REALTIME_TIMESTAMP":"1765774800000000","PRIORITY":"3","_SYSTEMD_UNIT":"foo.service","MESSAGE":"boom"}
not json
{"__REALTIME_TIMESTAMP":"1765774801000000","PRIORITY":"4","SYSLOG_IDENTIFIER":"kernel","MESSAGE":"warn"}
`
	es := ParseJournalJSON([]byte(raw))
	if len(es) != 2 || es[0].Level != "error" || es[0].Source != "foo.service" || es[1].Level != "warning" || es[1].Source != "kernel" {
		t.Fatalf("%+v", es)
	}
}

func TestCollectNeverPanicsAndReportsMissingTools(t *testing.T) {
	r := Collect(context.Background())
	if r.Entries == nil || r.OS == "" {
		t.Fatalf("bad report: %+v", r)
	}
	if len(r.Entries) == 0 && r.Collector == "" && len(r.Notes) == 0 {
		t.Fatal("an empty result must explain itself")
	}
}

func FuzzParseWevtutilXML(f *testing.F) {
	f.Add([]byte(sampleXML))
	f.Fuzz(func(t *testing.T, b []byte) { ParseWevtutilXML(b) })
}
