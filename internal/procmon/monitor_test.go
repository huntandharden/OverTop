package procmon

import (
	"testing"

	"github.com/huntandharden/OverTop/internal/platform"
)

func TestProcmonFilterRulesAndSummary(t *testing.T) {
	prov := platform.New()
	defer prov.Close()

	mon := NewMonitor(prov, 1000)
	mon.Emit(CatProcess, 1200, "chrome.exe", "Process Create", `C:\Program Files\Chrome\chrome.exe`, "SUCCESS", "PPID=400")
	mon.Emit(CatFileSystem, 1200, "chrome.exe", "WriteFile", `C:\Users\demo\cache.tmp`, "SUCCESS", "Wrote 64 KiB")
	mon.Emit(CatRegistry, 900, "regedit.exe", "RegSetValue (New)", `HKCU\...\Run\Updater`, "SUCCESS", "Data=updater.exe")
	mon.Emit(CatNetwork, 1200, "chrome.exe", "TCP Connect", "192.168.1.10:54321 -> 1.1.1.1:443", "ESTABLISHED", "TCP")

	flt := DefaultFilterConfig()
	flt.Rules = []FilterRule{
		{Field: "process", Relation: "contains", Value: "chrome", Action: "include"},
		{Field: "path", Relation: "ends_with", Value: ".tmp", Action: "exclude"},
	}
	mon.SetFilter(flt)

	matched, total := mon.Query(100)
	if total != 4 || len(matched) != 2 {
		t.Fatalf("expected 2 filtered chrome non-.tmp events out of 4 total, got %d/%d: %+v", len(matched), total, matched)
	}

	summary := mon.Summarize()
	if len(summary) != 2 || summary[0].ProcessName != "chrome.exe" || summary[0].TotalEvents != 3 {
		t.Fatalf("unexpected activity summary: %+v", summary)
	}
}

func TestUnattributedEvents(t *testing.T) {
	m := NewMonitor(nil, 100)
	m.record(CatFileSystem, 0, "", "Modify", "sample", "OBSERVED", "", "directory", "notification", 0)
	events, _ := m.Query(10)
	if len(events) != 1 || events[0].PIDKnown || events[0].Source != "directory" || len(m.Summarize()) != 0 {
		t.Fatal("incorrect event attribution")
	}
}
