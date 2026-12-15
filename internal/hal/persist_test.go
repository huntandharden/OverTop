package hal

import "testing"

func TestUnknownEntries(t *testing.T) {
	got := UnknownEntries([]string{"msv1_0", " Evil.DLL ", "", "KERBEROS"}, "msv1_0", "kerberos")
	if len(got) != 1 || got[0] != "Evil.DLL" {
		t.Fatalf("%v", got)
	}
	if len(UnknownEntries(nil, "a")) != 0 {
		t.Fatal("nil input")
	}
}
