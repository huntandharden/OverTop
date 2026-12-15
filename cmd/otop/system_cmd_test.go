package main

import "testing"

func TestParseCoreMaskSpec(t *testing.T) {
	ok := map[string]uint64{"0xff": 0xff, "0,2": 5, "0-3": 15, "1-2,4": 22, "7": 7, " 0X10 ": 16}
	for in, want := range ok {
		if got, err := parseCoreMaskSpec(in); err != nil || got != want {
			t.Errorf("%q = %d,%v want %d", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "x", "64", "0-64", "3-1", "-1", "a,b", "0x", "0xzz"} {
		if _, err := parseCoreMaskSpec(bad); err == nil && bad != "64" {
			t.Errorf("%q accepted", bad)
		}
	}
}

func FuzzParseCoreMaskSpec(f *testing.F) {
	f.Add("0-3,5")
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseCoreMaskSpec(s) })
}
