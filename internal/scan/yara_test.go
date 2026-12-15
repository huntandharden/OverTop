package scan

import (
	"strings"
	"testing"
)

func yscan(t *testing.T, src string, data []byte) []string {
	t.Helper()
	rules, err := ParseYARA(src)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range ScanYARA(data, rules) {
		names = append(names, m.Rule)
	}
	return names
}

func TestYaraCore(t *testing.T) {
	rules := `
/* header */
rule Mimi : tag1 tag2 {
  meta:
    author = "x"
    score = 80
  strings:
    $a = "mimikatz" nocase
    $b = "sekurlsa" wide ascii
    $h = { 4D 5A ?? ?? 03 }
    $r = /pass(word)?=\w+/i
  condition:
    ($a and $b) or ($h at 0 and #r >= 1)
}
rule SizeAndMagic {
  strings: $m = "MZ"
  condition: uint16(0) == 0x5A4D and filesize < 1KB
}
`
	if got := yscan(t, rules, []byte("xx MIMIKATZ and sekurlsa here")); strings.Join(got, ",") != "Mimi" {
		t.Fatalf("text rule: %v", got)
	}
	pe := append([]byte{0x4D, 0x5A, 0x90, 0x00, 0x03}, []byte(" Password=hunter2 ")...)
	if got := yscan(t, rules, pe); strings.Join(got, ",") != "Mimi,SizeAndMagic" {
		t.Fatalf("hex+regex+uint16: %v", got)
	}
	if got := yscan(t, rules, []byte("nothing here")); len(got) != 0 {
		t.Fatalf("false positive: %v", got)
	}
}

func TestYaraQuantifiersAndHexJumps(t *testing.T) {
	rules := `
rule Two { strings: $a = "AAA" $b = "BBB" $c = "CCC" condition: 2 of them }
rule AnyPrefix { strings: $x1 = "one" $x2 = "two" $y = "zzz" condition: any of ($x*) and not $y }
rule All { strings: $a = "AAA" $b = "BBB" condition: all of them }
rule None { strings: $a = "AAA" condition: none of them }
rule Jump { strings: $j = { 41 [1-3] 44 } condition: $j }
rule Alt { strings: $k = { 41 ( 42 | 43 ) 44 } condition: $k }
rule Full { strings: $f = "cat" fullword condition: $f }
`
	got := func(d string) string { return strings.Join(yscan(t, rules, []byte(d)), ",") }
	if g := got("AAA BBB"); g != "Two,All" {
		t.Errorf("AAA BBB: %s", g)
	}
	if g := got("one"); !strings.Contains(g, "AnyPrefix") || strings.Contains(g, "Two") {
		t.Errorf("one: %s", g)
	}
	if g := got("one zzz"); strings.Contains(g, "AnyPrefix") {
		t.Errorf("not $y ignored: %s", g)
	}
	if g := got("xxx"); g != "None" {
		t.Errorf("none-of: %s", g)
	}
	if g := got("A??D"); !strings.Contains(g, "Jump") {
		t.Errorf("jump: %s", g)
	}
	if g := got("ABD"); !strings.Contains(g, "Alt") || strings.Contains(g, "Jump") && false {
		t.Errorf("alt: %s", g)
	}
	if g := got("ACD"); !strings.Contains(g, "Alt") {
		t.Errorf("alt2: %s", g)
	}
	if g := got("AED"); strings.Contains(g, "Alt") {
		t.Errorf("alt must not match AED: %s", g)
	}
	if g := got("concatenate"); strings.Contains(g, "Full") {
		t.Errorf("fullword matched inside word: %s", g)
	}
	if g := got("the cat sat"); !strings.Contains(g, "Full") {
		t.Errorf("fullword missed: %s", g)
	}
}

func TestYaraRejectsUnsupportedLoudly(t *testing.T) {
	bad := map[string]string{
		"import":   `import "pe" rule a { condition: true }`,
		"include":  `include "x.yar"`,
		"global":   `global rule a { condition: true }`,
		"xor":      `rule a { strings: $a = "x" xor condition: $a }`,
		"base64":   `rule a { strings: $a = "x" base64 condition: $a }`,
		"for":      `rule a { strings: $a = "x" condition: for any i in (1..3) : ( $a ) }`,
		"at-sign":  `rule a { strings: $a = "x" condition: @a[1] > 0 }`,
		"unknown":  `rule a { condition: $nope }`,
		"nocond":   `rule a { strings: $a = "x" }`,
		"nibble":   `rule a { strings: $a = { 4? 41 } condition: $a }`,
		"badregex": `rule a { strings: $a = /(/ condition: $a }`,
		"junk":     `this is not yara`,
	}
	for n, src := range bad {
		if _, err := ParseYARA(src); err == nil {
			t.Errorf("%s: expected an error", n)
		}
	}
}

func TestYaraPrivateAndWide(t *testing.T) {
	rules := `private rule P { strings: $a = "AA" condition: $a }
rule W { strings: $w = "hi" wide condition: $w }`
	if g := yscan(t, rules, []byte("AA h\x00i\x00")); strings.Join(g, ",") != "W" {
		t.Fatalf("private rule must not be reported, wide must match: %v", g)
	}
}

func FuzzParseYARA(f *testing.F) {
	f.Add(`rule a { strings: $a = "x" nocase $b = { 41 ?? [1-2] (42|43) } $c = /a+/ i condition: any of them and filesize < 5MB }`)
	f.Fuzz(func(t *testing.T, s string) {
		if rules, err := ParseYARA(s); err == nil {
			ScanYARA([]byte("AAAA BBBB\x00\x01"), rules)
		}
	})
}
