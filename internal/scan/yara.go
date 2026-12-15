package scan

// A pragmatic YARA subset. Supported: rule/private rule, tags (ignored), meta (ignored),
// strings: text ("..." with nocase wide ascii fullword), hex ({ 4D 5A ?? [2-4] (AA|BB) }),
// regex (/.../ with i and s suffix); conditions: and/or/not, parentheses, $a, $a at N,
// #a, filesize (KB/MB), uint8/16/32 and the "be" variants, == != < > <= >=, + -,
// any/all/none/N of them | ($a,$b*), true/false. Everything else (imports/modules, for,
// xor/base64 modifiers, "in", @a[n], include, global rules) is a parse error, never silently
// ignored. Rules that fail to parse are reported; scanning never guesses.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxRegexScanBytes bounds regex/wildcard-hex scanning (the data is Latin-1 expanded for Go's regexp).
const MaxRegexScanBytes = 32 << 20

type yStr struct {
	id       string
	forms    [][]byte // literal byte forms (ascii/wide)
	nocase   bool
	fullword bool
	re       *regexp.Regexp // for regex and wildcard-hex strings
}

type YaraRule struct {
	Name    string
	private bool
	strs    map[string]*yStr
	order   []string
	cond    func(*yctx) int64
}

type yctx struct {
	data  []byte
	lower []byte
	lat1  string
	cache map[string][]int
}

// ---------- parsing ----------

type yparser struct {
	s   string
	pos int
}

func (p *yparser) err(f string, a ...any) error {
	line := 1 + strings.Count(p.s[:min(p.pos, len(p.s))], "\n")
	return fmt.Errorf("yara line %d: %s", line, fmt.Sprintf(f, a...))
}

func (p *yparser) ws() {
	for p.pos < len(p.s) {
		switch {
		case p.s[p.pos] == ' ' || p.s[p.pos] == '\t' || p.s[p.pos] == '\n' || p.s[p.pos] == '\r':
			p.pos++
		case strings.HasPrefix(p.s[p.pos:], "//"):
			for p.pos < len(p.s) && p.s[p.pos] != '\n' {
				p.pos++
			}
		case strings.HasPrefix(p.s[p.pos:], "/*"):
			i := strings.Index(p.s[p.pos+2:], "*/")
			if i < 0 {
				p.pos = len(p.s)
			} else {
				p.pos += i + 4
			}
		default:
			return
		}
	}
}

func isIdent(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func (p *yparser) ident() string {
	p.ws()
	st := p.pos
	for p.pos < len(p.s) && isIdent(p.s[p.pos]) {
		p.pos++
	}
	return p.s[st:p.pos]
}

func (p *yparser) peekIdent() string { save := p.pos; id := p.ident(); p.pos = save; return id }

func (p *yparser) accept(c byte) bool {
	p.ws()
	if p.pos < len(p.s) && p.s[p.pos] == c {
		p.pos++
		return true
	}
	return false
}

// ParseYARA compiles a .yar source into rules.
func ParseYARA(src string) ([]YaraRule, error) {
	if len(src) > 1<<20 {
		return nil, fmt.Errorf("yara source larger than 1 MiB")
	}
	p := &yparser{s: src}
	var rules []YaraRule
	for {
		p.ws()
		if p.pos >= len(p.s) {
			return rules, nil
		}
		kw := p.ident()
		private := false
		for kw == "private" {
			private = true
			kw = p.ident()
		}
		switch kw {
		case "rule":
		case "import", "include":
			return nil, p.err("%q is not supported", kw)
		case "global":
			return nil, p.err("global rules are not supported")
		default:
			return nil, p.err("expected 'rule', found %q", kw)
		}
		r, err := p.rule()
		if err != nil {
			return nil, err
		}
		r.private = private
		rules = append(rules, *r)
	}
}

func (p *yparser) rule() (*YaraRule, error) {
	name := p.ident()
	if name == "" {
		return nil, p.err("missing rule name")
	}
	if p.accept(':') { // tags
		for {
			p.ws()
			if p.pos < len(p.s) && p.s[p.pos] == '{' {
				break
			}
			if p.ident() == "" {
				return nil, p.err("bad tag list")
			}
		}
	}
	if !p.accept('{') {
		return nil, p.err("expected '{' after rule name")
	}
	r := &YaraRule{Name: name, strs: map[string]*yStr{}}
	var condSrc string
	for {
		p.ws()
		if p.accept('}') {
			break
		}
		sec := p.ident()
		if !p.accept(':') {
			return nil, p.err("expected section (meta:, strings:, condition:), found %q", sec)
		}
		switch sec {
		case "meta":
			for {
				id := p.peekIdent()
				if id == "strings" || id == "condition" || id == "" {
					break
				}
				p.ident()
				if !p.accept('=') {
					return nil, p.err("bad meta entry")
				}
				p.ws()
				if p.pos < len(p.s) && p.s[p.pos] == '"' {
					if _, err := p.quoted(); err != nil {
						return nil, err
					}
				} else {
					p.ident()
					if p.accept('-') {
						p.ident()
					}
				}
			}
		case "strings":
			for {
				p.ws()
				if p.pos >= len(p.s) || p.s[p.pos] != '$' {
					break
				}
				if err := p.stringDef(r); err != nil {
					return nil, err
				}
			}
		case "condition":
			depth, st := 0, p.pos
			for ; p.pos < len(p.s); p.pos++ {
				c := p.s[p.pos]
				if c == '"' {
					if _, err := p.quoted(); err != nil {
						return nil, err
					}
					p.pos--
				} else if c == '{' {
					depth++
				} else if c == '}' {
					if depth == 0 {
						break
					}
					depth--
				}
			}
			condSrc = p.s[st:p.pos]
		default:
			return nil, p.err("unknown section %q", sec)
		}
	}
	if strings.TrimSpace(condSrc) == "" {
		return nil, fmt.Errorf("yara rule %q has no condition", name)
	}
	c := &ycond{r: r, toks: lexCond(condSrc)}
	f := c.or()
	if c.err == nil && c.i < len(c.toks) {
		c.err = fmt.Errorf("unexpected %q", c.toks[c.i])
	}
	if c.err != nil {
		return nil, fmt.Errorf("yara rule %q condition: %v", name, c.err)
	}
	r.cond = f
	return r, nil
}

func (p *yparser) quoted() (string, error) {
	p.pos++ // opening quote
	var b strings.Builder
	for p.pos < len(p.s) {
		c := p.s[p.pos]
		switch {
		case c == '"':
			p.pos++
			return b.String(), nil
		case c == '\\' && p.pos+1 < len(p.s):
			p.pos++
			switch e := p.s[p.pos]; e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case 'x':
				if p.pos+2 >= len(p.s) {
					return "", p.err("bad \\x escape")
				}
				v, err := strconv.ParseUint(p.s[p.pos+1:p.pos+3], 16, 8)
				if err != nil {
					return "", p.err("bad \\x escape")
				}
				b.WriteByte(byte(v))
				p.pos += 2
			default:
				b.WriteByte(e)
			}
			p.pos++
		case c == '\n':
			return "", p.err("unterminated string")
		default:
			b.WriteByte(c)
			p.pos++
		}
	}
	return "", p.err("unterminated string")
}

func (p *yparser) stringDef(r *YaraRule) error {
	p.pos++ // $
	id := p.ident()
	if id == "" && false {
		return p.err("anonymous strings are not supported")
	}
	if !p.accept('=') {
		return p.err("expected '=' after $%s", id)
	}
	if _, dup := r.strs["$"+id]; dup {
		return p.err("duplicate string $%s", id)
	}
	p.ws()
	s := &yStr{id: "$" + id}
	var text string
	kind := ""
	var err error
	switch {
	case p.pos < len(p.s) && p.s[p.pos] == '"':
		kind = "text"
		if text, err = p.quoted(); err != nil {
			return err
		}
	case p.pos < len(p.s) && p.s[p.pos] == '{':
		kind = "hex"
		end := strings.IndexByte(p.s[p.pos:], '}')
		if end < 0 {
			return p.err("unterminated hex string")
		}
		text = p.s[p.pos+1 : p.pos+end]
		p.pos += end + 1
	case p.pos < len(p.s) && p.s[p.pos] == '/':
		kind = "regex"
		i := p.pos + 1
		for i < len(p.s) && !(p.s[i] == '/' && p.s[i-1] != '\\') {
			if p.s[i] == '\n' {
				return p.err("unterminated regex")
			}
			i++
		}
		if i >= len(p.s) {
			return p.err("unterminated regex")
		}
		text = p.s[p.pos+1 : i]
		p.pos = i + 1
		flags := ""
		for p.pos < len(p.s) && (p.s[p.pos] == 'i' || p.s[p.pos] == 's') {
			flags += string(p.s[p.pos])
			p.pos++
		}
		if flags != "" {
			text = "(?" + flags + ")" + text
		}
	default:
		return p.err("string $%s: expected text, hex or regex", id)
	}
	wide, ascii := false, false
	for { // modifiers on the same logical line
		save := p.pos
		p.ws()
		if p.pos >= len(p.s) || p.s[p.pos] == '$' {
			break
		}
		m := p.peekIdent()
		if m == "" || m == "condition" || m == "strings" || m == "meta" {
			p.pos = save
			p.ws()
			break
		}
		p.ident()
		switch m {
		case "nocase":
			s.nocase = true
		case "wide":
			wide = true
		case "ascii":
			ascii = true
		case "fullword":
			s.fullword = true
		case "private":
		default:
			return p.err("string modifier %q is not supported", m)
		}
	}
	switch kind {
	case "text":
		if text == "" {
			return p.err("empty string $%s", id)
		}
		b := []byte(text)
		if s.nocase {
			b = bytes.ToLower(b)
		}
		if wide && !ascii {
			s.forms = [][]byte{widen(b)}
		} else {
			s.forms = [][]byte{b}
			if wide {
				s.forms = append(s.forms, widen(b))
			}
		}
	case "hex":
		lit, re, err := compileHex(text)
		if err != nil {
			return p.err("hex string $%s: %v", id, err)
		}
		s.forms, s.re = lit, re
	case "regex":
		re, err := regexp.Compile(text)
		if err != nil {
			return p.err("regex $%s: %v", id, err)
		}
		s.re = re
	}
	r.strs[s.id] = s
	r.order = append(r.order, s.id)
	return nil
}

func widen(b []byte) []byte {
	w := make([]byte, 0, len(b)*2)
	for _, c := range b {
		w = append(w, c, 0)
	}
	return w
}

// compileHex returns a literal when the pattern has no wildcards, else a regexp over
// Latin-1 expanded data ((?s) so . matches any byte).
func compileHex(src string) ([][]byte, *regexp.Regexp, error) {
	toks := regexp.MustCompile(`\(|\)|\||\[[0-9\-]*\]|[0-9A-Fa-f?]{2}`).FindAllString(src, -1)
	if strings.Join(toks, "") != strings.Join(strings.Fields(src), "") {
		return nil, nil, fmt.Errorf("unsupported hex syntax")
	}
	var lit []byte
	var re strings.Builder
	re.WriteString("(?s)")
	simple := true
	for _, t := range toks {
		switch {
		case t == "(" || t == ")" || t == "|":
			simple = false
			re.WriteString(t)
		case t[0] == '[':
			simple = false
			body := strings.Trim(t, "[]")
			if body == "" {
				re.WriteString(".*?")
			} else if lo, hi, ok := strings.Cut(body, "-"); ok {
				if hi == "" {
					re.WriteString(".{" + lo + ",}?")
				} else {
					re.WriteString(".{" + lo + "," + hi + "}?")
				}
			} else {
				re.WriteString(".{" + body + "}")
			}
		case t == "??":
			simple = false
			re.WriteString(".")
		case strings.Contains(t, "?"):
			return nil, nil, fmt.Errorf("nibble wildcards (%s) are not supported", t)
		default:
			v, _ := strconv.ParseUint(t, 16, 8)
			lit = append(lit, byte(v))
			fmt.Fprintf(&re, `\x%02x`, v)
		}
	}
	if len(toks) == 0 {
		return nil, nil, fmt.Errorf("empty hex string")
	}
	if simple {
		return [][]byte{lit}, nil, nil
	}
	rx, err := regexp.Compile(re.String())
	return nil, rx, err
}

// ---------- matching ----------

func latin1(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) + len(b)/4)
	for _, c := range b {
		sb.WriteRune(rune(c))
	}
	return sb.String()
}

func (c *yctx) matches(s *yStr) []int {
	if m, ok := c.cache[s.id]; ok {
		return m
	}
	var offs []int
	const capHits = 10000
	if s.re != nil {
		if len(c.data) > MaxRegexScanBytes {
			c.cache[s.id] = nil
			return nil
		}
		if c.lat1 == "" {
			c.lat1 = latin1(c.data)
		}
		runes, last := 0, 0
		for _, ix := range s.re.FindAllStringIndex(c.lat1, capHits) {
			runes += utf8.RuneCountInString(c.lat1[last:ix[0]]) // byte offset in the original data
			last = ix[0]
			offs = append(offs, runes)
		}
	}
	hay := c.data
	if s.nocase {
		hay = c.lower
	}
	for _, f := range s.forms {
		for from := 0; from < len(hay) && len(offs) < capHits; {
			i := bytes.Index(hay[from:], f)
			if i < 0 {
				break
			}
			at := from + i
			if !s.fullword || wordBoundary(hay, at, len(f)) {
				offs = append(offs, at)
			}
			from = at + 1
		}
	}
	c.cache[s.id] = offs
	return offs
}

func wordBoundary(b []byte, at, n int) bool {
	alnum := func(c byte) bool { return c < utf8.RuneSelf && (unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))) }
	return (at == 0 || !alnum(b[at-1])) && (at+n >= len(b) || !alnum(b[at+n]))
}

// ScanYARA evaluates rules against data; private rules are not reported.
func ScanYARA(data []byte, rules []YaraRule) []Match {
	ctx := &yctx{data: data, lower: bytes.ToLower(data), cache: map[string][]int{}}
	var out []Match
	for _, r := range rules {
		if r.private || r.cond(ctx) == 0 {
			continue
		}
		hits := 0
		for _, id := range r.order {
			if len(ctx.matches(r.strs[id])) > 0 {
				hits++
			}
		}
		out = append(out, Match{Rule: r.Name, Hits: hits})
	}
	return out
}

// ScanFileYARA reads a regular file (up to MaxFileBytes) and scans it.
func ScanFileYARA(path string, rules []YaraRule) ([]Match, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Size() > MaxFileBytes {
		return nil, fmt.Errorf("%s exceeds the %d MiB scan limit", path, MaxFileBytes>>20)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes))
	if err != nil {
		return nil, err
	}
	return ScanYARA(data, rules), nil
}

// ---------- condition language ----------

type ycond struct {
	r    *YaraRule
	toks []string
	i    int
	err  error
}

var yTok = regexp.MustCompile(`0x[0-9A-Fa-f]+|\d+|\$\w*\*?|#\w+|[A-Za-z_]\w*|==|!=|<=|>=|[<>+\-*()=,]`)

func lexCond(s string) []string {
	// strip comments
	s = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`).ReplaceAllString(s, " ")
	return yTok.FindAllString(s, -1)
}

func (c *ycond) peek() string {
	if c.i < len(c.toks) {
		return c.toks[c.i]
	}
	return ""
}
func (c *ycond) next() string { t := c.peek(); c.i++; return t }
func (c *ycond) fail(f string, a ...any) func(*yctx) int64 {
	if c.err == nil {
		c.err = fmt.Errorf(f, a...)
	}
	return func(*yctx) int64 { return 0 }
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func (c *ycond) or() func(*yctx) int64 {
	l := c.and()
	for c.peek() == "or" {
		c.next()
		r, a := c.and(), l
		l = func(x *yctx) int64 { return b2i(a(x) != 0 || r(x) != 0) }
	}
	return l
}
func (c *ycond) and() func(*yctx) int64 {
	l := c.not()
	for c.peek() == "and" {
		c.next()
		r, a := c.not(), l
		l = func(x *yctx) int64 { return b2i(a(x) != 0 && r(x) != 0) }
	}
	return l
}
func (c *ycond) not() func(*yctx) int64 {
	if c.peek() == "not" {
		c.next()
		f := c.not()
		return func(x *yctx) int64 { return b2i(f(x) == 0) }
	}
	return c.cmp()
}
func (c *ycond) cmp() func(*yctx) int64 {
	l := c.add()
	if op := c.peek(); op == "==" || op == "!=" || op == "<" || op == ">" || op == "<=" || op == ">=" {
		c.next()
		r, a := c.add(), l
		return func(x *yctx) int64 {
			p, q := a(x), r(x)
			switch op {
			case "==":
				return b2i(p == q)
			case "!=":
				return b2i(p != q)
			case "<":
				return b2i(p < q)
			case ">":
				return b2i(p > q)
			case "<=":
				return b2i(p <= q)
			}
			return b2i(p >= q)
		}
	}
	return l
}
func (c *ycond) add() func(*yctx) int64 {
	l := c.primary()
	for c.peek() == "+" || c.peek() == "-" || c.peek() == "*" {
		op := c.next()
		r, a := c.primary(), l
		l = func(x *yctx) int64 {
			switch op {
			case "+":
				return a(x) + r(x)
			case "-":
				return a(x) - r(x)
			}
			return a(x) * r(x)
		}
	}
	return l
}

func (c *ycond) strsMatching(pat string) []*yStr {
	var out []*yStr
	for _, id := range c.r.order {
		if pat == "$*" || pat == id || (strings.HasSuffix(pat, "*") && strings.HasPrefix(id, strings.TrimSuffix(pat, "*"))) {
			out = append(out, c.r.strs[id])
		}
	}
	return out
}

func (c *ycond) primary() func(*yctx) int64 {
	t := c.next()
	switch {
	case t == "":
		return c.fail("condition ends unexpectedly")
	case t == "(":
		f := c.or()
		if c.next() != ")" {
			return c.fail("missing )")
		}
		return f
	case t == "true":
		return func(*yctx) int64 { return 1 }
	case t == "false":
		return func(*yctx) int64 { return 0 }
	case t == "filesize":
		return func(x *yctx) int64 { return int64(len(x.data)) }
	case t[0] >= '0' && t[0] <= '9':
		n, err := strconv.ParseInt(t, 0, 64)
		if err != nil {
			return c.fail("bad number %q", t)
		}
		if u := c.peek(); u == "KB" || u == "MB" {
			c.next()
			if u == "KB" {
				n <<= 10
			} else {
				n <<= 20
			}
		}
		if c.peek() == "of" { // N of ...
			c.next()
			return c.of(int(n), false)
		}
		return func(*yctx) int64 { return n }
	case t == "any" || t == "all" || t == "none":
		if c.next() != "of" {
			return c.fail("expected 'of' after %s", t)
		}
		return c.of(0, true, t)
	case strings.HasPrefix(t, "#"):
		s := c.r.strs["$"+t[1:]]
		if s == nil {
			return c.fail("unknown string %s", t)
		}
		return func(x *yctx) int64 { return int64(len(x.matches(s))) }
	case strings.HasPrefix(t, "$"):
		s := c.r.strs[t]
		if s == nil {
			return c.fail("unknown string %s", t)
		}
		if c.peek() == "at" {
			c.next()
			at := c.add()
			return func(x *yctx) int64 {
				want := at(x)
				for _, o := range x.matches(s) {
					if int64(o) == want {
						return 1
					}
				}
				return 0
			}
		}
		if c.peek() == "in" {
			return c.fail("'in' ranges are not supported")
		}
		return func(x *yctx) int64 { return b2i(len(x.matches(s)) > 0) }
	case strings.HasPrefix(t, "uint") || strings.HasPrefix(t, "int"):
		if c.next() != "(" {
			return c.fail("expected ( after %s", t)
		}
		off := c.add()
		if c.next() != ")" {
			return c.fail("missing )")
		}
		size, be, signed := 0, strings.HasSuffix(t, "be"), !strings.HasPrefix(t, "u")
		switch strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(t, "u"), "int"), "be") {
		case "8":
			size = 1
		case "16":
			size = 2
		case "32":
			size = 4
		default:
			return c.fail("unknown function %s", t)
		}
		return func(x *yctx) int64 {
			o := off(x)
			if o < 0 || int(o)+size > len(x.data) {
				return -1 << 62 // undefined: never equals a sane constant
			}
			b := x.data[o : int(o)+size]
			var v uint64
			switch {
			case size == 1:
				v = uint64(b[0])
			case size == 2 && be:
				v = uint64(binary.BigEndian.Uint16(b))
			case size == 2:
				v = uint64(binary.LittleEndian.Uint16(b))
			case be:
				v = uint64(binary.BigEndian.Uint32(b))
			default:
				v = uint64(binary.LittleEndian.Uint32(b))
			}
			if signed {
				switch size {
				case 1:
					return int64(int8(v))
				case 2:
					return int64(int16(v))
				}
				return int64(int32(v))
			}
			return int64(v)
		}
	}
	return c.fail("unsupported token %q (imports, modules, 'for', '@' and 'in' are not supported)", t)
}

// of parses "them" or "($a, $b*)" after "N of" / "any of".
func (c *ycond) of(n int, quant bool, q ...string) func(*yctx) int64 {
	var set []*yStr
	if c.peek() == "them" {
		c.next()
		set = c.strsMatching("$*")
	} else if c.next() == "(" {
		for {
			t := c.next()
			if !strings.HasPrefix(t, "$") {
				return c.fail("expected a string set, found %q", t)
			}
			ms := c.strsMatching(t)
			if len(ms) == 0 {
				return c.fail("no string matches %s", t)
			}
			set = append(set, ms...)
			if c.peek() == "," {
				c.next()
				continue
			}
			if c.next() != ")" {
				return c.fail("missing ) in string set")
			}
			break
		}
	} else {
		return c.fail("expected 'them' or a string set")
	}
	if len(set) == 0 {
		return c.fail("empty string set")
	}
	mode := ""
	if quant {
		mode = q[0]
	}
	return func(x *yctx) int64 {
		hit := 0
		for _, s := range set {
			if len(x.matches(s)) > 0 {
				hit++
			}
		}
		switch mode {
		case "any":
			return b2i(hit >= 1)
		case "all":
			return b2i(hit == len(set))
		case "none":
			return b2i(hit == 0)
		}
		return b2i(hit >= n)
	}
}

// ParseAny accepts either the JSON rule format or YARA source (anything not starting with '[')
// and returns a function that scans one file.
func ParseAny(raw []byte) (func(path string) ([]Match, error), error) {
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '[' {
		rules, err := ParseRules(raw)
		if err != nil {
			return nil, err
		}
		return func(p string) ([]Match, error) { return ScanFile(p, rules) }, nil
	}
	rules, err := ParseYARA(string(raw))
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("no rules found")
	}
	return func(p string) ([]Match, error) { return ScanFileYARA(p, rules) }, nil
}
