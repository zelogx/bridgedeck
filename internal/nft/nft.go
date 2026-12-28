// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package nft は、nft list ruleset の文字から、ある通信に当てはまる行だけを選び、どうなるかを調べる。
// 読むだけで、ルールは変えない。分からない書き方は「かもしれない」として残し、言い切らない。
package nft

import (
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Query は、新しい接続の 1 つ目のパケット。分からない項目は空にする
type Query struct {
	From, To         netip.Addr
	Proto            string // tcp / udp
	Port             uint16 // 0 なら分からない
	In, Out          string // 入ってきた NIC と、出ていく NIC
	InBridge, OutBrg string
}

// Result の Action は accept / drop / reject / unsure。Lines は、当てはまった（かもしれない）行
type Result struct {
	Action string
	Lines  []string
	Found  bool // その場所に、見る chain があったか
}

type chain struct {
	hook, policy string
	prio         int
	rules        []string
}

type table struct {
	family, name string
	chains       map[string]*chain
	order        []string
	sets         map[string]string // set と map の elements の中身
}

// Ruleset は、読み込んだルール全体。
type Ruleset struct{ tables []*table }

var (
	base    = regexp.MustCompile(`^type \S+ hook (\S+) (?:device .* )?priority ([^;]+);(?: policy (\S+);)?`)
	comment = regexp.MustCompile(` comment "[^"]*"`)
	prios   = map[string]int{"raw": -300, "mangle": -150, "dstnat": -100, "filter": 0, "security": 50, "srcnat": 100}
)

// Parse は、壊れた行があっても、読めるところだけを読む。
func Parse(s string) *Ruleset {
	r := &Ruleset{}
	var t *table
	var c *chain
	set, open := "", false
	for l := range strings.Lines(s) {
		l = strings.TrimSpace(comment.ReplaceAllString(l, ""))
		f := strings.Fields(l)
		switch {
		case open: // 何行にもわたる elements
			t.sets[set] += " " + strings.TrimSuffix(l, "}")
			open = !strings.HasSuffix(l, "}")
		case l == "" || l[0] == '#':
		case l == "}":
			switch {
			case c != nil:
				c = nil
			case set != "":
				set = ""
			default:
				t = nil
			}
		case len(f) == 4 && f[0] == "table":
			t = &table{family: f[1], name: f[2], chains: map[string]*chain{}, sets: map[string]string{}}
			r.tables = append(r.tables, t)
		case t == nil:
		case c == nil && set == "" && len(f) == 3 && f[2] == "{" && f[0] == "chain":
			c = &chain{policy: "accept"}
			t.chains[f[1]] = c
			t.order = append(t.order, f[1])
		case c == nil && set == "" && len(f) == 3 && f[2] == "{":
			if f[0] == "set" || f[0] == "map" {
				set, t.sets[f[1]] = f[1], ""
			} else {
				set = f[1] // flowtable など。中身は見ない
			}
		case c != nil:
			if m := base.FindStringSubmatch(l); m != nil {
				c.hook, c.prio = m[1], prio(m[2])
				if m[3] != "" {
					c.policy = m[3]
				}
			} else {
				c.rules = append(c.rules, l)
			}
		case set != "":
			if e, ok := strings.CutPrefix(l, "elements = {"); ok {
				open = !strings.HasSuffix(e, "}")
				t.sets[set] = strings.TrimSuffix(e, "}")
			}
		}
	}
	return r
}

func prio(s string) int {
	n, sign := 0, 1
	for _, x := range strings.Fields(s) {
		switch v, err := strconv.Atoi(x); {
		case x == "-":
			sign = -1
		case x == "+":
			sign = 1
		case err == nil:
			n += sign * v
		default:
			n += prios[x]
		}
	}
	return n
}

// Clean は、人が書いた注釈を除く。
func Clean(s string) string { return comment.ReplaceAllString(s, "") }

type match int

const (
	no match = iota
	maybe
	yes
)

type walker struct {
	q     Query
	t     *table
	lines []string
	open  map[string]bool // かもしれない動作
	steps int
}

const maxLines, maxSteps = 24, 20_000

// Walk は、families（inet など）の hook にある base chain を、効く順にたどる。1 つでも止めるものがあれば、止まる。
func (r *Ruleset) Walk(hook string, families []string, q Query) Result {
	type entry struct {
		t    *table
		name string
		c    *chain
	}
	var l []entry
	for _, t := range r.tables {
		if !slices.Contains(families, t.family) || t.family == "ip" && q.From.Is6() || t.family == "ip6" && q.From.Is4() {
			continue
		}
		for _, n := range t.order {
			if c := t.chains[n]; c.hook == hook {
				l = append(l, entry{t, n, c})
			}
		}
	}
	slices.SortStableFunc(l, func(a, b entry) int { return a.c.prio - b.c.prio })
	out := Result{Action: "accept", Found: len(l) > 0}
	for _, e := range l {
		w := &walker{q: q, t: e.t, open: map[string]bool{}}
		a := w.chain(e.name, 0, false)
		if a == "" || a == "return" {
			a = e.c.policy
			if a != "accept" {
				w.lines = append(w.lines, e.name+": policy "+a)
			}
		}
		for x := range w.open {
			if x != a {
				a = "unsure"
			}
		}
		for _, x := range w.lines {
			out.Lines = append(out.Lines, e.t.family+" "+e.t.name+" / "+x)
		}
		if a == "drop" || a == "reject" { // 前の chain が分からなくても、ここで必ず止まる
			out.Action = a
			break
		}
		if a == "unsure" {
			out.Action = a
		}
	}
	if len(out.Lines) > maxLines {
		out.Lines = append(out.Lines[:maxLines:maxLines], "…")
	}
	return out
}

// chain は、決まった動作を返す。空なら、最後まで決まらなかった。loose なら、そもそも通るかが分からない。
func (w *walker) chain(name string, depth int, loose bool) string {
	c := w.t.chains[name]
	if c == nil || depth > 16 {
		w.open["unread"] = true
		return ""
	}
	for _, r := range c.rules {
		if w.steps++; w.steps > maxSteps {
			w.open["unread"] = true
			return ""
		}
		m, act, to := w.rule(r)
		if m == no || act == "" {
			continue
		}
		if act != "jump" && act != "goto" && act != "return" {
			w.lines = append(w.lines, name+": "+r)
		}
		got := act
		if act == "jump" || act == "goto" {
			got = w.chain(to, depth+1, loose || m == maybe)
			if got == "return" || got == "" {
				if act == "goto" && m == yes {
					return "return" // goto は、戻ってこない
				}
				continue
			}
		}
		if m == yes {
			if loose && got != "return" {
				w.open[got] = true
				return ""
			}
			return got
		}
		if got == "return" {
			got = "unread"
		}
		w.open[got] = true
	}
	return ""
}

// split は、{ } と " " をひとかたまりにして、言葉に分ける。
func split(s string) (out []string) {
	for s = strings.TrimSpace(s); s != ""; s = strings.TrimSpace(s) {
		end := strings.IndexByte(s, ' ')
		switch s[0] {
		case '{':
			end = strings.IndexByte(s, '}') + 1
		case '"':
			end = strings.IndexByte(s[1:], '"') + 2
		}
		if end <= 0 || end > len(s) {
			end = len(s)
		}
		out = append(out, s[:end])
		s = s[end:]
	}
	return out
}

func list(s string) (out []string) {
	for x := range strings.SplitSeq(strings.Trim(strings.TrimSpace(s), "{}"), ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// rule は、1 行を左から読む。m は、当てはまるか。
func (w *walker) rule(r string) (m match, act, to string) {
	m = yes
	f := split(r)
	at := func(i int) string {
		if i < len(f) {
			return f[i]
		}
		return ""
	}
	and := func(x match) { m = min(m, x) }
	for i := 0; i < len(f) && m != no; {
		// 値の前の != を読む
		value := func(j int) (string, bool, int) {
			if at(j) == "!=" {
				return at(j + 1), true, j + 2
			}
			return at(j), false, j + 1
		}
		flip := func(x match, not bool) match {
			if not && x != maybe {
				return yes - x
			}
			return x
		}
		switch k := at(i); k {
		case "ip", "ip6":
			if (k == "ip") != w.q.From.Is4() {
				return no, "", ""
			}
			if d := at(i + 1); d == "saddr" || d == "daddr" {
				v, not, n := value(i + 2)
				ip := w.q.From
				if d == "daddr" {
					ip = w.q.To
				}
				and(flip(w.addr(v, ip), not))
				i = n
				continue
			}
			if at(i+1) == "protocol" || at(i+1) == "nexthdr" {
				v, not, n := value(i + 2)
				and(flip(w.proto(v), not))
				i = n
				continue
			}
			return maybe, last(f), ""
		case "tcp", "udp":
			if k != w.q.Proto {
				return no, "", ""
			}
			if at(i+2) == "." { // udp sport . udp dport { 67 . 68 }
				hit := no
				for _, x := range list(at(i + 5)) {
					if _, p, ok := strings.Cut(x, " . "); ok {
						hit = max(hit, min(maybe, w.port(p)))
					}
				}
				and(hit)
				i += 6
				continue
			}
			v, not, n := value(i + 2)
			if at(i+1) == "dport" {
				and(flip(w.port(v), not))
			} else {
				and(maybe)
			}
			i = n
		case "icmp", "icmpv6", "arp", "vlan", "sctp":
			return no, "", ""
		case "ct":
			switch {
			case at(i+1) == "state" && at(i+2) == "vmap": // 新しい接続の分が書いてあるときだけ、当てはまる
				if strings.Contains(at(i+3), "new") {
					return maybe, "unread", ""
				}
				return no, "", ""
			case at(i+1) == "state":
				v, not, n := value(i + 2)
				and(flip(has(slices.Contains(list(v), "new")), not))
				i = n
			case at(i+2) == "set":
				i += 4
			default:
				return maybe, last(f), ""
			}
		case "meta":
			switch at(i + 1) {
			case "l4proto":
				v, not, n := value(i + 2)
				and(flip(w.proto(v), not))
				i = n
			case "protocol":
				v, not, n := value(i + 2)
				own := map[bool]string{true: "ip", false: "ip6"}[w.q.From.Is4()]
				and(flip(has(slices.Contains(list(v), own)), not))
				i = n
			case "pkttype":
				return no, "", ""
			case "ibrname":
				if at(i+2) == "." && at(i+5) == "vmap" {
					if w.q.InBridge == "" || w.q.OutBrg == "" {
						return no, "", ""
					}
					return w.vmap(m, at(i+6), `"`+w.q.InBridge+`" . "`+w.q.OutBrg+`"`)
				}
				return maybe, last(f), ""
			case "iifname", "oifname":
				i++
			default:
				if at(i+2) == "set" {
					i += 4
					continue
				}
				return maybe, last(f), ""
			}
		case "iifname", "oifname", "iif", "oif":
			if at(i+1) == "." { // PVE が付ける、ゲストの MAC の偽装を止める行。偽装していないとみなす
				return no, "", ""
			}
			name := w.q.In
			if k[0] == 'o' {
				name = w.q.Out
			}
			if at(i+1) == "vmap" {
				if name == "" {
					return no, "", ""
				}
				return w.vmap(m, at(i+2), `"`+name+`"`)
			}
			v, not, n := value(i + 1)
			x := maybe
			if name != "" && !strings.HasPrefix(v, "@") && !strings.Contains(v, "*") {
				x = has(slices.ContainsFunc(list(v), func(s string) bool { return strings.Trim(s, `"`) == name }))
			}
			and(flip(x, not))
			i = n
		case "counter":
			i++
			if at(i) == "packets" {
				i += 4
			}
		case "log":
			i++
			for slices.Contains([]string{"prefix", "level", "group", "snaplen", "queue-threshold", "flags"}, at(i)) {
				i += 2
			}
		case "accept", "drop", "return":
			return m, k, ""
		case "reject":
			return m, k, ""
		case "jump", "goto":
			return m, k, at(i + 1)
		case "continue":
			return no, "", ""
		default:
			return min(m, maybe), last(f), ""
		}
	}
	return m, "", ""
}

func has(b bool) match {
	if b {
		return yes
	}
	return no
}

// last は、読めない条件が付いた行の動作。
func last(f []string) string {
	for i := len(f) - 1; i >= 0; i-- {
		switch f[i] {
		case "accept", "drop", "reject":
			return f[i]
		case "jump", "goto", "vmap", "queue":
			return "unread"
		}
	}
	return ""
}

func (w *walker) vmap(m match, name, key string) (match, string, string) {
	l := list(name)
	if n, ok := strings.CutPrefix(name, "@"); ok {
		l = list(w.t.sets[n])
	}
	for _, e := range l {
		if v, ok := strings.CutPrefix(e, key+" : "); ok {
			act, to, _ := strings.Cut(v, " ")
			return m, act, to
		}
	}
	return no, "", ""
}

func (w *walker) proto(v string) match {
	l := list(v)
	return has(slices.Contains(l, w.q.Proto) || slices.Contains(l, map[string]string{"tcp": "6", "udp": "17"}[w.q.Proto]))
}

func (w *walker) elements(v string) ([]string, bool) {
	if n, ok := strings.CutPrefix(v, "@"); ok {
		s, ok := w.t.sets[n]
		return list(s), ok
	}
	return list(v), true
}

func (w *walker) port(v string) match {
	l, ok := w.elements(v)
	if !ok || w.q.Port == 0 {
		return maybe
	}
	out := no
	for _, x := range l {
		a, b, r := strings.Cut(x, "-")
		if !r {
			b = a
		}
		lo, e1 := strconv.Atoi(a)
		hi, e2 := strconv.Atoi(b)
		if e1 != nil || e2 != nil {
			out = max(out, maybe) // 名前（ssh など）
		} else if lo <= int(w.q.Port) && int(w.q.Port) <= hi {
			return yes
		}
	}
	return out
}

func (w *walker) addr(v string, ip netip.Addr) match {
	l, ok := w.elements(v)
	if !ok {
		return maybe
	}
	out := no
	for _, x := range l {
		x, _, _ = strings.Cut(x, " ") // timeout などは除く
		if a, b, r := strings.Cut(x, "-"); r {
			lo, e1 := netip.ParseAddr(a)
			hi, e2 := netip.ParseAddr(b)
			if e1 != nil || e2 != nil {
				out = max(out, maybe)
			} else if lo.Compare(ip) <= 0 && ip.Compare(hi) <= 0 {
				return yes
			}
			continue
		}
		if a, err := netip.ParseAddr(x); err == nil {
			if a == ip {
				return yes
			}
		} else if p, err := netip.ParsePrefix(x); err == nil {
			if p.Contains(ip) {
				return yes
			}
		} else {
			out = max(out, maybe)
		}
	}
	return out
}
