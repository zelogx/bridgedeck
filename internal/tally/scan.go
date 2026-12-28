// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package tally

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// ポートを巡るスキャンは、間隔を空けたり、多くの IP に分けたりして来るので、
// 相手の IP ごとではなく、IPv4 は /24、IPv6 は /64 のまとまりごとに、試したポートの種類を長く数える。
// 同じ /24 でも別々の利用者のことがあるので、画面では「と見られる」と出す。
const (
	scanKinds   = 10      // これだけの種類のポートを試したら、スキャンとみなす（仮の値）
	fastWindow  = 60      // この秒数に scanKinds 種類なら「速い」
	slowGap     = 60      // 平均の間隔（秒）がこれ以上なら「間隔を空ける」
	splitIPs    = 3       // 「IP を分ける」とみなす IP の数
	netPorts    = 2048    // 1 つのまとまりで覚えるポート
	maxNets     = 10000   // 覚えるまとまり
	maxNetPorts = 200_000 // すべてのまとまりを合わせたポート（メモリの上限のため）
	showScans   = 8
)

type netw struct {
	Country string           `json:"c,omitempty"`
	Org     string           `json:"o,omitempty"`
	Last    int64            `json:"l"`
	VMID    int              `json:"v,omitempty"`
	Ports   map[uint16]int64 `json:"p"` // ポート → 最後に試された時刻
}

func netOf(a netip.Addr) netip.Prefix {
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p
}

func (t *Tally) touch(a netip.Addr, port uint16, at int64, country, org string, vmid int) {
	k := netOf(a)
	n := t.st.Nets[k]
	if n == nil {
		if len(t.st.Nets) >= maxNets {
			t.evictNets()
		}
		n = &netw{Ports: map[uint16]int64{}}
		t.st.Nets[k] = n
	}
	n.Country, n.Org, n.Last, n.VMID = country, org, max(n.Last, at), vmid
	if old, ok := n.Ports[port]; ok {
		n.Ports[port] = max(old, at)
		return
	}
	if len(n.Ports) >= netPorts {
		return
	}
	n.Ports[port] = at
	if t.netPorts++; t.netPorts > maxNetPorts {
		t.evictNets()
	}
}

// Scanned は、ポートを巡るスキャンとみなしたまとまりから、前に聞かれた後に来た分。
type Scanned struct {
	Net          string
	Country, Org string
	VMID         int
	Kinds        int // これまでに試したポートの種類
	Count        int // 今回来た SYN
}

func (t *Tally) scan(k netip.Prefix, syn int) {
	n := t.st.Nets[k]
	if n == nil || len(n.Ports) < scanKinds {
		return
	}
	if t.scanned == nil {
		t.scanned = map[netip.Prefix]*Scanned{}
	}
	s := t.scanned[k]
	if s == nil {
		s = &Scanned{Net: k.String()}
		t.scanned[k] = s
	}
	s.Country, s.Org, s.VMID, s.Kinds, s.Count = n.Country, n.Org, n.VMID, len(n.Ports), s.Count+syn
}

// Scans は、溜まった分を返して空にする。
func (t *Tally) Scans() []Scanned {
	var out []Scanned
	for _, s := range t.scanned {
		out = append(out, *s)
	}
	t.scanned = nil
	slices.SortFunc(out, func(a, b Scanned) int { return strings.Compare(a.Net, b.Net) })
	return out
}

// 古いものからまとめて 1 割捨てる
func (t *Tally) evictNets() {
	l := make([]netip.Prefix, 0, len(t.st.Nets))
	for k := range t.st.Nets {
		l = append(l, k)
	}
	sort.Slice(l, func(i, j int) bool { return t.st.Nets[l[i]].Last < t.st.Nets[l[j]].Last })
	for _, k := range l[:len(l)/10+1] {
		t.netPorts -= len(t.st.Nets[k].Ports)
		delete(t.st.Nets, k)
	}
}

// まとまりの記録がない古いファイルからは、相手ごとの記録で作る。
// 試した時刻は残っていないので、最初と最後の間に等しく並べる（推定）
func (t *Tally) rebuildNets() {
	t.st.Nets = map[netip.Prefix]*netw{}
	for a, s := range t.st.Sources {
		for i, p := range s.Ports { // 新しい順
			t.touch(a, p, s.Last-(s.Last-s.First)*int64(i)/int64(max(1, len(s.Ports)-1)), s.Country, s.Org, s.VMID)
		}
	}
}

type netIPs struct {
	n   int // 期間内に来た IP
	top int // 1 つの IP が試したポートの種類の最大（maxPorts まで）

	known  int
	prints map[string]*alike
}

type alike struct {
	n    int
	tool string
}

func (x netIPs) most() (m alike) {
	for _, a := range x.prints {
		if a.n > m.n || a.n == m.n && a.tool > m.tool {
			m = *a
		}
	}
	return m
}

func (t *Tally) ipsByNet(from int64) map[netip.Prefix]netIPs {
	m := map[netip.Prefix]netIPs{}
	for a, s := range t.st.Sources {
		if s.Last >= from {
			x := m[netOf(a)]
			x.n, x.top = x.n+1, max(x.top, len(s.Ports))
			if s.Packet != nil {
				if x.prints == nil {
					x.prints = map[string]*alike{}
				}
				x.known++
				k := print(s.Packet)
				if x.prints[k] == nil {
					x.prints[k] = &alike{tool: s.Packet.Tool}
				}
				x.prints[k].n++
			}
			m[netOf(a)] = x
		}
	}
	return m
}

// scans は、from より後に多くの種類のポートを試したまとまりを、種類の多い順に返す。
func (t *Tally) scans(from int64) (total int, out []schema.Scan) {
	ips := t.ipsByNet(from)
	for k, n := range t.st.Nets {
		if n.Last < from || len(n.Ports) < scanKinds {
			continue
		}
		type hit struct {
			port uint16
			at   int64
		}
		var hits []hit
		for p, at := range n.Ports {
			if at >= from {
				hits = append(hits, hit{p, at})
			}
		}
		if len(hits) < scanKinds {
			continue
		}
		slices.SortFunc(hits, func(a, b hit) int {
			if a.at != b.at {
				return int(a.at - b.at)
			}
			return int(a.port) - int(b.port)
		})
		last := len(hits) - 1
		s := schema.Scan{Net: k.String(), Country: n.Country, Org: n.Org, VMID: n.VMID, Kinds: len(hits), Sources: ips[k].n, First: hits[0].at, Last: n.Last}
		for i := scanKinds - 1; i <= last && !s.Fast; i++ {
			s.Fast = hits[i].at-hits[i-scanKinds+1].at <= fastWindow
		}
		s.Slow = !s.Fast && (hits[last].at-hits[0].at)/int64(last) >= slowGap
		// 1 つの IP が覚える上限まで試していたら、本当の種類が分からないので「分ける」とは言わない
		s.Split = s.Sources >= splitIPs && ips[k].top < maxPorts && ips[k].top*2 < s.Kinds
		most := ips[k].most()
		s.Known, s.Same, s.Tool = ips[k].known, most.n, most.tool
		for i := last; i >= 0 && len(s.Ports) < 5; i-- {
			s.Ports = append(s.Ports, hits[i].port)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Kinds > out[j].Kinds || out[i].Kinds == out[j].Kinds && out[i].Net < out[j].Net
	})
	return len(out), head(out, showScans)
}

func (t *Tally) scanning(a netip.Addr) bool {
	n := t.st.Nets[netOf(a)]
	return n != nil && len(n.Ports) >= scanKinds
}
