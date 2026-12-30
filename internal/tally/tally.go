// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package tally は、外から始まった TCP の接続（SYN）を数え続ける。
// メモリで数え、Save で 1 つのファイルにまとめて書く（SSD を削らないため、呼ぶのは 1 時間に 1 回）。
package tally

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	maxSources = 20000    // 覚える送信元。超えたら、最後に来たのが古いものから捨てる
	maxHours   = 24 * 56  // 8 週間
	keepTop    = 100      // 過ぎた時間は、ポートと運営元の上位だけを残す
	maxKeys    = 5000     // 1 時間に覚えるポート・運営元の種類
	maxPorts   = 20       // 送信元ごとに覚えるポート
	maxFile    = 64 << 20 // 読み込むファイル（展開後）の上限
	pvePort    = "8006"   // PVE の画面。種類が上限を超えても、上位でなくても、必ず数える
	fileName   = "inbound.json.gz"
)

type counts map[string]uint64

type sums struct {
	Syn       uint64 `json:"syn"`
	Countries counts `json:"countries"`
	Orgs      counts `json:"orgs"`
	Ports     counts `json:"ports"`
}

type hour struct {
	T int64 `json:"t"` // 時間の始まり（UNIX 秒）
	sums
	Truncated bool `json:"truncated,omitempty"` // collector が送りきれなかった時がある
}

type source struct {
	Country  string         `json:"c,omitempty"`
	Org      string         `json:"o,omitempty"`
	Syn      uint64         `json:"s"`
	Answered uint64         `json:"a,omitempty"` // 返した SYN-ACK
	Reset    uint64         `json:"r,omitempty"` // SYN-ACK なしで返した RST
	First    int64          `json:"f"`
	Last     int64          `json:"l"`
	Ports    []uint16       `json:"p"` // 新しい順
	VMID     int            `json:"v"`
	Packet   *schema.Packet `json:"k,omitempty"`
}

type state struct {
	Version int                    `json:"version"`
	Since   int64                  `json:"since"`
	Total   sums                   `json:"total"`
	Hours   []*hour                `json:"hours"`
	Sources map[netip.Addr]*source `json:"sources"`
	Nets    map[netip.Prefix]*netw `json:"nets"`
	Evicted int64                  `json:"evicted,omitempty"` // 捨てた送信元のうち、最後に来た時刻が一番新しいもの
}

// Tally は、呼ぶ側で排他する。
type Tally struct {
	st       state
	own      map[netip.Addr]bool
	own64    map[netip.Prefix]bool
	public   map[netip.Addr]bool // 自分のパブリック IP。変わった後も、動いている間は覚えておく
	netPorts int                 // Nets のポートの合計
	dirty    bool
	change   uint64
	scanned  map[netip.Prefix]*Scanned
}

func newSums() sums { return sums{Countries: counts{}, Orgs: counts{}, Ports: counts{}} }

func New(now time.Time) *Tally {
	return &Tally{
		st:  state{Version: 1, Since: now.Unix(), Total: newSums(), Sources: map[netip.Addr]*source{}, Nets: map[netip.Prefix]*netw{}},
		own: map[netip.Addr]bool{}, own64: map[netip.Prefix]bool{}, public: map[netip.Addr]bool{},
	}
}

// SetOwn は、ゲストの IP を伝える。ゲストと、同じ IPv6 の LAN からの接続は「外から」に数えない。
func (t *Tally) SetOwn(l []schema.Neighbor) {
	clear(t.own)
	clear(t.own64)
	for _, n := range l {
		a, err := netip.ParseAddr(n.IP)
		if err != nil {
			continue
		}
		t.own[a] = true
		if a.Is6() && a.IsGlobalUnicast() && !a.IsPrivate() {
			p, _ := a.Prefix(64)
			t.own64[p] = true
		}
	}
}

// SetPublic は、自分のパブリック IP を伝える。自分の別の回線から来た接続（試験など）は「外から」に数えない。
// すでに相手として覚えていれば、一覧から消す（回数の合計には残る）。
func (t *Tally) SetPublic(ips []string) {
	for _, s := range ips {
		a, err := netip.ParseAddr(s)
		if err != nil {
			continue
		}
		t.public[a] = true
		if t.st.Sources[a] == nil {
			continue
		}
		delete(t.st.Sources, a)
		k, alone := netOf(a), true
		for b := range t.st.Sources {
			alone = alone && !k.Contains(b)
		}
		if n := t.st.Nets[k]; n != nil && alone {
			t.netPorts -= len(n.Ports)
			delete(t.st.Nets, k)
		}
		t.dirty, t.change = true, t.change+1
	}
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func (t *Tally) outside(a netip.Addr) bool {
	if !a.IsGlobalUnicast() || a.IsPrivate() || cgnat.Contains(a) || t.own[a] || t.public[a] {
		return false
	}
	if a.Is6() {
		p, _ := a.Prefix(64)
		return !t.own64[p]
	}
	return true
}

// Outside は、外部の相手の IP か。
func (t *Tally) Outside(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && t.outside(a)
}

// Add は、1 回分の flows.delta を数える。
func (t *Tally) Add(flows []schema.Flow, truncated bool, now time.Time, locate func(string) schema.Geo) {
	for _, f := range flows {
		if f.Proto != 6 {
			continue
		}
		switch {
		case f.Dir == "in" && f.Flags.SYN > 0:
			if a, err := netip.ParseAddr(f.Src); err == nil && t.outside(a) {
				t.syn(a, f, now, locate)
			}
		case f.Dir == "out" && f.Flags.SYNACK > 0:
			if a, err := netip.ParseAddr(f.Dst); err == nil && t.st.Sources[a] != nil {
				t.st.Sources[a].Answered += uint64(f.Flags.SYNACK)
				t.dirty, t.change = true, t.change+1
			}
		case f.Dir == "out" && f.Flags.RST > 0:
			if a, err := netip.ParseAddr(f.Dst); err == nil && t.st.Sources[a] != nil {
				t.st.Sources[a].Reset += uint64(f.Flags.RST)
				t.dirty, t.change = true, t.change+1
			}
		}
	}
	if truncated {
		t.hour(now).Truncated = true
	}
}

func (t *Tally) syn(a netip.Addr, f schema.Flow, now time.Time, locate func(string) schema.Geo) {
	s := t.st.Sources[a]
	if s == nil {
		if len(t.st.Sources) >= maxSources {
			t.evict()
		}
		g := locate(f.Src)
		s = &source{Country: g.Country, Org: g.Org, First: now.Unix()}
		t.st.Sources[a] = s
	}
	n := uint64(f.Flags.SYN)
	s.Syn += n
	s.Last, s.VMID = now.Unix(), f.VMID
	ports := []uint16{f.Dport}
	for _, p := range s.Ports {
		if p != f.Dport && len(ports) < maxPorts {
			ports = append(ports, p)
		}
	}
	s.Ports = ports
	t.touch(a, f.Dport, s.Last, s.Country, s.Org, f.VMID)
	t.scan(netOf(a), num.Int(n))
	for _, c := range []*sums{&t.hour(now).sums, &t.st.Total} {
		c.Syn += n
		c.Countries[s.Country] += n
		add(c.Orgs, s.Org, n)
		add(c.Ports, fmt.Sprint(f.Dport), n)
	}
	t.dirty, t.change = true, t.change+1
}

func add(c counts, k string, n uint64) {
	if _, ok := c[k]; ok || len(c) < maxKeys || k == pvePort {
		c[k] += n
	}
}

// 古いものからまとめて 1 割捨てる
func (t *Tally) evict() {
	l := make([]netip.Addr, 0, len(t.st.Sources))
	for a := range t.st.Sources {
		l = append(l, a)
	}
	sort.Slice(l, func(i, j int) bool { return t.st.Sources[l[i]].Last < t.st.Sources[l[j]].Last })
	for _, a := range l[:len(l)/10+1] {
		t.st.Evicted = max(t.st.Evicted, t.st.Sources[a].Last)
		delete(t.st.Sources, a)
	}
}

func (t *Tally) hour(now time.Time) *hour {
	at := now.Unix() / 3600 * 3600
	if n := len(t.st.Hours); n > 0 {
		last := t.st.Hours[n-1]
		if last.T >= at { // 時計が戻ったときも、最後の時間に足す
			return last
		}
		pve := last.Ports[pvePort]
		last.Ports, last.Orgs = last.Ports.top(keepTop), last.Orgs.top(keepTop)
		if pve > 0 {
			last.Ports[pvePort] = pve
		}
	}
	h := &hour{T: at, sums: newSums()}
	t.st.Hours = append(t.st.Hours, h)
	if len(t.st.Hours) > maxHours {
		t.st.Hours = t.st.Hours[len(t.st.Hours)-maxHours:]
	}
	return h
}

func (c counts) sorted() []schema.KeyCount {
	l := make([]schema.KeyCount, 0, len(c))
	for k, n := range c {
		l = append(l, schema.KeyCount{Key: k, Syn: n})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Syn > l[j].Syn || l[i].Syn == l[j].Syn && l[i].Key < l[j].Key })
	return l
}

func (c counts) top(n int) counts {
	if len(c) <= n {
		return c
	}
	out := counts{}
	for _, k := range c.sorted()[:n] {
		out[k.Key] = k.Syn
	}
	return out
}

// Change は、数が変わるたびに増える。
func (t *Tally) Change() uint64 { return t.change }

// Snapshot は、画面に出すまとめを返す。
func (t *Tally) Snapshot(now time.Time) schema.Inbound {
	out := schema.Inbound{Since: t.st.Since, Windows: map[string]schema.Window{}}
	cur := now.Unix() / 3600 * 3600
	for name, n := range map[string]int64{"day": 24, "week": 24 * 7, "all": 0} {
		from, s, w := cur-(n-1)*3600, newSums(), schema.Window{}
		if n == 0 {
			from, s = 0, t.st.Total
		}
		if n > 0 {
			w.Hours = make([]uint64, n) // 古い順。最後がいまの時間
		}
		for _, h := range t.st.Hours {
			if h.T < from || h.T > cur {
				continue
			}
			w.Truncated = w.Truncated || h.Truncated
			if n == 0 {
				continue
			}
			w.Hours[(h.T-from)/3600] = h.Syn
			s.Syn += h.Syn
			for _, p := range [][2]counts{{s.Countries, h.Countries}, {s.Orgs, h.Orgs}, {s.Ports, h.Ports}} {
				for k, v := range p[1] {
					p[0][k] += v
				}
			}
		}
		type cs struct {
			n    uint64
			last int64
		}
		by := map[string]cs{}
		for _, x := range t.st.Sources {
			if x.Last >= from {
				w.Sources++
				c := by[x.Country]
				by[x.Country] = cs{c.n + 1, max(c.last, x.Last)}
			}
		}
		w.More = t.st.Evicted >= from && t.st.Evicted > 0
		w.Syn = s.Syn
		for _, c := range s.Countries.sorted() {
			w.Countries = append(w.Countries, schema.InCountry{Code: c.Key, Syn: c.Syn, Sources: by[c.Key].n, Last: by[c.Key].last})
		}
		w.PortKinds = len(s.Ports)
		w.Ports, w.Orgs = head(s.Ports.sorted(), 12), head(s.Orgs.sorted(), 12)
		if v, ok := s.Ports[pvePort]; ok {
			w.PVE = v
		}
		w.ScanNets, w.Scans = t.scans(from)
		out.Windows[name] = w
	}
	return out
}

// List は、期間内に来た相手を返す。country が nil ならすべての国。top なら回数の多い順、そうでなければ新しい順。
// 回数は、期間の中ではなく、覚え始めてからの合計。
func (t *Tally) List(now time.Time, span string, country *string, top bool, n int) (out schema.InSources, ok bool) {
	h, ok := map[string]int64{"day": 24, "week": 24 * 7, "all": 0}[span]
	if !ok {
		return out, false
	}
	var from int64
	if h > 0 {
		from = now.Unix()/3600*3600 - (h-1)*3600
	}
	out.Sources = []schema.InSource{}
	for a, x := range t.st.Sources {
		if x.Last < from || country != nil && *country != x.Country {
			continue
		}
		out.Sources = append(out.Sources, schema.InSource{IP: a.String(), Country: x.Country, Org: x.Org, Syn: x.Syn, Answered: x.Answered, Reset: x.Reset, First: x.First, Last: x.Last, Ports: x.Ports, VMID: x.VMID, Scan: t.scanning(a), Packet: x.Packet})
	}
	sort.Slice(out.Sources, func(i, j int) bool {
		a, b := out.Sources[i], out.Sources[j]
		if top && a.Syn != b.Syn {
			return a.Syn > b.Syn
		}
		return a.Last > b.Last || a.Last == b.Last && a.IP < b.IP
	})
	out.Total, out.Sources = len(out.Sources), head(out.Sources, n)
	return out, true
}

func head[T any](l []T, n int) []T { return l[:min(n, len(l))] }

// Unsaved は、Encode したものを書けなかったときに呼ぶ。次の Encode で、もう一度作る。
func (t *Tally) Unsaved() { t.dirty = true }

// Encode は、保存する中身を作る。前回から変わっていなければ nil を返す。
func (t *Tally) Encode() ([]byte, error) {
	if !t.dirty {
		return nil, nil
	}
	b, err := json.Marshal(t.st)
	if err == nil {
		t.dirty = false
	}
	return b, err
}

// Write は、途中で止まっても前の分が残るように、別名で書いてから置き換える。
func Write(dir string, b []byte) error {
	f, err := os.CreateTemp(dir, ".inbound-*") // 0600 で作られる
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	z := gzip.NewWriter(f)
	_, err = z.Write(b)
	err = errors.Join(err, z.Close(), f.Sync(), f.Close())
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), filepath.Join(dir, fileName))
}

// Load は、前回の続きから始める。ファイルがなければ新しく始める。
// 壊れていれば、名前を変えて残し、新しく始める（err も返す）。
func Load(dir string, now time.Time) (*Tally, error) {
	t, path := New(now), filepath.Join(dir, fileName)
	f, err := files.Open(dir, fileName)
	if errors.Is(err, fs.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return t, err
	}
	defer f.Close()
	st, err := decode(f)
	if err != nil {
		return t, errors.Join(fmt.Errorf("cannot read %s, counting from scratch: %w", path, err), os.Rename(path, path+".bad"))
	}
	t.st = st
	if t.st.Nets == nil {
		t.rebuildNets()
	} else {
		for _, n := range t.st.Nets {
			t.netPorts += len(n.Ports)
		}
	}
	return t, nil
}

func decode(r io.Reader) (st state, err error) {
	z, err := gzip.NewReader(r)
	if err != nil {
		return st, err
	}
	b, err := io.ReadAll(io.LimitReader(z, maxFile))
	if err != nil {
		return st, err
	}
	if err = json.Unmarshal(b, &st); err != nil {
		return st, err
	}
	if st.Version != 1 {
		return st, fmt.Errorf("cannot read version %d", st.Version)
	}
	fix := func(s *sums) {
		for _, c := range []*counts{&s.Countries, &s.Orgs, &s.Ports} {
			if *c == nil {
				*c = counts{}
			}
		}
	}
	fix(&st.Total)
	for i, h := range st.Hours {
		if h == nil || i > 0 && h.T <= st.Hours[i-1].T {
			return st, errors.New("hours are out of order")
		}
		fix(&h.sums)
	}
	if st.Sources == nil {
		st.Sources = map[netip.Addr]*source{}
	}
	for a, s := range st.Sources {
		if s == nil {
			delete(st.Sources, a)
		}
	}
	for k, n := range st.Nets {
		if n == nil {
			delete(st.Nets, k)
		} else if n.Ports == nil {
			n.Ports = map[uint16]int64{}
		}
	}
	return st, nil
}
