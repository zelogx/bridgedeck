// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package diagnose は、つながらなかった TCP の接続が、どこまで進んで止まったかを見分ける。
// 使うのは NIC ごとに見えた SYN・SYN-ACK・RST だけ。ゲストの中は見えないので、原因までは決めない。
package diagnose

import (
	"cmp"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	patience = 5 * time.Second // SYN からこれだけ待っても返事がなければ、つながらないとみなす（送り直しは 1 秒後と 3 秒後）
	forget   = 90 * time.Second
	keep     = 10 * time.Minute
	recent   = time.Minute     // 捨てた数をさかのぼる長さ
	around   = 3 * time.Second // 集計は 2 秒ごとなので、その分のずれを見込む
	maxTries = 2000
	maxKeep  = 200
)

type tuple struct {
	src, dst     string
	sport, dport uint16
}

func (t tuple) reverse() tuple { return tuple{t.dst, t.src, t.dport, t.sport} }

type place struct {
	vmid int
	nic  string
}

type hopKey struct {
	place
	out bool // ゲストから出た
	tuple
}

type hop struct {
	hopKey
	synack, rst bool // 逆向きの返事が、この NIC を通った
}

// try は、1 回の接続。NAT の前後で同じ印（SYN の SEQ のハッシュ）を持つ SYN の集まり。
type try struct {
	first, last time.Time
	hops        []*hop
	partial     bool
	told        bool // Problem に数えた
	done        bool // つながった。または、その後に同じ宛先へつながったので、もう見ない
}

type service struct {
	client, dst string
	port        uint16
}

type drop struct {
	at time.Time
	schema.NICDrop
}

type Engine struct {
	start    time.Time
	owner    map[string]int // IP → 名乗ったゲスト
	heard    map[place]bool // IP を名乗ったことのある NIC
	tries    map[string]*try
	hops     map[hopKey]*hop
	problems map[service]*schema.Problem
	fixed    map[service]time.Time // 失敗の後で、つながったとき
	event    time.Time             // 失敗か、つながったことが分かった試みのうち、いちばん新しいものの始まり
	drops    []drop
	icmp     map[service]icmp // client は空
	outside  func(ip string) bool
}

type icmp struct {
	at time.Time
	e  schema.ICMPError
}

// New の outside は、外部（インターネット側）の IP かを答える。外から来るスキャンを「つながらない」に数えないために使う。
func New(now time.Time, outside func(string) bool) *Engine {
	e := &Engine{outside: outside}
	e.Reset(now)
	return e
}

// Reset は、すべて忘れる。collector が止まった間は、途中の接続を追えないため。
func (e *Engine) Reset(now time.Time) {
	e.start = now
	e.heard = map[place]bool{}
	e.owner, e.tries, e.hops = map[string]int{}, map[string]*try{}, map[hopKey]*hop{}
	e.fixed, e.event = map[service]time.Time{}, time.Time{}
	e.problems, e.drops, e.icmp = map[service]*schema.Problem{}, nil, map[service]icmp{}
}

// SetOwn の told は、PVE に聞いただけの持ち主。同じ IP を通信で名乗ったものがあれば、l のほうを使う。
// heard には入れない。その NIC のほかの IP（PVE に聞いた分に載っていないもの）を、持ち主でないと言い切らないため
func (e *Engine) SetOwn(l, told []schema.Neighbor) {
	clear(e.owner)
	clear(e.heard)
	for _, n := range told {
		e.owner[n.IP] = n.VMID
	}
	for _, n := range l { // 古い順に並んでいるので、後のものが残る
		e.owner[n.IP] = n.VMID
		e.heard[place{n.VMID, n.NIC}] = true
	}
}

func (e *Engine) AddDrops(l []schema.NICDrop, now time.Time) {
	for _, d := range l {
		e.drops = append(e.drops, drop{now, d})
	}
	e.drops = slices.DeleteFunc(e.drops, func(d drop) bool { return now.Sub(d.at) > recent })
}

func (e *Engine) AddICMP(l []schema.ICMPError, now time.Time) {
	for _, x := range l {
		if k := (service{"", x.Dst, x.Dport}); x.Proto == 6 && (len(e.icmp) < maxKeep || e.icmp[k].at != time.Time{}) {
			e.icmp[k] = icmp{now, x}
		}
	}
}

// Add は、1 回分の flows.delta を読む。
func (e *Engine) Add(flows []schema.Flow, truncated bool, now time.Time) {
	for _, f := range flows { // 返事が同じ回に入っていることがあるので、SYN を先に見る
		if f.Proto == 6 && f.Flags.SYN > 0 && f.Conn != "" {
			e.syn(f, now)
		}
	}
	for _, f := range flows {
		if f.Proto != 6 || f.Flags.SYNACK+f.Flags.RST == 0 {
			continue
		}
		h := e.hops[hopKey{place{f.VMID, f.NIC}, f.Dir == "in", tuple{f.Src, f.Dst, f.Sport, f.Dport}.reverse()}]
		if h == nil {
			continue
		}
		h.synack = h.synack || f.Flags.SYNACK > 0
		h.rst = h.rst || f.Flags.RST > 0
	}
	for k, t := range e.tries {
		t.partial = t.partial || truncated
		if now.Sub(t.last) > forget {
			e.drop(k, t)
			continue
		}
		e.judge(t, now)
	}
	for k, p := range e.problems {
		if now.Unix()-p.Last > int64(keep/time.Second) {
			delete(e.problems, k)
		}
	}
	for k, at := range e.fixed {
		if now.Sub(at) > keep {
			delete(e.fixed, k)
		}
	}
	for k, x := range e.icmp {
		if now.Sub(x.at) > forget {
			delete(e.icmp, k)
		}
	}
}

func (e *Engine) drop(k string, t *try) {
	for _, h := range t.hops {
		if e.hops[h.hopKey] == h {
			delete(e.hops, h.hopKey)
		}
	}
	delete(e.tries, k)
}

func (e *Engine) syn(f schema.Flow, now time.Time) {
	k := hopKey{place{f.VMID, f.NIC}, f.Dir == "out", tuple{f.Src, f.Dst, f.Sport, f.Dport}}
	t := e.tries[f.Conn]
	if t == nil {
		if len(e.tries) >= maxTries {
			return
		}
		t = &try{first: now}
		e.tries[f.Conn] = t
	}
	t.last = now
	if h := e.hops[k]; h != nil && slices.Contains(t.hops, h) { // 送り直し
		return
	}
	h := &hop{hopKey: k}
	e.hops[k] = h // 同じポートを使い回した新しい接続なら、置き換える
	t.hops = append(t.hops, h)
}

// path は、見えた SYN を、進んだ順に並べる。並べられなければ nil（間違ったことを言うより、何も言わない）。
// ルーター役のゲストが 2 台以上続き、書き換え（NAT）もないと、前後が決められない。
func (t *try) path() []*hop {
	var start *hop
	for _, h := range t.hops {
		first := !slices.ContainsFunc(t.hops, func(o *hop) bool {
			if h.out { // 同じゲストに先に入っていれば、中継したもの
				return !o.out && o.vmid == h.vmid
			}
			return o.out && o.vmid != h.vmid
		})
		if !first {
			continue
		}
		if start != nil { // 始まりが 2 つ以上あるのは、別々の接続の印がたまたま（わざと）同じとき
			return nil
		}
		start = h
	}
	if start == nil {
		return nil
	}
	out := []*hop{start}
	for {
		cur := out[len(out)-1]
		var next *hop
		tie := false
		for _, h := range t.hops {
			if slices.Contains(out, h) || h.out == cur.out || cur.out == (h.vmid == cur.vmid) {
				continue
			}
			same, had := h.tuple == cur.tuple, next != nil && next.tuple == cur.tuple // 書き換えのないものを優先する
			if next == nil || same && !had {
				next, tie = h, false
			} else if same == had {
				tie = true
			}
		}
		if tie {
			return nil
		}
		if next == nil {
			return out
		}
		out = append(out, next)
	}
}

func (e *Engine) judge(t *try, now time.Time) {
	if t.done {
		return
	}
	l := t.path()
	if l == nil {
		return
	}
	a, z := l[0], l[len(l)-1]
	if e.owner[a.src] == 0 && e.outside(a.src) { // 外から来たもの。ルーター役のゲストから出るところが、最初に見えることもある
		return
	}
	k := service{a.src, a.dst, a.dport}
	if a.synack {
		t.done = true
		if _, ok := e.fixed[k]; ok || e.problems[k] != nil {
			e.happened(t)
		}
		if p := e.problems[k]; p != nil && p.Last <= t.last.Unix() { // つながるようになった
			delete(e.problems, k)
			e.fixed[k] = now
			for _, o := range e.tries { // 前の失敗を見直して、また出さないように
				if !o.last.After(t.last) && slices.ContainsFunc(o.hops, func(h *hop) bool { return service{h.src, h.dst, h.dport} == k }) {
					o.done = true
				}
			}
		}
		return
	}
	if !a.rst && now.Sub(t.first) < patience {
		return
	}
	p := e.problems[k]
	if p == nil {
		if len(e.problems) >= maxKeep {
			return
		}
		p = &schema.Problem{First: t.first.Unix()}
		e.problems[k] = p
	}
	if !t.told {
		t.told = true
		p.Tries++
		delete(e.fixed, k)
		e.happened(t)
	} else if p.Last > t.last.Unix() { // 新しい接続の結果を、古い接続で上書きしない
		return
	}
	n := schema.Problem{Client: a.src, Dst: a.dst, Port: a.dport, Tries: p.Tries, First: p.First, Last: t.last.Unix(), Partial: t.partial}
	if a.out {
		n.From = a.vmid
	}
	reply := -1 // 返事が見えた、いちばん手前
	for i, h := range l {
		if h.synack {
			reply = i
			break
		}
	}
	at := z
	switch {
	case a.rst:
		n.Kind = "refused"
		for _, h := range l {
			if h.rst {
				at = h
			}
		}
		if at.out { // 相手は、このホストの外
			at = nil
		}
	case reply > 0:
		at = l[reply]
		if at.out { // 返事はこのゲストに戻ったが、入ってきた側に出ていない
			n.Kind = "reply_stop"
		} else {
			n.Kind, n.To = "reply_lost", l[reply-1].vmid
		}
	case !z.out && e.owner[z.dst] == z.vmid:
		n.Kind = "no_reply"
	case !z.out && e.owner[z.dst] == 0 && !e.heard[z.place]: // このゲストがその IP の持ち主かどうか、まだ分からない
		n.Kind = "stopped_in"
	case !z.out:
		n.Kind = "router_stop"
	case e.owner[z.dst] != 0 && e.owner[z.dst] != z.vmid:
		n.Kind, n.To = "not_delivered", e.owner[z.dst]
	default:
		n.Kind = "left_no_reply"
	}
	if at != nil {
		n.At, n.NIC = at.vmid, at.nic
		if !at.out {
			n.Dropped = e.dropped(at.place, t.first.Add(-around), t.last.Add(around))
		}
	}
	if n.Dropped == 0 && p.Kind == n.Kind && p.At == n.At && now.Sub(t.last) > recent/2 {
		n.Dropped = p.Dropped // 捨てた数は 1 分で忘れるので、前に出したものを残す
	}
	for _, d := range []string{z.dst, a.dst} {
		if x, ok := e.icmp[service{"", d, z.dport}]; ok {
			n.ICMP = &x.e
			break
		}
	}
	n.Path = nil
	for _, h := range l {
		x := schema.Hop{VMID: h.vmid, NIC: h.nic, Dir: "in", Src: join(h.src, h.sport), Dst: join(h.dst, h.dport)}
		if h.out {
			x.Dir = "out"
		}
		if h.synack {
			x.Answered = "SYN-ACK"
		} else if h.rst {
			x.Answered = "RST"
		}
		n.Path = append(n.Path, x)
	}
	*p = n
}

func join(ip string, port uint16) string { return net.JoinHostPort(ip, strconv.Itoa(int(port))) }

// dropped は、その接続を試していた間に捨てられた数。後から起きた別の詰まりを、終わった接続のせいにしない。
func (e *Engine) dropped(at place, since, until time.Time) (n uint64) {
	for _, d := range e.drops {
		if d.VMID == at.vmid && d.NIC == at.nic && !d.at.Before(since) && !d.at.After(until) {
			n += d.Queue + d.Qdisc
		}
	}
	return
}

func (e *Engine) happened(t *try) {
	if t.first.After(e.event) {
		e.event = t.first
	}
}

// Tried は、since より後に始まった接続の結果（失敗、または前に失敗していたものの成功）が、もう出ているか。
func (e *Engine) Tried(since time.Time) bool { return !e.event.Before(since) }

func (e *Engine) Snapshot(now time.Time) schema.Diagnosis {
	out := schema.Diagnosis{Problems: []schema.Problem{}, Drops: []schema.NICDrop{}, Seconds: int(now.Sub(e.start).Seconds()), Collector: true, Help: "How to read this: bridgedeck explain"}
	for _, p := range e.problems {
		x := *p
		x.Ago = max(0, int(now.Unix()-x.Last))
		out.Problems = append(out.Problems, x)
	}
	out.Recovered = []schema.Recovered{}
	for k, at := range e.fixed {
		out.Recovered = append(out.Recovered, schema.Recovered{Client: k.client, Dst: k.dst, Port: k.port, Ago: int(now.Sub(at).Seconds())})
	}
	slices.SortFunc(out.Recovered, func(a, b schema.Recovered) int {
		return cmp.Or(a.Ago-b.Ago, strings.Compare(a.Dst, b.Dst), int(a.Port)-int(b.Port), strings.Compare(a.Client, b.Client))
	})
	slices.SortFunc(out.Problems, func(a, b schema.Problem) int {
		if a.Last != b.Last {
			return int(b.Last - a.Last)
		}
		return int(a.Port) - int(b.Port)
	})
	sum := map[place]*schema.NICDrop{}
	for _, d := range e.drops {
		if now.Sub(d.at) > recent {
			continue
		}
		k := place{d.VMID, d.NIC}
		if sum[k] == nil {
			sum[k] = &schema.NICDrop{VMID: d.VMID, NIC: d.NIC}
		}
		sum[k].Queue += d.Queue
		sum[k].Qdisc += d.Qdisc
	}
	for _, d := range sum {
		out.Drops = append(out.Drops, *d)
	}
	slices.SortFunc(out.Drops, func(a, b schema.NICDrop) int {
		if x, y := a.Queue+a.Qdisc, b.Queue+b.Qdisc; x != y {
			if x > y {
				return -1
			}
			return 1
		}
		return a.VMID - b.VMID
	})
	return out
}
