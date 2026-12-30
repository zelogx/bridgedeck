// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"log"
	"net/netip"
	"time"

	"github.com/zelogx/bridgedeck/internal/events"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// detector は、届いたデータから、記録に残すことを見つける。画面を閉じていても動く。h.mu を持って呼ぶ
type detector struct {
	log   *events.Journal
	tried map[failure]attempt // つながらない相手ごとに、数えた回数
	fixed map[failure]bool    // 記録した「つながるようになった」
}

type failure struct {
	client, dst string
	port        uint16
}
type attempt struct {
	first int64
	n     int
}

func (h *hub) det() *detector {
	if h.found == nil {
		h.found = &detector{events.New(), map[failure]attempt{}, map[failure]bool{}}
	}
	return h.found
}

// 途中のパケットだけでは、どちらがサーバーか分からない。小さいほうのポートとみなす（画面と同じ）
func servicePort(f schema.Flow) uint16 {
	if f.Flags.SYNACK > 0 {
		return f.Sport
	}
	if f.Flags.SYN > 0 {
		return f.Dport
	}
	return min(f.Sport, f.Dport)
}

func (h *hub) detectFlows(flows []schema.Flow, now time.Time) {
	type way struct {
		src, dst string
		port     uint16
	}
	seen := map[way]schema.Event{}
	for _, f := range flows {
		if f.Flags.ZeroWin == 0 {
			continue
		}
		// ゲストどうしなら、送った側と受けた側の 2 か所で見える。多いほうだけを数える
		k := way{f.Src, f.Dst, servicePort(f)}
		if e, ok := seen[k]; !ok || int(f.Flags.ZeroWin) > e.Count {
			seen[k] = schema.Event{Kind: events.ZeroWindow, Src: f.Src, Dst: f.Dst, Port: k.port, Count: int(f.Flags.ZeroWin)}
		}
	}
	for _, e := range seen {
		h.det().log.Add(e, now)
	}
	h.detectFailures(now)
	for _, n := range h.tally.Scans() {
		h.det().log.Add(schema.Event{Kind: events.PortScan, VMID: n.VMID, Src: n.Net, Count: n.Count, Ports: n.Kinds, Country: n.Country, Org: n.Org}, now)
	}
}

func (h *hub) detectFailures(now time.Time) {
	d, live, fixed := h.diag.Snapshot(now), map[failure]bool{}, map[failure]bool{}
	for _, p := range d.Problems {
		k := failure{p.Client, p.Dst, p.Port}
		live[k] = true
		old := h.det().tried[k]
		if old.first != p.First {
			old = attempt{first: p.First}
		}
		if p.Tries <= old.n {
			continue
		}
		kind := events.Failed
		if p.Kind == "refused" {
			kind = events.Refused
		}
		h.det().log.Add(schema.Event{Kind: kind, VMID: p.From, Src: p.Client, Dst: p.Dst, Port: p.Port, Count: p.Tries - old.n, Why: p.Kind, At: p.At}, now)
		h.det().tried[k] = attempt{p.First, p.Tries}
	}
	for _, r := range d.Recovered {
		k := failure{r.Client, r.Dst, r.Port}
		fixed[k] = true
		if !h.det().fixed[k] {
			h.det().log.Add(schema.Event{Kind: events.Recovered, Src: r.Client, Dst: r.Dst, Port: r.Port}, now)
		}
	}
	for k := range h.det().tried {
		if !live[k] {
			delete(h.det().tried, k)
		}
	}
	h.det().fixed = fixed
}

// ゲートウェイが ARP に答えない。PVE から読んだゲストの設定と比べる
func (h *hub) detectSilent(l []schema.Unanswered, now time.Time) {
	for _, q := range l {
		for _, a := range h.addrList {
			if a.VMID == q.VMID && a.NIC == q.NIC && a.Gateway != "" && a.Gateway == q.IP {
				h.det().log.Add(schema.Event{Kind: events.Gateway, VMID: q.VMID, NIC: q.NIC, Dst: q.IP}, now)
			}
		}
	}
}

// 名前の分かっている道具で作った SYN
func (h *hub) detectTools(l []schema.SYN, now time.Time) {
	for _, s := range l {
		tool := h.tally.Tool(s, h.mine)
		if tool == "" || tool == "crafted" { // crafted は、ありふれていて、決め手にならない
			continue
		}
		outside := h.tally.Outside(s.Src)
		if !outside && len(s.Opts) > 8 { // LAN の中の、ふつうの OS の SYN。番号がたまたま合っただけとみなす（4 バイトまでは MSS だけ）
			continue
		}
		src := s.Src // LAN の中なら、どの機器かが大事なので、まとめない
		if a, err := netip.ParseAddr(s.Src); err == nil && outside {
			p, _ := a.Prefix(24)
			src = p.String()
		}
		g := h.locate(s.Src)
		h.det().log.Add(schema.Event{Kind: tool, Src: src, Dst: s.Dst, Port: s.Dport, Country: g.Country, Org: g.Org}, now)
	}
}

// h.mu を持って呼ぶ
func (h *hub) sendEvents() {
	if l := h.det().log.Fresh(); l != nil && len(h.browsers) > 0 {
		h.send(envelope("events.changed", schema.Events{Events: l}))
	}
}

func (h *hub) saveEvents(dir string) error {
	h.mu.Lock()
	b, err := h.det().log.Encode()
	h.mu.Unlock()
	if err == nil && b != nil {
		if err = events.Write(dir, b); err != nil {
			h.mu.Lock()
			h.det().log.Unsaved()
			h.mu.Unlock()
		}
	}
	if err != nil {
		log.Print("saving detections: ", err)
	}
	return err
}
