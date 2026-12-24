// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package dnsnames は、ゲストの DNS の問い合わせと応答を突き合わせ、
// 「IP → ゲストが使った名前」の対応だけを覚える。誰がいつ問い合わせたかは残さない。
package dnsnames

import (
	"net/netip"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/zelogx/bridgedeck/internal/names"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	maxPending = 4096
	maxNames   = 4096
	wait       = 10 * time.Second // 応答を待つ時間。過ぎた問い合わせは捨てる
	keep       = time.Hour
)

type Packet struct {
	Ifindex  uint32
	Src, Dst netip.AddrPort
	Reply    bool // ゲストが受け取ったもの
	Payload  []byte
}

type query struct {
	ifindex        uint32
	client, server netip.AddrPort
	id             uint16
}
type asked struct {
	name string
	at   time.Time
}
type known struct {
	name string
	at   time.Time
}

type Tracker struct {
	pending map[query]asked
	names   map[netip.Addr]known
}

func New() *Tracker { return &Tracker{map[query]asked{}, map[netip.Addr]known{}} }

// Add は、1 つの DNS パケットを読み、新しく分かった対応を返す。
// ゲストが送った問い合わせと対にならない応答は、偽物かもしれないので使わない。
func (t *Tracker) Add(p Packet, now time.Time) []schema.Name {
	var m dnsmessage.Parser
	h, err := m.Start(p.Payload)
	if err != nil || h.Response != p.Reply {
		return nil
	}
	q, err := m.Question()
	if err != nil {
		return nil
	}
	name, ok := names.Clean(q.Name.String())
	if !ok || q.Class != dnsmessage.ClassINET || q.Type != dnsmessage.TypeA && q.Type != dnsmessage.TypeAAAA {
		return nil
	}
	if !p.Reply {
		if len(t.pending) >= maxPending {
			t.expire(now)
		}
		if len(t.pending) < maxPending {
			t.pending[query{p.Ifindex, p.Src, p.Dst, h.ID}] = asked{name, now}
		}
		return nil
	}
	k := query{p.Ifindex, p.Dst, p.Src, h.ID}
	a, ok := t.pending[k]
	if !ok || a.name != name || now.Sub(a.at) > wait {
		return nil
	}
	delete(t.pending, k)
	if h.RCode != dnsmessage.RCodeSuccess || m.SkipAllQuestions() != nil {
		return nil
	}
	return t.answers(&m, name, now)
}

func (t *Tracker) answers(m *dnsmessage.Parser, name string, now time.Time) []schema.Name {
	owners := map[string]bool{name: true} // 問い合わせた名前と、その CNAME の先
	var out []schema.Name
	for {
		h, err := m.AnswerHeader()
		if err != nil { // 終わり、または途中で切れている
			return out
		}
		owner, _ := names.Clean(h.Name.String())
		var ip netip.Addr
		switch {
		case !owners[owner]:
			err = m.SkipAnswer()
		case h.Type == dnsmessage.TypeCNAME:
			var r dnsmessage.CNAMEResource
			if r, err = m.CNAMEResource(); err == nil {
				if to, ok := names.Clean(r.CNAME.String()); ok {
					owners[to] = true
				}
			}
		case h.Type == dnsmessage.TypeA:
			var r dnsmessage.AResource
			r, err = m.AResource()
			ip = netip.AddrFrom4(r.A)
		case h.Type == dnsmessage.TypeAAAA:
			var r dnsmessage.AAAAResource
			r, err = m.AAAAResource()
			ip = netip.AddrFrom16(r.AAAA)
		default:
			err = m.SkipAnswer()
		}
		if err != nil {
			return out
		}
		if ip.IsGlobalUnicast() && t.learn(ip, name, now) {
			out = append(out, schema.Name{IP: ip.String(), Name: name, Verified: true, Source: "dns"})
		}
	}
}

func (t *Tracker) learn(ip netip.Addr, name string, now time.Time) bool {
	old, ok := t.names[ip]
	if !ok && len(t.names) >= maxNames {
		t.expire(now)
		for k := range t.names {
			if len(t.names) < maxNames {
				break
			}
			delete(t.names, k)
		}
	}
	t.names[ip] = known{name, now}
	return !ok || old.name != name
}

func (t *Tracker) expire(now time.Time) {
	for k, a := range t.pending {
		if now.Sub(a.at) > wait {
			delete(t.pending, k)
		}
	}
	for k, n := range t.names {
		if now.Sub(n.at) > keep {
			delete(t.names, k)
		}
	}
}
