// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package dnsnames

import (
	"encoding/binary"
	"net/netip"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"github.com/zelogx/bridgedeck/internal/num"
)

var (
	guest  = netip.MustParseAddrPort("10.0.0.5:40000")
	server = netip.MustParseAddrPort("10.0.0.1:53")
	t0     = time.Unix(1000, 0)
)

func ask(id uint16, name string) Packet {
	return Packet{Ifindex: 1, Src: guest, Dst: server, Payload: pack(id, false, name)}
}

func reply(id uint16, name string, rr ...dnsmessage.Resource) Packet {
	return Packet{Ifindex: 1, Src: server, Dst: guest, Reply: true, Payload: pack(id, true, name, rr...)}
}

func pack(id uint16, resp bool, name string, rr ...dnsmessage.Resource) []byte {
	m := dnsmessage.Message{
		Header:    dnsmessage.Header{ID: id, Response: resp},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers:   rr,
	}
	b, err := m.Pack()
	if err != nil {
		panic(err)
	}
	return b
}

func a(name string, ip [4]byte) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET}, Body: &dnsmessage.AResource{A: ip}}
}

func cname(name, to string) dnsmessage.Resource {
	return dnsmessage.Resource{Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET}, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(to)}}
}

func TestCNAME(t *testing.T) {
	tr := New()
	tr.Add(ask(7, "Deb.debian.org."), t0)
	got := tr.Add(reply(7, "deb.debian.org.", cname("deb.debian.org.", "x.fastly.net."), a("x.fastly.net.", [4]byte{199, 232, 1, 1}), a("other.example.", [4]byte{9, 9, 9, 9})), t0)
	if len(got) != 1 || got[0].IP != "199.232.1.1" || got[0].Name != "deb.debian.org" || got[0].Source != "dns" {
		t.Errorf("%+v", got)
	}
	if len(tr.pending) != 0 {
		t.Error("問い合わせが残っている")
	}
}

// 問い合わせと対にならない応答は使わない
func TestSpoof(t *testing.T) {
	ip := a("bank.example.", [4]byte{6, 6, 6, 6})
	for name, f := range map[string]func(tr *Tracker) (Packet, time.Time){
		"問い合わせなし": func(tr *Tracker) (Packet, time.Time) {
			tr.pending = map[query]asked{}
			return reply(7, "bank.example.", ip), t0
		},
		"ID が違う": func(*Tracker) (Packet, time.Time) { return reply(8, "bank.example.", ip), t0 },
		"サーバーが違う": func(*Tracker) (Packet, time.Time) {
			p := reply(7, "bank.example.", ip)
			p.Src = netip.MustParseAddrPort("6.6.6.6:53")
			return p, t0
		},
		"別の NIC": func(*Tracker) (Packet, time.Time) { p := reply(7, "bank.example.", ip); p.Ifindex = 2; return p, t0 },
		"名前が違う": func(*Tracker) (Packet, time.Time) {
			return reply(7, "evil.example.", a("evil.example.", [4]byte{6, 6, 6, 6})), t0
		},
		"遅すぎる": func(*Tracker) (Packet, time.Time) { return reply(7, "bank.example.", ip), t0.Add(time.Minute) },
		"向きが逆": func(*Tracker) (Packet, time.Time) { p := reply(7, "bank.example.", ip); p.Reply = false; return p, t0 },
	} {
		tr := New()
		tr.Add(ask(7, "bank.example."), t0)
		if got := tr.Add(f(tr)); len(got) != 0 {
			t.Errorf("%s: 採用した %+v", name, got)
		}
	}
}

func TestLimits(t *testing.T) {
	tr := New()
	for i := 0; i < maxNames+500; i++ {
		b := [4]byte{1, 2}
		binary.BigEndian.PutUint16(b[2:], num.U16(i))
		tr.learn(netip.AddrFrom4(b), "a.example", t0)
		tr.Add(ask(uint16(i), "a.example."), t0)
	}
	if len(tr.names) > maxNames || len(tr.pending) > maxPending {
		t.Errorf("%d %d", len(tr.names), len(tr.pending))
	}
}

func FuzzAdd(f *testing.F) {
	f.Add(ask(7, "a.example.").Payload)
	f.Add(reply(7, "a.example.", a("a.example.", [4]byte{1, 1, 1, 1})).Payload)
	f.Fuzz(func(t *testing.T, b []byte) {
		tr := New()
		tr.Add(ask(7, "a.example."), t0)
		p := reply(7, "a.example.")
		p.Payload = b
		tr.Add(p, t0)
	})
}
