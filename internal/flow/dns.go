// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package flow

import (
	_ "embed"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"

	"github.com/zelogx/bridgedeck/internal/dnsnames"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// bpf/ の dns_event の、中身より前の大きさ（flow_key 44 + len 4）
const dnsHeader = 48

//go:embed dns.bpf.o
var dnsObject []byte

type dnsReader struct {
	coll    *ebpf.Collection
	ring    *ringbuf.Reader
	tracker *dnsnames.Tracker
}

// SetDNS は、DNS の応答から名前を覚える機能を切り替える。
// オフの間は DNS 用の eBPF を読み込まず、覚えたものは消す。
func (c *Collector) SetDNS(on bool) error {
	if on == (c.dns != nil) {
		return nil
	}
	if !on {
		for _, a := range c.attached {
			for _, l := range a.dns {
				_ = l.Close()
			}
			a.dns = nil
		}
		_ = c.dns.ring.Close()
		c.dns.coll.Close()
		c.dns = nil
		return nil
	}
	coll, err := load(dnsObject)
	if err != nil {
		return err
	}
	ring, err := ringbuf.NewReader(coll.Maps["bd_dns"])
	if err != nil {
		coll.Close()
		return err
	}
	c.dns = &dnsReader{coll, ring, dnsnames.New()}
	for _, a := range c.attached {
		if a.dns, err = link2(coll, a.nic.Index, "bd_dns_in", "bd_dns_eg"); err != nil {
			_ = c.SetDNS(false)
			return err
		}
	}
	return nil
}

func (c *Collector) DNS() bool { return c.dns != nil }

func (c *Collector) drain(f func([]byte)) {
	c.dns.ring.SetDeadline(time.Now())
	var r ringbuf.Record
	for i := 0; i < 2000; i++ { // 読む間にも届き続ける場合に備えて区切る
		if err := c.dns.ring.ReadInto(&r); err != nil {
			return // 読み切った（期限切れ）か、読めない
		}
		f(r.RawSample)
	}
}

// Names は、前回から新しく分かった名前を返す。
func (c *Collector) Names() []schema.Name {
	if c.dns == nil {
		return nil
	}
	now := time.Now()
	var out []schema.Name
	c.drain(func(b []byte) {
		if len(b) < dnsHeader {
			return
		}
		n := int(binary.NativeEndian.Uint32(b[44:48]))
		if n > len(b)-dnsHeader {
			return
		}
		addr := func(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b)) } // 突き合わせにだけ使う
		p := dnsnames.Packet{
			Ifindex: binary.NativeEndian.Uint32(b[32:36]),
			Src:     netip.AddrPortFrom(addr(b[0:16]), binary.BigEndian.Uint16(b[36:38])),
			Dst:     netip.AddrPortFrom(addr(b[16:32]), binary.BigEndian.Uint16(b[38:40])),
			Reply:   b[41] == 1,
			Payload: b[dnsHeader : dnsHeader+n],
		}
		out = append(out, c.dns.tracker.Add(p, now)...)
	})
	return out
}
