// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package capture

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/num"
)

func TestFilter(t *testing.T) {
	for want, r := range map[string]Request{
		"":                                 {},
		"host 1.2.3.4 and tcp and port 22": {Peer: "::ffff:1.2.3.4", Proto: 6, Port: 22},
		"host 2001:db8::1 and icmp6":       {Peer: "2001:DB8:0::1", Proto: 58},
		"(ip proto 47 or ip6 proto 47)":    {Proto: 47},
	} {
		r.VMID, r.NIC = 1, "net0"
		if err := r.Check(); err != nil || r.Filter() != want || r.Seconds != 30 {
			t.Errorf("%q %q %v", want, r.Filter(), err)
		}
	}
	for _, r := range []Request{
		{VMID: 0, NIC: "net0"}, {VMID: 1, NIC: "eth0"}, {VMID: 1, NIC: "net0 -w x"}, {VMID: 1, NIC: "net0", Peer: "1.2.3.4 or tcp"},
		{VMID: 1, NIC: "net0", Peer: "fe80::1%eth0"}, {VMID: 1, NIC: "net0", Port: 22}, {VMID: 1, NIC: "net0", Seconds: MaxSeconds + 1}, {VMID: 1, NIC: "net0", Peer: "1.2.3.0/4"}, {VMID: 1, NIC: "net0", Peer: "1.2.3.0/24 or tcp"}, {VMID: 1, NIC: "net0", Peer: "fe80::%e/64"}, {VMID: 1, NIC: "net0", Seconds: -1},
	} {
		if r.Check() == nil {
			t.Errorf("通った: %+v", r)
		}
	}
}

const secret = "SECRET-PAYLOAD"

func eth(kind uint16, l3 []byte) []byte {
	return append(binary.BigEndian.AppendUint16(make([]byte, 12), kind), l3...)
}

func v4(proto byte, frag uint16, l4 []byte) []byte {
	h := make([]byte, 20)
	h[0], h[9] = 0x45, proto
	binary.BigEndian.PutUint16(h[6:], frag)
	return append(h, l4...)
}

func tcp(opt int) []byte {
	h := make([]byte, 20+opt)
	binary.BigEndian.PutUint16(h[12:], num.U16((20+opt)/4)<<12)
	return append(h, secret...)
}

func frames() map[string]struct {
	b []byte
	n int
} {
	v6 := make([]byte, 40)
	v6[6] = 0 // hop-by-hop → TCP
	hop := []byte{6, 0, 0, 0, 0, 0, 0, 0}
	udp := append(make([]byte, 8), secret...)
	return map[string]struct {
		b []byte
		n int
	}{
		"tcp":        {eth(0x0800, v4(6, 0, tcp(12))), 14 + 20 + 32},
		"udp":        {eth(0x0800, v4(17, 0, udp)), 14 + 20 + 8},
		"vlan":       {eth(0x8100, append([]byte{0, 5, 8, 0}, v4(17, 0, udp)...)), 18 + 20 + 8},
		"断片":         {eth(0x0800, v4(17, 100, udp)), 14 + 20},
		"v6 tcp":     {eth(0x86dd, append(append(v6, hop...), tcp(0)...)), 14 + 40 + 8 + 20},
		"知らない種類":     {eth(0x88cc, []byte(secret)), 14},
		"知らないプロトコル":  {eth(0x0800, v4(50, 0, []byte(secret))), 14 + 20},
		"短い":         {[]byte{1, 2, 3}, 3},
		"TCP の長さがうそ": {eth(0x0800, v4(6, 0, append(make([]byte, 20), secret...))), 14 + 20 + 20},
	}
}

func pcap(l ...[]byte) []byte {
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(h[20:], 1)
	for _, b := range l {
		p := make([]byte, 16)
		binary.LittleEndian.PutUint32(p[8:], num.U32(len(b)))
		binary.LittleEndian.PutUint32(p[12:], num.U32(len(b)))
		h = append(append(h, p...), b...)
	}
	return h
}

func TestHeadersOnly(t *testing.T) {
	var all [][]byte
	for name, f := range frames() {
		if n := HeaderLen(f.b); n != f.n {
			t.Errorf("%s: %d want %d", name, n, f.n)
		}
		all = append(all, f.b)
	}
	in := pcap(all...)
	for _, headers := range []bool{true, false} {
		var out bytes.Buffer
		n := 0
		if err := Copy(bytes.NewReader(in[:len(in)-0]), headers, func(b []byte) error { n++; out.Write(b); return nil }); err != nil {
			t.Fatal(err)
		}
		if n != len(all)+1 || strings.Contains(out.String(), "SECRET") == headers {
			t.Errorf("headers=%v n=%d 中身が残っている=%v", headers, n, strings.Contains(out.String(), "SECRET"))
		}
		if !headers && !bytes.Equal(out.Bytes(), in) {
			t.Error("変わった")
		}
	}
}

func TestCut(t *testing.T) {
	in := pcap(frames()["tcp"].b, frames()["udp"].b)
	n := 0
	if err := Copy(bytes.NewReader(in[:len(in)-3]), false, func([]byte) error { n++; return nil }); err != nil || n != 2 {
		t.Error(n, err)
	}
	if Copy(strings.NewReader(strings.Repeat("x", 100)), false, func([]byte) error { return nil }) == nil {
		t.Error("pcap でないものを受け付けた")
	}
}

func FuzzHeaderLen(f *testing.F) {
	for _, x := range frames() {
		f.Add(x.b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if n := HeaderLen(b); n < 0 || n > len(b) {
			t.Error(n)
		}
	})
}

func TestNet(t *testing.T) {
	for in, want := range map[string]string{"1.2.3.4/24": "net 1.2.3.0/24", "2001:db8::1/64": "net 2001:db8::/64"} {
		r := Request{VMID: 1, NIC: "net0", Peer: in, Seconds: 3600}
		if err := r.Check(); err != nil || r.Filter() != want {
			t.Errorf("%s: %q %v", in, r.Filter(), err)
		}
	}
}
