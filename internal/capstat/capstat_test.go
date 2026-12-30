// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package capstat

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/capture"
	"github.com/zelogx/bridgedeck/internal/num"
)

const fin, syn, rst, psh, ack = 1, 2, 4, 8, 16

type pcap struct{ bytes.Buffer }

func file() *pcap {
	p := &pcap{}
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h, 0xa1b2c3d4)
	binary.LittleEndian.PutUint32(h[20:], 1)
	_, _ = p.Write(h)
	return p
}

// pkt は、ms の時刻に、a（true なら 10.0.0.1:40000 → 10.0.0.2:80）の TCP を足す
func (p *pcap) pkt(ms int, a bool, flags byte, seq uint32, n int) { p.via(0, ms, a, flags, seq, n) }

func (p *pcap) via(mac byte, ms int, a bool, flags byte, seq uint32, n int) {
	b := make([]byte, 54+n)
	b[6], b[12] = mac, 8
	ip, t := b[14:], b[34:]
	ip[0], ip[9] = 0x45, 6
	binary.BigEndian.PutUint16(ip[2:], num.U16(40+n))
	copy(ip[12:], []byte{10, 0, 0, 1, 10, 0, 0, 2})
	binary.BigEndian.PutUint16(t, 40000)
	binary.BigEndian.PutUint16(t[2:], 80)
	if !a {
		copy(ip[12:], []byte{10, 0, 0, 2, 10, 0, 0, 1})
		binary.BigEndian.PutUint16(t, 80)
		binary.BigEndian.PutUint16(t[2:], 40000)
		b[7] = 1
	}
	binary.BigEndian.PutUint32(t[4:], seq)
	t[12], t[13] = 5<<4, flags
	h := make([]byte, 16)
	binary.LittleEndian.PutUint32(h, num.U32(1000+ms/1000))
	binary.LittleEndian.PutUint32(h[4:], num.U32(ms%1000*1000))
	binary.LittleEndian.PutUint32(h[8:], num.U32(len(b)))
	binary.LittleEndian.PutUint32(h[12:], num.U32(len(b)))
	_, _ = p.Write(append(h, b...))
}

// read は、そのままと、ヘッダーだけにしたものの両方を読み、同じ答えになることも確かめる
func (p *pcap) read(t *testing.T, endMS int) *Stats {
	t.Helper()
	var cut bytes.Buffer
	if err := capture.Copy(bytes.NewReader(p.Bytes()), true, func(b []byte) error { cut.Write(b); return nil }); err != nil {
		t.Fatal(err)
	}
	end := time.UnixMilli(1000_000 + int64(endMS))
	s, err := Read(bytes.NewReader(p.Bytes()), end)
	c, err2 := Read(&cut, end)
	if err != nil || err2 != nil {
		t.Fatal(err, err2)
	}
	if s.TCP != c.TCP || s.Count != c.Count {
		t.Errorf("ヘッダーだけだと答えが違う: %+v %+v", s, c)
	}
	return s
}

func TestTCP(t *testing.T) {
	top := uint32(0xffffff00) // 途中で番号が一周する
	hand := func(p *pcap) {
		p.pkt(0, true, syn, top, 0)
		p.pkt(1, false, syn|ack, 500, 0)
		p.pkt(2, true, ack, top+1, 0)
	}
	for name, c := range map[string]struct {
		f    func(*pcap)
		end  int
		want TCP
	}{
		"ふつう": {func(p *pcap) {
			hand(p)
			p.pkt(3, true, ack|psh, top+1, 1000)
			p.pkt(4, false, ack, 501, 0)
			p.pkt(5, true, ack|fin, top+1001, 0)
		}, 5000, TCP{Data: 1, Tries: 1}},
		"再送": {func(p *pcap) {
			hand(p)
			p.pkt(3, true, ack, top+1, 1000)
			p.pkt(4, true, ack, top+1, 1000)
		}, 5000, TCP{Data: 2, Resent: 1, Tries: 1}},
		"抜けて後から届く": {func(p *pcap) {
			hand(p)
			p.pkt(3, true, ack, top+1, 100)
			p.pkt(4, true, ack, top+201, 100)
			p.pkt(5, true, ack, top+301, 100)
			p.pkt(6, true, ack, top+101, 100)
			p.pkt(7, true, ack, top+101, 100) // もう埋まっているので再送
		}, 5000, TCP{Data: 5, Late: 1, Resent: 1, Tries: 1}},
		"keep-alive は再送ではない": {func(p *pcap) {
			hand(p)
			p.pkt(3, true, ack, top+1, 10)
			p.pkt(4, true, ack, top+10, 1)
			p.pkt(5, true, ack, top+10, 0)
		}, 5000, TCP{Data: 2, Tries: 1}},
		"返事なし":         {func(p *pcap) { p.pkt(0, true, syn, 1, 0); p.pkt(1000, true, syn, 1, 0) }, 5000, TCP{Tries: 1, NoReply: 1, Resent: 1}},
		"取り終わる直前の SYN": {func(p *pcap) { p.pkt(0, true, syn, 1, 0) }, 500, TCP{Tries: 1, Pending: 1}},
		"断られた":         {func(p *pcap) { p.pkt(0, true, syn, 1, 0); p.pkt(1, false, rst|ack, 0, 0) }, 5000, TCP{Tries: 1, Refused: 1, RstB: 1}},
		"同じポートの使い回し": {func(p *pcap) {
			hand(p)
			p.pkt(3, true, ack, top+1, 1000)
			p.pkt(4, true, rst, top+1001, 0)
			p.pkt(9, true, syn, 5, 0)
			p.pkt(10, false, syn|ack, 7, 0)
		}, 5000, TCP{Data: 1, Tries: 2, RstA: 1}},
		"片腕のルーターを 2 回通る": {func(p *pcap) {
			for i := range 3 {
				p.via(0, i*2, true, ack, uint32(i*100), 100)
				p.via(9, i*2+1, true, ack, uint32(i*100), 100)
			}
		}, 5000, TCP{Data: 6}},
	} {
		p := file()
		c.f(p)
		s := p.read(t, c.end)
		if s.TCP != c.want {
			t.Errorf("%s: %+v want %+v", name, s.TCP, c.want)
		}
		if len(s.Convs) != 1 || s.Convs[0].A != "10.0.0.1" || s.Convs[0].BPort != 80 || s.Convs[0].TCP != c.want {
			t.Errorf("%s: 会話 %+v", name, s.Convs)
		}
		for _, x := range []struct {
			l []Side
			n int
		}{{s.Silent, c.want.NoReply}, {s.Refusers, c.want.Refused}} { // 返事をしなかった・断ったのは、受けた側
			if (len(x.l) == 0) != (x.n == 0) || x.n > 0 && x.l[0] != (Side{"10.0.0.2", x.n}) {
				t.Errorf("%s: 側 %+v want %d", name, x.l, x.n)
			}
		}
	}
}

func TestShape(t *testing.T) {
	p := file()
	p.pkt(0, false, ack, 1, 10) // ポートの大きい側を a にする
	p.pkt(29_950, true, ack, 1, 1400)
	s := p.read(t, 30_000)
	n := 0
	for _, b := range s.Buckets {
		n += b.Pkts
	}
	if s.LengthMS != 30_000 || s.BucketMS != 1000 && s.BucketMS != 500 || len(s.Buckets) > maxBuckets || n != 2 {
		t.Errorf("%d %d %d %d", s.LengthMS, s.BucketMS, len(s.Buckets), n)
	}
	if s.Sizes[0] != 1 || s.Sizes[5] != 1 || s.Convs[0].A != "10.0.0.1" || s.Convs[0].AB.Pkts != 1 {
		t.Errorf("%+v", s)
	}
	if s := file().read(t, 0); s.Pkts != 0 || len(s.Buckets) != 1 || s.Convs == nil {
		t.Errorf("空: %+v", s)
	}
}

func FuzzRead(f *testing.F) {
	p := file()
	p.pkt(0, true, syn, 1, 0)
	p.pkt(1, false, syn|ack, 1, 50)
	f.Add(p.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		if s, err := Read(bytes.NewReader(b), time.UnixMilli(1000_100)); err == nil && (len(s.Buckets) > maxBuckets || len(s.Convs) > maxConvs) {
			t.Error("枠が多すぎる")
		}
	})
}

func BenchmarkRead(b *testing.B) {
	p := file()
	for i := range capture.MaxPackets {
		p.pkt(i, true, ack, uint32(i*2000%7777777), 100)
	}
	b.ResetTimer()
	for b.Loop() {
		if _, err := Read(bytes.NewReader(p.Bytes()), time.UnixMilli(1010_000)); err != nil {
			b.Fatal(err)
		}
	}
}
