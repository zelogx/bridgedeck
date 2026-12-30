// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package capstat は、pcap から、原因の見当をつけるための統計を作る。
// ヘッダーだけの pcap でも同じ答えになるように、長さは IP ヘッダーの値から求める。
package capstat

import (
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"time"

	"github.com/zelogx/bridgedeck/internal/capture"
	"github.com/zelogx/bridgedeck/internal/num"
)

const (
	maxConvs   = 50 // 画面に渡す会話の数
	maxBuckets = 60
	maxHoles   = 64
	maxSides   = 20
	replyWait  = int64(time.Second / time.Microsecond) // これより待っても返事がなければ「返事なし」
)

// SizeLimits は、大きさの分布の区切り（その値以下）。最後の区切りより大きいものは、もう 1 つの枠に入る。
// 1518 を超えるのは、NIC に分割や結合を任せているため、まとめて渡されたもの。
var SizeLimits = []int{79, 159, 319, 639, 1279, 1518}

type Count struct {
	Pkts  int   `json:"pkts"`
	Bytes int64 `json:"bytes"`
}

type Proto struct {
	Key string `json:"key"`
	Count
}

// Conv は、1 つの会話。a は始めた側（SYN や echo request を送った側。分からなければポートの大きい側）。
type Conv struct {
	Proto string `json:"proto"`
	A     string `json:"a"`
	B     string `json:"b"`
	APort uint16 `json:"aport"`
	BPort uint16 `json:"bport"`
	AB    Count  `json:"ab"`
	BA    Count  `json:"ba"`
	First int64  `json:"first_ms"` // 始まりからの時間
	Last  int64  `json:"last_ms"`
	TCP
}

type TCP struct {
	Data    int `json:"data"`     // データの入ったパケット
	Resent  int `json:"resent"`   // 一度見えたものが、もう一度送られた
	Late    int `json:"late"`     // 抜けていた分が後から届いた（手前で失われて再送されたか、順番の入れ替わり）
	RstA    int `json:"rst_a"`    // a が送った RST
	RstB    int `json:"rst_b"`    // b が送った RST
	Tries   int `json:"tries"`    // 接続の試み（SYN。同じものの再送は数えない）
	NoReply int `json:"no_reply"` // うち、返事がない
	Refused int `json:"refused"`  // うち、RST で断られた
	Pending int `json:"pending"`  // うち、取り終わる直前で、まだ分からない
}

type Stats struct {
	Count
	StartMS   int64   `json:"start_ms"` // UNIX 時刻
	LengthMS  int64   `json:"length_ms"`
	BucketMS  int64   `json:"bucket_ms"`
	Buckets   []Count `json:"buckets"`
	Sizes     []int   `json:"sizes"`
	SizeLimit []int   `json:"size_limits"`
	Protos    []Proto `json:"protos"`
	Convs     []Conv  `json:"convs"`
	ConvTotal int     `json:"conv_total"`
	TCP               // 全体の合計
	Unreach   int     `json:"unreach"`  // ICMP の「届けられない」
	Silent    []Side  `json:"silent"`   // 返事をしなかった側ごとの回数（多い順）
	Refusers  []Side  `json:"refusers"` // RST で断った側ごとの回数（多い順）
}

// Side は、接続を受けた側の IP と回数。
type Side struct {
	IP string `json:"ip"`
	N  int    `json:"n"`
}

func sides(m map[string]int) []Side {
	l := make([]Side, 0, len(m))
	for ip, n := range m {
		l = append(l, Side{ip, n})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].N > l[j].N || l[i].N == l[j].N && l[i].IP < l[j].IP })
	return l[:min(len(l), maxSides)]
}

type endpoint struct {
	addr netip.Addr
	port uint16
}

type key struct {
	proto  byte
	lo, hi endpoint
}

type side struct {
	mac   [6]byte
	fromA bool
}

type conv struct {
	Conv
	a       endpoint
	sides   map[side]*seqs // 同じ NIC を行きと帰りで 2 回通るもの（片腕のルーター）を、再送と間違えないように MAC でも分ける
	syn     uint32
	synAt   int64
	waiting bool
}

// seqs は、片方向の、見えたシーケンス番号の範囲。
type seqs struct {
	next  uint32
	ok    bool
	holes [][2]uint32
}

type verdict int

const (
	fresh verdict = iota
	resent
	late
)

func (s *seqs) add(seq uint32, n uint32, probe bool) verdict {
	end := seq + n
	switch {
	case !s.ok:
		s.ok, s.next = true, end
		return fresh
	case seq == s.next:
		s.next = end
		return fresh
	case num.After(seq, s.next):
		if s.holes = append(s.holes, [2]uint32{s.next, seq}); len(s.holes) > maxHoles {
			s.holes = s.holes[1:]
		}
		s.next = end
		return fresh
	case seq+1 == s.next && probe: // keep-alive
		return fresh
	}
	v := resent
	var left [][2]uint32
	for _, h := range s.holes {
		if !num.After(end, h[0]) || !num.After(h[1], seq) {
			left = append(left, h)
			continue
		}
		v = late
		if num.After(seq, h[0]) {
			left = append(left, [2]uint32{h[0], seq})
		}
		if num.After(h[1], end) {
			left = append(left, [2]uint32{end, h[1]})
		}
	}
	s.holes = left
	if num.After(end, s.next) {
		s.next = end
	}
	return v
}

type reader struct {
	Stats
	convs  map[key]*conv
	protos map[string]*Count
	series []Count // 100ms ごと
	start  int64   // µs
	last   int64
}

// Read は、pcap 全体を読む。end は取り終わった時刻。
func Read(r io.Reader, end time.Time) (*Stats, error) {
	s := &reader{convs: map[key]*conv{}, protos: map[string]*Count{}}
	s.Sizes, s.SizeLimit = make([]int, len(SizeLimits)+1), SizeLimits
	first := true
	err := capture.Copy(r, false, func(b []byte) error {
		if first { // pcap の先頭
			first = false
			return nil
		}
		at := int64(binary.LittleEndian.Uint32(b))*1e6 + int64(binary.LittleEndian.Uint32(b[4:]))
		s.packet(at, int(binary.LittleEndian.Uint32(b[12:])), b[16:])
		return nil
	})
	if err != nil && !(first && err == io.EOF) {
		return nil, err
	}
	return s.finish(end.UnixMicro()), nil
}

func (c *Count) add(n int) { c.Pkts++; c.Bytes += int64(n) }

func (s *reader) packet(at int64, size int, b []byte) {
	if s.Pkts == 0 {
		s.start = at
	}
	s.last = max(s.last, at)
	s.add(size)
	i := 0
	for i < len(SizeLimits) && size > SizeLimits[i] {
		i++
	}
	s.Sizes[i]++
	// 時計が戻ったり大きく飛んだりしても、枠を作りすぎない
	n := int(min(max(0, at-s.start)/100_000, capture.MaxSeconds*20))
	for len(s.series) <= n {
		s.series = append(s.series, Count{})
	}
	s.series[n].add(size)

	l := capture.Split(b)
	name := protoName(l)
	if s.protos[name] == nil {
		if len(s.protos) >= 32 { // 種類が多すぎるときはまとめる
			name = "Other"
		}
		if s.protos[name] == nil {
			s.protos[name] = &Count{}
		}
	}
	s.protos[name].add(size)
	if l.L3 != 0 {
		s.ip(at, size, b, l, name)
	}
}

func protoName(l capture.Layers) string {
	if l.L3 == 0 {
		if l.Kind == 0x0806 {
			return "ARP"
		}
		return fmt.Sprintf("0x%04x", l.Kind)
	}
	switch l.Proto {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	}
	return fmt.Sprintf("IP %d", l.Proto)
}

func (s *reader) ip(at int64, size int, b []byte, l capture.Layers, name string) {
	var src, dst endpoint
	ipEnd := size // IP パケットの終わり（フレームの先頭から）
	if l.Kind == 0x0800 {
		src.addr, dst.addr = netip.AddrFrom4([4]byte(b[l.L3+12:])), netip.AddrFrom4([4]byte(b[l.L3+16:]))
		if n := int(binary.BigEndian.Uint16(b[l.L3+2:])); n != 0 {
			ipEnd = l.L3 + n
		}
	} else {
		src.addr, dst.addr = netip.AddrFrom16([16]byte(b[l.L3+8:])), netip.AddrFrom16([16]byte(b[l.L3+24:]))
		if n := int(binary.BigEndian.Uint16(b[l.L3+4:])); n != 0 {
			ipEnd = l.L3 + 40 + n
		}
	}
	fromA := true
	if l.L4 != 0 {
		switch l.Proto {
		case 6, 17:
			src.port, dst.port = binary.BigEndian.Uint16(b[l.L4:]), binary.BigEndian.Uint16(b[l.L4+2:])
			fromA = src.port >= dst.port
		case 1:
			fromA = b[l.L4] != 0
			if b[l.L4] == 3 {
				s.Unreach++
			}
		case 58:
			fromA = b[l.L4] != 129
			if b[l.L4] == 1 {
				s.Unreach++
			}
		}
	}
	tcp := l.L4 != 0 && l.Proto == 6 && len(b) >= l.L4+14
	var flags byte
	if tcp {
		if flags = b[l.L4+13]; flags&2 != 0 {
			fromA = flags&16 == 0
		}
	}
	k := key{l.Proto, src, dst}
	if c := dst.addr.Compare(src.addr); c < 0 || c == 0 && dst.port < src.port {
		k.lo, k.hi = dst, src
	}
	c := s.convs[k]
	if c == nil {
		a, z := src, dst
		if !fromA {
			a, z = dst, src
		}
		c = &conv{a: a, sides: map[side]*seqs{}}
		c.Conv = Conv{Proto: name, A: a.addr.String(), B: z.addr.String(), APort: a.port, BPort: z.port, First: (at - s.start) / 1000}
		s.convs[k] = c
	}
	c.Last = max(c.Last, (at-s.start)/1000)
	fromA = src == c.a
	if fromA {
		c.AB.add(size)
	} else {
		c.BA.add(size)
	}
	if tcp {
		c.tcp(at, b, l.L4, ipEnd, flags, fromA)
	}
}

func (c *conv) tcp(at int64, b []byte, l4, ipEnd int, flags byte, fromA bool) {
	const fin, syn, rst, ack = 1, 2, 4, 16
	seq := binary.BigEndian.Uint32(b[l4+4:])
	n := max(0, ipEnd-l4-int(b[l4+12]>>4)*4)
	if n > 0 {
		c.Data++
	}
	mac := [6]byte(b[6:])
	if flags&rst != 0 {
		if fromA {
			c.RstA++
		} else {
			c.RstB++
		}
		if c.waiting && !fromA {
			c.waiting = false
			c.Refused++
		}
		return
	}
	switch flags & (syn | ack) {
	case syn:
		if c.Tries == 0 || seq != c.syn { // 新しい試み。同じポートの使い回しなので、番号も数え直す
			if c.waiting {
				c.NoReply++
			}
			c.Tries++
			c.syn, c.synAt, c.waiting = seq, at, true
			clear(c.sides)
		}
	case syn | ack:
		c.waiting = false
	}
	size := num.U32(n)
	if flags&syn != 0 {
		size++
	}
	if flags&fin != 0 {
		size++
	}
	if size == 0 {
		return
	}
	k := side{mac, fromA}
	q := c.sides[k]
	if q == nil {
		if len(c.sides) >= 8 { // 送信元 MAC を次々に変えるもの
			return
		}
		q = &seqs{}
		c.sides[k] = q
	}
	switch q.add(seq, size, n <= 1 && flags&(syn|fin) == 0) {
	case resent:
		c.Resent++
	case late:
		c.Late++
	}
}

func (s *reader) finish(end int64) *Stats {
	if s.Pkts == 0 {
		s.start, s.last = end, end
	}
	// 取り終わりの時刻がおかしいとき（時計が戻ったなど）は、最後のパケットの時刻を使う
	if end < s.last || end > s.last+int64(capture.MaxSeconds)*2e6 {
		end = s.last
	}
	s.StartMS, s.LengthMS = s.start/1000, (end-s.start)/1000
	s.BucketMS = 100
	for _, w := range []int64{200, 500, 1000, 2000, 5000, 10000} {
		if s.LengthMS/s.BucketMS >= maxBuckets {
			s.BucketMS = w
		}
	}
	s.Buckets = make([]Count, min(s.LengthMS/s.BucketMS, maxBuckets-1)+1)
	for i, c := range s.series {
		k := min(int(int64(i)*100/s.BucketMS), len(s.Buckets)-1)
		s.Buckets[k].Pkts += c.Pkts
		s.Buckets[k].Bytes += c.Bytes
	}
	s.Protos = []Proto{}
	for k, c := range s.protos {
		s.Protos = append(s.Protos, Proto{k, *c})
	}
	sort.Slice(s.Protos, func(i, j int) bool {
		a, b := s.Protos[i], s.Protos[j]
		return a.Bytes > b.Bytes || a.Bytes == b.Bytes && a.Key < b.Key
	})
	silent, refusers := map[string]int{}, map[string]int{}
	s.Convs, s.ConvTotal = make([]Conv, 0, len(s.convs)), len(s.convs)
	for _, c := range s.convs {
		if c.waiting && end-c.synAt >= replyWait {
			c.NoReply++
		} else if c.waiting {
			c.Pending++
		}
		t := c.TCP
		s.Data += t.Data
		s.Resent += t.Resent
		s.Late += t.Late
		s.RstA += t.RstA
		s.RstB += t.RstB
		s.Tries += t.Tries
		s.NoReply += t.NoReply
		s.Refused += t.Refused
		s.Pending += t.Pending
		if t.NoReply > 0 {
			silent[c.B] += t.NoReply
		}
		if t.Refused > 0 {
			refusers[c.B] += t.Refused
		}
		s.Convs = append(s.Convs, c.Conv)
	}
	s.Silent, s.Refusers = sides(silent), sides(refusers)
	sort.Slice(s.Convs, func(i, j int) bool {
		a, b := s.Convs[i], s.Convs[j]
		if x, y := a.AB.Bytes+a.BA.Bytes, b.AB.Bytes+b.BA.Bytes; x != y {
			return x > y
		}
		return a.First < b.First || a.First == b.First && fmt.Sprint(a) < fmt.Sprint(b)
	})
	if len(s.Convs) > maxConvs {
		s.Convs = s.Convs[:maxConvs]
	}
	return &s.Stats
}
