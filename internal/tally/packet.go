// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package tally

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/netip"
	"time"

	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// AddSYNs は、相手ごとに最初の 1 つの特徴を覚える。mine はこのホストのパブリック IP
// （ルーターの転送で宛先が書き換わる前の値。道具の見当に使う）。
func (t *Tally) AddSYNs(l []schema.SYN, mine []string, now time.Time) {
	for _, s := range l {
		a, err := netip.ParseAddr(s.Src)
		if err != nil {
			continue
		}
		x := t.st.Sources[a]
		if x == nil || x.Packet != nil || len(s.Opts) > 80 {
			continue
		}
		p := s.Packet
		p.At, p.Tool = now.Unix(), tool(s, mine)
		x.Packet = &p
		t.dirty = true
	}
}

// Tool は、その SYN を作った道具の見当。分からなければ空
func (t *Tally) Tool(s schema.SYN, mine []string) string { return tool(s, mine) }

// tool は、よく知られた目印から道具の見当を付ける。設定で変えられるので、当てはまらなくても否定はできない。
func tool(s schema.SYN, mine []string) string {
	if s.V6 {
		return ""
	}
	for _, d := range append([]string{s.Dst}, mine...) {
		a, err := netip.ParseAddr(d)
		if err != nil || !a.Is4() {
			continue
		}
		b := a.As4()
		ip := binary.BigEndian.Uint32(b[:])
		if s.Seq == ip {
			return "mirai" // SEQ が宛先の IP
		}
		if s.ID == num.Low16(ip^uint32(s.Dport)^s.Seq) {
			return "masscan" // IP の ID が、宛先・ポート・SEQ の XOR
		}
	}
	if s.ID == 54321 {
		return "zmap"
	}
	if s.Opts == "" {
		return "crafted" // ふつうの OS の SYN には、少なくとも MSS が付く
	}
	return ""
}

// print は、同じ道具・OS なら同じになりやすい部分だけを並べたもの。
func print(p *schema.Packet) string {
	start := 255
	for _, v := range []int{64, 128} {
		if int(p.TTL) <= v {
			start = v
			break
		}
	}
	return fmt.Sprint(start, p.Win, p.DF, kinds(p.Opts), p.Tool)
}

func kinds(h string) (out []byte) {
	b, _ := hex.DecodeString(h)
	for i := 0; i < len(b); {
		out = append(out, b[i])
		if b[i] == 0 {
			break
		}
		if b[i] == 1 {
			i++
			continue
		}
		if i+1 >= len(b) || b[i+1] < 2 {
			break
		}
		i += int(b[i+1])
	}
	return out
}
