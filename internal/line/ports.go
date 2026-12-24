// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package line は、インターネット回線で「外からの着信がどこまで見えるか」を調べる。
package line

import (
	"fmt"
	"math/bits"
)

// PortSet は、MAP-E のように、1 つの IPv4 をポートで分け合う回線で使える範囲。
// ポート番号は、上から A（Offset ビット、0 は使わない）・PSID・残り、の順に並ぶ（RFC 7597）。
type PortSet struct {
	Offset int `json:"offset"`
	Bits   int `json:"psid_bits"`
	PSID   int `json:"psid"`
}

const (
	minSamples = 16
	minPSID    = 4 // これより短い一致は、偶然か、別の理由とみなす
)

// FindPortSet は、外から見えたポート番号の並びから、決まったビットを探す。
// 同じ NAT の内側から多くの通信を出したとき、ある桁がいつも同じなら、そこが割り当ての番号（PSID）と考えられる。
func FindPortSet(ports []uint16) (PortSet, bool) {
	uniq := map[uint16]bool{}
	for _, p := range ports {
		uniq[p] = true
	}
	if len(uniq) < minSamples {
		return PortSet{}, false
	}
	and, or := uint16(0xffff), uint16(0)
	for p := range uniq {
		and &= p
		or |= p
	}
	same := ^(and ^ or) // 全部で同じだったビット
	best := PortSet{}
	for hi := 15; hi >= 0; hi-- {
		if same>>hi&1 == 0 {
			continue
		}
		lo := hi
		for lo > 0 && same>>(lo-1)&1 == 1 {
			lo--
		}
		if n := hi - lo + 1; n > best.Bits {
			best = PortSet{Offset: 15 - hi, Bits: n, PSID: int(and>>lo) & (1<<n - 1)}
		}
		hi = lo
	}
	// 決まったビットは 1 か所だけのはず。ほかにもあれば、見本が偏っている
	if best.Bits < minPSID || bits.OnesCount16(same) != best.Bits {
		return PortSet{}, false
	}
	return best, true
}

func (s PortSet) low() int { return 16 - s.Offset - s.Bits }

// Count は、使えるポートの数。
func (s PortSet) Count() int {
	n := 1 << s.Offset
	if s.Offset > 0 {
		n-- // A = 0（1023 番以下を含むところ）は使わない
	}
	return n << s.low()
}

func (s PortSet) Has(p uint16) bool {
	return int(p>>s.low())&(1<<s.Bits-1) == s.PSID && (s.Offset == 0 || p>>(16-s.Offset) != 0)
}

// Ranges は、使える範囲を小さい順に返す（「1616-1631」など）。
func (s PortSet) Ranges() (out []string) {
	first := 0
	if s.Offset > 0 {
		first = 1
	}
	for a := first; a < 1<<s.Offset; a++ {
		from := a<<(16-s.Offset) | s.PSID<<s.low()
		out = append(out, fmt.Sprintf("%d-%d", from, from+(1<<s.low())-1))
	}
	return out
}
