// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package tally

import "net/netip"

// Preview は、範囲から過去に来たもののまとめ。
type Preview struct {
	Sources  int    `json:"sources"`
	Syn      uint64 `json:"syn"`
	Answered int    `json:"answered"` // ゲストが応答したことのある相手
	Last     int64  `json:"last"`
}

func (t *Tally) Preview(p netip.Prefix) (out Preview) {
	for a, s := range t.st.Sources {
		if !p.Contains(a) {
			continue
		}
		out.Sources++
		out.Syn += s.Syn
		out.Last = max(out.Last, s.Last)
		if s.Answered > 0 {
			out.Answered++
		}
	}
	return out
}
