// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"log"
	"maps"
	"time"

	"github.com/zelogx/bridgedeck/internal/block"
)

// 同じ番号でゲストを作り直すと、前のゲストへのブロックが、そのまま新しいゲストに効く。
// 勝手には外さない（守りが黙って消えるため）。PVE の作業の記録で気づき、一覧で知らせる。

// watchRecreated は、規則のあるゲストが、規則を作った後に消されていないかを、every ごとに調べる。
func (h *hub) watchRecreated(ctx context.Context, every time.Duration, destroyed func(ctx context.Context, node string, vmid int, since int64) (int64, error)) {
	t, failing := time.NewTicker(every), false
	defer t.Stop()
	for {
		h.mu.Lock()
		first := oldest(h.blocks.rules)
		h.mu.Unlock()
		gone, bad := map[int]int64{}, error(nil)
		for id, since := range first {
			at, err := destroyed(ctx, nodeName(), id, since)
			if err != nil {
				bad = err
				break
			}
			if at > 0 {
				gone[id] = at
			}
		}
		if bad != nil && !failing {
			log.Print("checking whether blocked guests were made again: ", bad)
		}
		if failing = bad != nil; !failing { // 聞けなかったときは、前の答えのまま
			h.mu.Lock()
			if !maps.Equal(gone, h.blocks.gone) {
				h.blocks.gone = gone
				h.shareBlocks()
			}
			h.mu.Unlock()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// oldest は、ゲストごとの、いちばん古い規則の時刻。すべてのゲストへの規則は、番号に関係がないので除く。
func oldest(l []block.Rule) map[int]int64 {
	out := map[int]int64{}
	for _, r := range l {
		if x, ok := out[r.VMID]; r.VMID != 0 && (!ok || r.Since < x) {
			out[r.VMID] = r.Since
		}
	}
	return out
}
