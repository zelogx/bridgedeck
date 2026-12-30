// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"syscall"
	"time"

	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/version"
)

const (
	storageLow    = "low"
	storageFailed = "failed"
	lowSpace      = 100 << 20 // キャプチャ 1 回（20 MB）と記録を、余裕を持って置ける大きさ
	saveMinutes   = 60
)

// keepSaving は、記録を 1 時間に 1 回保存する。書けなかったら、書けるまで 1 分ごとに試す。
// 保存先の空きは 1 分ごとに見て、少なければ、書けなくなる前に画面で知らせる。
func (h *hub) keepSaving(dir string, save func() error, minute <-chan time.Time) {
	failed, n := false, 0
	for {
		h.setStorage(storageState(dir, failed, lowSpace))
		if _, ok := <-minute; !ok {
			return
		}
		if n++; failed || n >= saveMinutes {
			failed, n = save() != nil, 0
		}
	}
}

func storageState(dir string, failed bool, low uint64) string {
	if failed {
		return storageFailed
	}
	var s syscall.Statfs_t
	if syscall.Statfs(dir, &s) == nil && s.Bavail < low/max(num.U64(s.Bsize), 1) {
		return storageLow
	}
	return ""
}

func (h *hub) setStorage(v string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v == h.storage {
		return
	}
	h.storage = v
	if h.status != nil { // まだなら、最初の setStatus が入れる
		h.status = envelope("hub.status", schema.HubStatus{Collector: h.up, Version: version.V, Storage: v})
		h.send(h.status)
	}
}
