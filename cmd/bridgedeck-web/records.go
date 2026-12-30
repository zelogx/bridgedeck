// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/record"
)

const listenEvery = 30 * time.Second // ポートが増減しないときに、時刻だけを伝え直す間隔

// listened は、最後に画面に送ったときの状態。
type listened struct {
	kinds, change uint64
	at            time.Time
}

func (l listened) due(r *record.Record, now time.Time) bool {
	return r.Kinds() != l.kinds || r.Change() != l.change && now.Sub(l.at) >= listenEvery
}

// h.mu を持って呼ぶ
func (h *hub) listening(now time.Time) []byte {
	b := envelope("listening.snapshot", h.record.Listening(now))
	h.listened = listened{h.record.Kinds(), h.record.Change(), now}
	return b
}

func (h *hub) saveRecord(dir string) error {
	h.mu.Lock()
	b, err := h.record.Encode()
	h.mu.Unlock()
	if err == nil && b != nil {
		if err = record.Write(dir, b); err != nil {
			h.mu.Lock()
			h.record.Unsaved()
			h.mu.Unlock()
		}
	}
	if err != nil {
		log.Print("saving the record of guests: ", err)
	}
	return err
}

// countHours は、ゲストごとの通信量と CPU 時間を数え続ける。
// flows.delta は件数の上限やゲスト間の二重計上の除去があるので使わず、ホスト側の NIC のカウンターを読む。
func (h *hub) countHours(ctx context.Context) {
	for {
		wait := time.Minute
		cpu := guests.Usage(guests.Root)
		h.mu.Lock()
		if len(h.nicList) == 0 { // collector につながったら、すぐ始める
			wait = 2 * time.Second
		}
		h.record.Count(h.nicList, cpu, time.Now(), counters)
		h.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func counters(nic string) (rx, tx uint64, ok bool) {
	if nic == "" || strings.ContainsAny(nic, "/") || nic[0] == '.' {
		return 0, 0, false
	}
	read := func(f string) uint64 {
		b, err := files.Read(filepath.Join("/sys/class/net", nic, "statistics"), f)
		if err != nil {
			ok = false
			return 0
		}
		n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
		ok = ok && err == nil
		return n
	}
	ok = true
	rx, tx = read("rx_bytes"), read("tx_bytes")
	return rx, tx, ok
}
