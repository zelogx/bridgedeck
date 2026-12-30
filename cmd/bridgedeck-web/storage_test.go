// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/diagnose"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/tally"
)

// 書けなければ画面に出し、1 分ごとに試し、書けたら消す。その間の記録も、失わない
func TestStorageWarning(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x") // まだない = 書けない
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	h.record.Unsaved()
	minute := make(chan time.Time)
	saves, done := 0, make(chan struct{})
	go func() {
		h.keepSaving(dir, func() error { saves++; return h.saveRecord(dir) }, minute)
		close(done)
	}()
	shown := func() string { h.mu.Lock(); defer h.mu.Unlock(); return string(h.status) }
	for range saveMinutes {
		minute <- time.Now()
	}
	minute <- time.Now() // この前の回が、終わっている
	if s := shown(); !strings.Contains(s, `"storage":"failed"`) || !strings.Contains(s, `"collector":true`) {
		t.Error("書けないのに、出ない", s)
	}
	h.setStatus(false)
	if s := shown(); !strings.Contains(s, `"storage":"failed"`) {
		t.Error("collector が止まると、警告が消える", s)
	}
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	minute <- time.Now()
	minute <- time.Now()
	if s := shown(); strings.Contains(s, "failed") {
		t.Error("書けるようになっても、消えない", s)
	}
	if l, _ := os.ReadDir(dir); len(l) != 1 {
		t.Error("書けなかった分が、保存されていない", l)
	}
	close(minute)
	<-done
	if saves > 4 {
		t.Error("書けた後も、1 分ごとに書いている", saves)
	}
}

func TestStorageState(t *testing.T) {
	d := t.TempDir()
	for _, c := range []struct {
		failed bool
		low    uint64
		want   string
	}{{false, 0, ""}, {false, 1 << 62, storageLow}, {true, 0, storageFailed}, {true, 1 << 62, storageFailed}} {
		if s := storageState(d, c.failed, c.low); s != c.want {
			t.Error(c, s)
		}
	}
	if s := storageState(filepath.Join(d, "none"), false, 1<<62); s != "" { // 分からないときは、言わない
		t.Error(s)
	}
}
