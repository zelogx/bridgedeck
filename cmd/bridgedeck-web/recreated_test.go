// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/block"
)

func TestRecreated(t *testing.T) {
	s := auth.Local("a")
	ch := make(chan []byte, 99)
	h := &hub{browsers: map[chan []byte]*auth.Session{ch: s}, blocks: &blocks{rules: []block.Rule{
		{Net: "8.8.8.8/32", VMID: 105, Since: 100}, {Net: "8.8.4.4/32", VMID: 105, Since: 300}, {Net: "8.8.8.0/24", VMID: 106, Since: 50}, {Net: "8.8.4.0/24", Since: 1},
	}}}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	turn := 0
	go h.watchRecreated(ctx, time.Millisecond, func(_ context.Context, _ string, vmid int, since int64) (int64, error) {
		if vmid == 0 || vmid == 105 && since != 100 || vmid == 106 && since != 50 {
			t.Error("聞き方", vmid, since)
		}
		if turn++; turn > 6 {
			return 0, errors.New("PVE が落ちた") // 落ちても、前の答えを消さない
		}
		if vmid == 105 {
			return 200, nil
		}
		return 0, nil
	})
	var e struct{ Data blockStatus }
	select {
	case b := <-ch:
		_ = json.Unmarshal(b, &e)
	case <-time.After(5 * time.Second):
		t.Fatal("知らせが来ない")
	}
	if len(e.Data.Gone) != 1 || e.Data.Gone[105] != 200 || len(e.Data.Rules) != 4 {
		t.Errorf("%+v", e.Data)
	}
	time.Sleep(50 * time.Millisecond)
	if len(ch) != 0 {
		t.Error("変わっていないのに、また配った", len(ch))
	}
}
