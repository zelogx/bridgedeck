// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package feed

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestFeed(t *testing.T) {
	reqs := make(chan schema.Request, 1)
	path := filepath.Join(t.TempDir(), "s.sock")
	s, err := Listen(path, func(r schema.Request) { reqs <- r })
	if err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(path); st.Mode().Perm() != 0o660 {
		t.Errorf("権限 %v", st.Mode())
	}
	_ = s.Send("first", "a")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ups, lines := make(chan bool, 4), make(chan string, 4)
	c := &Client{Up: func(b bool) { ups <- b }, Line: func(b []byte) { lines <- string(b) }}
	if c.Request(schema.Request{}) != ErrDown {
		t.Error("つながる前に送れた")
	}
	go c.Run(ctx, path)
	next := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Errorf("%s want %s", got, want)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("届かない: ", want)
		}
	}
	if !<-ups {
		t.Error("つながらない")
	}
	next(`"first"`) // 後からつないでも最初に届く
	_ = s.Send("second", "")
	next(`"second"`)
	if err := c.Request(schema.Request{Schema: "v1", Type: "dns_names.set", Data: schema.RequestData{Enabled: true}}); err != nil {
		t.Error(err)
	}
	select {
	case r := <-reqs:
		if !r.Data.Enabled {
			t.Errorf("%+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("要求が届かない")
	}
	_ = c.Request(schema.Request{Schema: "v1", Type: "other"}) // 知らない要求なら切られる
	if <-ups || len(reqs) != 0 {
		t.Error("知らない要求を受け付けた")
	}
	if !<-ups { // つなぎ直す
		t.Error("つなぎ直さない")
	}
	cancel()
	if <-ups {
		t.Error("切断が伝わらない")
	}
}
