// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"strings"
	"testing"
	"time"
)

// 壁に出しっぱなしの画面。自分で「見るだけ」に落とした画面は時間で切れず、もう操作できない
func TestStay(t *testing.T) {
	g := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	now := time.Now()
	g.h.auth.SetClock(func() time.Time { return now })
	pass := func(d time.Duration) {
		for end := now.Add(d); now.Before(end); {
			now = now.Add(time.Minute)
			g.h.auth.Check(ctx)
		}
	}
	state := func(c string) (int, string) { st, s, _ := g.do("GET", "/api/session", "", c); return st, s }
	post := func(path, body, c string) (int, string) { st, s, _ := g.do("POST", path, body, c); return st, s }

	wall, desk := g.enter("cap@pve", ""), g.enter("cap@pve", "") // 同じ人の、壁の画面と手元の画面
	if st, _ := post("/api/session/stay", "{}", ""); st != 401 {
		t.Error("ログインなしで通った", st)
	}
	ws := g.tab(ctx, wall) // 以後、開いたまま
	if st, s := post("/api/session/stay", "{}", wall); st != 200 || !strings.Contains(s, `"stay":true`) || !strings.Contains(s, `"capture":false`) {
		t.Fatal(st, s)
	}
	for { // 開いているタブにも、見るだけになったことが届く
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), `"session.status"`) && strings.Contains(string(b), `"stay":true`) {
			break
		}
	}
	pass(61 * time.Minute) // 権限を確かめ直しても、キャプチャは戻らない
	if st, s := state(wall); st != 200 || !strings.Contains(s, `"capture":false`) {
		t.Error("切れたか、権限が戻った", st, s)
	}
	if st, _ := state(desk); st != 401 {
		t.Error("手元の画面まで、切れなくなった", st)
	}
	pass(48 * time.Hour)
	if st, _ := post("/api/session/touch", "{}", wall); st != 204 {
		t.Error(st)
	}
	for path, body := range map[string]string{"/api/captures": `{"vmid":104,"nic":"net0","seconds":1}`, "/api/captures/stop": "", "/api/blocks": `{"net":"8.8.8.0/24","vmid":104}`, "/api/blocks/clear": "", "/api/dns-names": `{"enabled":true}`, "/api/connections": "{}", "/api/connections/remove": `{"id":"x"}`} {
		if st, s := post(path, body, wall); st != 403 || !strings.Contains(s, "log in again") {
			t.Error("出しっぱなしの画面から操作できた", path, st, s)
		}
	}
	if st, _, _ := g.do("GET", "/api/audit", "", wall); st != 403 {
		t.Error("操作の記録が見える", st)
	}
	// 手元では、いままでどおり
	desk = g.enter("cap@pve", "")
	if _, s := state(desk); !strings.Contains(s, `"capture":true`) || strings.Contains(s, `"stay":true`) {
		t.Error(s)
	}
	// ログアウトすれば終わり、ログインし直せば元どおり
	if st, _ := post("/api/logout", "", wall); st != 204 {
		t.Error(st)
	}
	if st, _ := state(wall); st != 401 {
		t.Error("ログアウトできない", st)
	}
	// PVE で無効にすれば、いままでどおり切れる
	wall = g.enter("view@pve", "")
	post("/api/session/stay", "{}", wall)
	pass(11 * time.Hour) // 画面を閉じていても、しばらくは残る（つなぎ直せるように）
	if st, _ := state(wall); st != 200 {
		t.Error("早すぎる", st)
	}
	ws = g.tab(ctx, wall)
	pass(24 * time.Hour)
	if st, _ := state(wall); st != 200 {
		t.Error("開いているのに、切れた", st)
	}
	_ = ws.CloseNow()
	for range 200 { // 閉じたことに気づくまで
		g.h.mu.Lock()
		n := len(g.h.browsers)
		g.h.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	pass(13 * time.Hour)
	if st, _ := state(wall); st != 401 {
		t.Error("閉じた画面の分が、残り続けている", st)
	}
	wall = g.enter("view@pve", "")
	post("/api/session/stay", "{}", wall)
	g.tab(ctx, wall)
	pass(13 * time.Hour)
	g.pve.mu.Lock()
	g.pve.off["view@pve"] = true
	g.pve.mu.Unlock()
	pass(time.Minute)
	if st, _ := state(wall); st != 401 {
		t.Error("無効にしても、切れない", st)
	}
}
