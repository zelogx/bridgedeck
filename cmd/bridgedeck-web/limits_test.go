// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/coder/websocket"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/capture"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// 守りのための上限・期限・取り消しを、1 つずつ確かめる

// capture の側が、大きすぎる・知らない・壊れたものを送ってきても、エラーで終わり、次を始められる
func TestCaptureLimits(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	end := []byte(`{"reason":"time"}`)
	say := map[string]func(net.Conn){
		"大きすぎる": func(c net.Conn) {
			b := make([]byte, 200<<10)
			for range capture.MaxBytes/len(b) + 1 {
				if capture.WriteFrame(c, capture.FrameData, b) != nil {
					return
				}
			}
			_ = capture.WriteFrame(c, capture.FrameEnd, end)
		},
		"知らない種類":  func(c net.Conn) { _ = capture.WriteFrame(c, 'Z', end) },
		"壊れた途中経過": func(c net.Conn) { _ = capture.WriteFrame(c, capture.FrameProgress, []byte("{")) },
		"壊れた終わり":  func(c net.Conn) { _ = capture.WriteFrame(c, capture.FrameEnd, []byte("{")) },
		"途中で切れる":  func(net.Conn) {},
		"枠が大きすぎる": func(c net.Conn) { _, _ = c.Write([]byte{'D', 0xff, 0xff, 0xff, 0xff}) },
	}
	next := make(chan func(net.Conn), 1)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = bufio.NewReader(c).ReadString('\n')
			(<-next)(c)
			_ = c.Close()
		}
	}()
	done := make(chan schema.Capture, 99)
	c, err := newCaptures(ln.Addr().String(), filepath.Join(dir, "x"), func(b []byte) {
		var e struct{ Data schema.CaptureStatus }
		_ = json.Unmarshal(b, &e)
		if len(e.Data.Captures) > 0 && e.Data.Captures[0].State != "running" {
			done <- e.Data.Captures[0]
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	one := func(f func(net.Conn)) schema.Capture {
		next <- f
		if err := c.start(capture.Request{VMID: 1, NIC: "net0", Seconds: 1, By: "a@pve"}); err != nil {
			t.Fatal(err)
		}
		return <-done
	}
	for name, f := range say {
		x := one(f)
		if x.State != "error" {
			t.Errorf("%s: %+v", name, x)
		}
		if st, err := os.Stat(c.path(x.ID)); err == nil && st.Size() > capture.MaxBytes {
			t.Error(name, "上限より大きいファイルができた", st.Size())
		}
		if c.owner() != "" {
			t.Error(name, "終わったのに、始めた人が残っている")
		}
	}
	// 中身が pcap でなくても、取ったものは残り、統計だけがない
	junk := one(func(c net.Conn) {
		_ = capture.WriteFrame(c, capture.FrameData, []byte("not a pcap"))
		_ = capture.WriteFrame(c, capture.FrameEnd, end)
	})
	if junk.State != "done" || c.stats[junk.ID] != nil {
		t.Errorf("%+v", junk)
	}
	// 10 個を超えたら、古いものからファイルごと消す
	first := junk.ID
	for range keepFiles {
		one(func(c net.Conn) {
			_ = capture.WriteFrame(c, capture.FrameData, []byte(pcapData))
			_ = capture.WriteFrame(c, capture.FrameEnd, end)
		})
	}
	l, _ := filepath.Glob(filepath.Join(dir, "x", "*.pcap"))
	if _, err := os.Stat(c.path(first)); !os.IsNotExist(err) || len(c.files) != keepFiles || len(l) != keepFiles || len(c.stats) != keepFiles {
		t.Error("古いものが残っている", err, len(c.files), len(l), len(c.stats))
	}
	// 起動し直したら、前の分は消す
	if _, err := newCaptures("x", filepath.Join(dir, "x"), nil); err != nil {
		t.Fatal(err)
	}
	if l, _ := filepath.Glob(filepath.Join(dir, "x", "*.pcap")); len(l) != 0 {
		t.Error("前の分が残っている", l)
	}
}

// 24 時間たったものだけを消す。動いているものは消さない
func TestCaptureExpires(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		done := make(chan time.Duration, 1)
		c := &captures{dir: dir, stats: map[string][]byte{}}
		c.notify = func([]byte) { done <- time.Since(start); runtime.Goexit() } // 1 回消したら、見張りを終える
		c.files = []schema.Capture{{ID: "run", State: "running"}, {ID: "new", State: "done", Ended: start.Add(time.Hour).Unix()}, {ID: "old", State: "done", Ended: start.Unix()}}
		for _, x := range []string{"run", "new", "old"} {
			_ = os.WriteFile(c.path(x), nil, 0o600)
		}
		go c.expire()
		gone := <-done
		c.mu.Lock()
		defer c.mu.Unlock()
		if gone < keepTime || gone > keepTime+11*time.Minute {
			t.Error("消した時刻", gone)
		}
		if _, err := os.Stat(c.path("old")); !os.IsNotExist(err) || len(c.files) != 2 || c.files[0].ID != "run" || c.files[1].ID != "new" {
			t.Error(err, c.files)
		}
	})
}

// ログイン中の人の IP が入る範囲は、止められない
func TestCannotBlockOurselves(t *testing.T) {
	g := newRig(t)
	do := func(from, path, body, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", g.srv.URL+path, strings.NewReader(body))
		r.RemoteAddr = from
		r.Header.Set("Origin", g.srv.URL)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Cookie", cookie)
		w := httptest.NewRecorder()
		newHandler(g.h).ServeHTTP(w, r)
		return w
	}
	w := do("198.51.100.7:1", "/api/login", `{"username":"blk","realm":"pve","password":"good"}`, "")
	if w.Code != 200 {
		t.Fatal(w.Code, w.Body)
	}
	c := w.Result().Cookies()[0]
	for net, want := range map[string]string{"198.51.100.7/32": "someone who is logged in", "198.51.100.0/24": "someone who is logged in", "203.0.113.0/24": "your own public IP", "192.168.1.0/24": "not the LAN"} {
		w := do("198.51.100.7:1", "/api/blocks", fmt.Sprintf(`{"net":%q,"vmid":104,"seconds":60}`, net), c.Name+"="+c.Value)
		if w.Code != 400 || !strings.Contains(w.Body.String(), want) {
			t.Error(net, w.Code, w.Body)
		}
	}
	select {
	case s := <-g.asked:
		t.Error("止める側に届いた", s)
	default:
	}
	if w := do("198.51.100.7:1", "/api/blocks", `{"net":"192.0.2.0/24","vmid":104,"seconds":60}`, c.Name+"="+c.Value); w.Code >= 300 {
		t.Error("関係のない範囲まで断った", w.Code, w.Body)
	}
}

// 開けるタブの数には上限がある。閉じれば、また開ける
func TestTooManyTabs(t *testing.T) {
	g := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := g.enter("view@pve", "")
	var l []*websocket.Conn
	for range maxBrowsers {
		x := g.tab(ctx, c)
		if _, _, err := x.Read(ctx); err != nil {
			t.Fatal(err)
		}
		l = append(l, x)
	}
	if s := ended(ctx, g.tab(ctx, c)); s != websocket.StatusTryAgainLater {
		t.Error("上限を超えて開けた", s)
	}
	_ = l[0].CloseNow()
	for range 100 { // 閉じたことに気づくまで
		x := g.tab(ctx, c)
		_, _, err := x.Read(ctx)
		_ = x.CloseNow()
		if err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("閉じても、開けない")
}

// 受け取らない相手は、切る。ほかの人には届く
func TestSlowBrowser(t *testing.T) {
	g := newRig(t)
	g.h.setStatus(true)
	slow, _ := g.h.join(auth.Local("slow"))
	good, _ := g.h.join(auth.Local("good"))
	for range 50 {
		g.h.mu.Lock()
		g.h.send([]byte("x"))
		g.h.mu.Unlock()
		for len(good) > 0 {
			<-good
		}
	}
	for range slow { // 閉じられていれば、たまった分の後で終わる
	}
	g.h.mu.Lock()
	defer g.h.mu.Unlock()
	if _, ok := g.h.browsers[good]; !ok || len(g.h.browsers) != 1 {
		t.Error("残った人", len(g.h.browsers), ok)
	}
}

// AI の接続は 1 人 5 個まで。同時の要求が多すぎれば待たせず断り、空けばまた答える
func TestConnectionLimits(t *testing.T) {
	g := newRig(t)
	c := g.enter("view@pve", "")
	for i := range 6 {
		st, _, _ := g.do("POST", "/api/connections", "{}", c)
		if want := map[bool]int{true: 200, false: 409}[i < 5]; st != want {
			t.Error(i+1, "個目", st)
		}
	}
	if st, _, _ := g.do("POST", "/api/connections", "{}", g.enter("cap@pve", "")); st != 200 {
		t.Error("ほかの人まで作れない", st)
	}
	_, token, err := g.h.conns.Create("root (test)")
	if err != nil {
		t.Fatal(err)
	}
	ask := func(body string) int {
		r, _ := http.NewRequest("POST", g.srv.URL+"/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("Content-Type", "application/json")
		w, err := g.srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		_ = w.Body.Close()
		return w.StatusCode
	}
	const ping = `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for range cap(g.h.conns.busy) {
		g.h.conns.busy <- struct{}{}
	}
	if st := ask(ping); st != 429 {
		t.Error("混んでいるのに", st)
	}
	for range cap(g.h.conns.busy) {
		<-g.h.conns.busy
	}
	for body, want := range map[string]int{ping: 200, "{": 400, `"` + strings.Repeat("a", 65<<10) + `"`: 400} {
		if st := ask(body); st != want && !(want == 400 && st == 413) {
			t.Error(len(body), st, want)
		}
	}
}

// 診断と一緒に渡す FW の設定は、つながらなかった接続に関係するゲストの分だけ
func TestOnlyInvolvedGuests(t *testing.T) {
	f := &schema.Firewall{Enable: true, Guests: []schema.GuestFirewall{{VMID: 1}, {VMID: 2}, {VMID: 3}, {VMID: 4}}}
	x := involved(f, []schema.Problem{{From: 1, To: 3}})
	if len(x.Guests) != 2 || x.Guests[0].VMID != 1 || x.Guests[1].VMID != 3 || len(f.Guests) != 4 {
		t.Error(x.Guests, f.Guests)
	}
	if involved(nil, nil) != nil || brief(nil) != nil || len(brief(f).Guests) != 4 {
		t.Error("そのまま渡すべきもの")
	}
	f.Enable = false
	if len(brief(f).Guests) != 0 || len(f.Guests) != 4 {
		t.Error("無効なのに、ゲストの設定が残っている")
	}
}
