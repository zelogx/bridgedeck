// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/capture"
	"github.com/zelogx/bridgedeck/internal/diagnose"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
)

func TestHostAndCSP(t *testing.T) {
	h := newHandler(&hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })})
	for host, want := range map[string]int{
		"127.0.0.1:8787": 200, "localhost:9000": 200, "[::1]:8787": 200,
		"evil.example:8787": 403, "192.168.0.1:8787": 403, "": 403,
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = host
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%q: %d want %d", host, w.Code, want)
		}
		if want == 200 && !strings.Contains(w.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%q: CSP がない", host)
		}
	}
}

func TestWebSocket(t *testing.T) {
	hb := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	hb.setStatus(true)
	hb.line([]byte(`{"schema":"v1","type":"nics.snapshot"}`))
	srv := httptest.NewServer(newHandler(hb))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	bad := &websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"https://evil.example"}}}
	if _, _, err := websocket.Dial(ctx, srv.URL+"/ws", bad); err == nil {
		t.Error("別の Origin からつながった")
	}
	c, _, err := websocket.Dial(ctx, srv.URL+"/ws", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	read := func(want string) {
		t.Helper()
		if _, b, err := c.Read(ctx); err != nil || !strings.Contains(string(b), want) {
			t.Errorf("%s %v want %s", b, err, want)
		}
	}
	read(`"session.status"`)
	read(`"hub.status"`)
	read(`"nics.snapshot"`)
	read(`"inbound.snapshot"`)
	read(`"listening.snapshot"`)
	read(`"capture.status"`)
	read(`"block.status"`)
	read(`"ai.calls"`)
	read(`"events.snapshot"`)
	hb.line([]byte(`{"schema":"v1","type":"unknown"}`)) // 渡さない
	hb.line([]byte(`{"schema":"v1","type":"flows.delta"}`))
	read(`"flows.delta"`)

	// ゲストが自分の IP から SYN-ACK を返すと、待ち受けポートとしてすぐに伝わる。同じポートの 2 回目は、すぐには伝えない
	hb.line([]byte(`{"schema":"v1","type":"neighbors.learned","data":{"neighbors":[{"vmid":100,"nic":"net0","ip":"192.168.1.5"}]}}`))
	read(`"neighbors.learned"`)
	synack := []byte(`{"schema":"v1","type":"flows.delta","data":{"flows":[{"vmid":100,"nic":"net0","dir":"out","proto":6,"src":"192.168.1.5","dst":"192.168.1.9","sport":8123,"dport":50000,"tcp_flags":{"synack":1}}]}}`)
	hb.line(synack)
	read(`"port":8123`)
	read(`"flows.delta"`)
	hb.line(synack)
	read(`"flows.delta"`)
}

func TestSetDNS(t *testing.T) {
	h := newHandler(&hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })})
	const ok, js = "http://127.0.0.1:8787", "application/json"
	for _, c := range []struct {
		origin, ctype, body string
		want                int
	}{
		{ok, js, `{"enabled":true}`, 503}, // 検査は通り、collector がいない
		{"", js, `{"enabled":true}`, 403},
		{"https://evil.example", js, `{"enabled":true}`, 403},
		{ok, "text/plain", `{"enabled":true}`, 403},
		{ok, js, `{}`, 400},
		{ok, js, `{"enabled":true,"x":1}`, 400},
	} {
		r := httptest.NewRequest("POST", "/api/dns-names", strings.NewReader(c.body))
		r.Host = "127.0.0.1:8787"
		r.Header.Set("Origin", c.origin)
		r.Header.Set("Content-Type", c.ctype)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%+v: %d", c, w.Code)
		}
	}
}

func TestDNSNamesForgotten(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	learned := []byte(`{"schema":"v1","type":"names.learned","data":{"names":[{"ip":"1.1.1.1","name":"a.example","source":"dns"}]}}`)
	h.line(learned)
	if len(h.dnsNames) != 0 {
		t.Error("オフなのに覚えた")
	}
	h.line([]byte(`{"schema":"v1","type":"dns_names.status","data":{"enabled":true}}`))
	h.line(learned)
	if len(h.dnsNames) != 1 {
		t.Error("覚えていない")
	}
	h.line([]byte(`{"schema":"v1","type":"dns_names.status","data":{"enabled":false}}`))
	if len(h.dnsNames) != 0 {
		t.Error("オフにしても残っている")
	}
}

// 画面を開いていない間に来た接続も、後から開いた画面に出る
func TestCountsWhileClosed(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"flows.delta","data":{"flows":[{"vmid":1,"dir":"in","proto":6,"src":"8.8.8.8","dst":"10.0.0.1","dport":22,"tcp_flags":{"syn":4}}]}}`))
	ch, _ := h.join(local)
	for len(ch) > 0 {
		if b := string(<-ch); strings.Contains(b, "inbound.snapshot") {
			if !strings.Contains(b, `"syn":4`) {
				t.Error(b)
			}
			return
		}
	}
	t.Error("届かない")
}

// パケットのない pcap
const pcapData = "\xd4\xc3\xb2\xa1\x02\x00\x04\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x00\x00\x01\x00\x00\x00"

// 実行する側の代わりをして、始めてから受け取り、消すまでを通す
func TestCapture(t *testing.T) {
	dir := t.TempDir()
	ln, err := net.Listen("unix", filepath.Join(dir, "c.sock"))
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan bool, 1)
	go func() {
		c, _ := ln.Accept()
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		_ = capture.WriteFrame(c, capture.FrameData, []byte(pcapData))
		_ = capture.WriteFrame(c, capture.FrameProgress, []byte(`{"packets":3,"bytes":9}`))
		_, _ = r.ReadString('\n') // 止める合図を待つ
		stopped <- true
		_ = capture.WriteFrame(c, capture.FrameEnd, []byte(`{"reason":"stopped","dropped":2}`))
	}()
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	done := make(chan schema.Capture, 9)
	h.captures, err = newCaptures(ln.Addr().String(), filepath.Join(dir, "x"), func(b []byte) {
		var e struct{ Data schema.CaptureStatus }
		_ = json.Unmarshal(b, &e)
		if len(e.Data.Captures) > 0 && e.Data.Captures[0].State != "running" {
			done <- e.Data.Captures[0]
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := newHandler(h)
	call := func(method, path, origin, body string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Host = "127.0.0.1:8787"
		r.Header.Set("Origin", origin)
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		srv.ServeHTTP(w, r)
		return w
	}
	const ok, good = "http://127.0.0.1:8787", `{"vmid":1,"nic":"net0","peer":"8.8.8.8","proto":6,"port":22}`
	for body, want := range map[string]int{good: 403, `{"vmid":1,"nic":"net0","peer":"x or y"}`: 400, `{"vmid":1,"nic":"net0","device":"eth0"}`: 400} {
		origin := ok
		if want == 403 {
			origin = "https://evil.example"
		}
		if w := call("POST", "/api/captures", origin, body); w.Code != want {
			t.Errorf("%s: %d", body, w.Code)
		}
	}
	if w := call("POST", "/api/captures", ok, good); w.Code != 202 {
		t.Fatal(w.Code, w.Body)
	}
	if w := call("POST", "/api/captures", ok, good); w.Code != 409 {
		t.Error("同時に 2 つ始められた", w.Code)
	}
	call("POST", "/api/captures/stop", ok, "")
	<-stopped
	c := <-done
	if c.State != "done" || c.Packets != 3 || c.Reason != "stopped" || c.Dropped != 2 {
		t.Errorf("%+v", c)
	}
	w := call("GET", "/api/captures/"+c.ID+".pcap", "", "")
	if w.Code != 200 || w.Body.String() != pcapData || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") {
		t.Error(w.Code, w.Body, w.Header())
	}
	if w := call("GET", "/api/captures/"+c.ID+"/stats", "", ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"pkts":0`) {
		t.Error(w.Code, w.Body)
	}
	for _, p := range []string{"zzz/stats", "zzz.pcap", c.ID, "..%2f..%2fetc%2fpasswd"} {
		if w := call("GET", "/api/captures/"+p, "", ""); w.Code != 404 {
			t.Error(p, w.Code)
		}
	}
	call("POST", "/api/captures/delete", ok, `{"id":"`+c.ID+`"}`)
	if w := call("GET", "/api/captures/"+c.ID+"/stats", "", ""); w.Code != 404 {
		t.Error("統計が残っている")
	}
	if l, _ := os.ReadDir(filepath.Join(dir, "x")); len(l) != 0 {
		t.Error("消えていない")
	}
}

// 出口の IP が変わったら、起動し直さなくても反映される
func TestPublicFollows(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setPublic([]schema.Exit{{Public: "203.0.113.5", Source: "host"}, {Bridge: "vmbr1", Public: "203.0.113.9", Source: "file"}})
	h.setPublic([]schema.Exit{{Public: "203.0.113.5", Source: "host"}, {Bridge: "vmbr1", Public: "198.51.100.9", Source: "file"}})
	if len(h.mine) != 2 || h.mine[1] != "198.51.100.9" || !strings.Contains(string(h.publics), "198.51.100.9") {
		t.Error(h.mine)
	}
}

func TestGuardExplainsWhyIPIsRefused(t *testing.T) {
	g := guard([]string{"bridgedeck-x.internal"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	get := func(host string) (int, string) {
		r, w := httptest.NewRequest("GET", "/", nil), httptest.NewRecorder()
		r.Host = host
		g.ServeHTTP(w, r)
		return w.Code, w.Body.String()
	}
	if c, b := get("192.0.2.1:8787"); c != 403 || !strings.Contains(b, "Cookie") || !strings.Contains(b, "https://bridgedeck-x.internal:8787/") {
		t.Error(c, b)
	}
	if c, b := get("evil.example:8787"); c != 403 || strings.Contains(b, "internal") { // ほかの名前には、正しい名前を教えない
		t.Error(c, b)
	}
	for _, h := range []string{"bridgedeck-x.internal:8787", "localhost:8787", "127.0.0.1:8787"} {
		if c, _ := get(h); c != 204 {
			t.Error(h, c)
		}
	}
}

// ログインなしのソケットからは、診断だけが見える
func TestLocalSocket(t *testing.T) {
	hb := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	hb.setStatus(true)
	h := hb.localHandler()
	get := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	if w := get("GET", "/diagnose"); w.Code != 200 || !strings.Contains(w.Body.String(), `"collector":true`) {
		t.Error(w.Code, w.Body)
	}
	if w := get("GET", "/diagnose?text=en"); !strings.Contains(w.Body.String(), "No failed TCP connections") {
		t.Error(w.Body)
	}
	hb.setStatus(false)
	if w := get("GET", "/diagnose?text=en"); !strings.Contains(w.Body.String(), "not running") {
		t.Error(w.Body)
	}
	for _, p := range []string{"/ws", "/api/captures", "/api/inbound?sort=count", "/api/dns-names", "/"} {
		if w := get("GET", p); w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if w := get("POST", "/diagnose"); w.Code != 405 {
		t.Error("POST", w.Code)
	}
}
