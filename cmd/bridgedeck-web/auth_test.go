// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/block"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
)

// PVE の代わり。groups と enable は途中で変えられる
type fakePVE struct {
	mu     sync.Mutex
	groups map[string]string
	off    map[string]bool
}

func (f *fakePVE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	reply := func(v any) { _ = json.NewEncoder(w).Encode(map[string]any{"data": v}) }
	path := strings.TrimPrefix(r.URL.Path, "/api2/json")
	if path != "/access/ticket" && r.Header.Get("Authorization") != "PVEAPIToken=t@pve!x=1" {
		w.WriteHeader(401)
		return
	}
	all := map[string]any{"/": map[string]int{"Sys.Audit": 1}, "/vms": map[string]int{"VM.Audit": 1}}
	switch {
	case path == "/access/ticket":
		u, p := r.PostFormValue("username"), r.PostFormValue("password")
		switch {
		case u == "tfa@pve" && r.PostFormValue("tfa-challenge") == "PVE:!tfa!x" && p == "totp:123456":
			reply(map[string]any{"username": u, "ticket": "PVE:secret-ticket"})
		case u == "tfa@pve" && p == "good":
			reply(map[string]any{"username": u, "ticket": "PVE:!tfa!x", "NeedTFA": 1})
		case p == "good":
			reply(map[string]any{"username": u, "ticket": "PVE:secret-ticket"})
		default:
			w.WriteHeader(401)
		}
	case path == "/access/permissions":
		switch r.URL.Query().Get("userid") {
		case "none@pve":
			reply(map[string]any{})
		case "part@pve":
			all["/vms/101"] = map[string]int{}
			reply(all)
		default:
			reply(all)
		}
	case strings.HasPrefix(path, "/access/users/"):
		u, _ := url.PathUnescape(strings.TrimPrefix(path, "/access/users/"))
		g := []string{}
		if f.groups[u] != "" {
			g = []string{f.groups[u]}
		}
		on := 1
		if f.off[u] {
			on = 0
		}
		reply(map[string]any{"enable": on, "expire": 0, "groups": g})
	case path == "/access/domains":
		reply([]map[string]string{{"realm": "pve"}})
	default:
		w.WriteHeader(404)
	}
}

type rig struct {
	t     *testing.T
	pve   *fakePVE
	h     *hub
	srv   *httptest.Server
	asked chan string // 止める側に届いた依頼
}

func newRig(t *testing.T) *rig {
	f := &fakePVE{groups: map[string]string{"cap@pve": "bridgedeck-capture", "blk@pve": "bridgedeck-block"}, off: map[string]bool{}}
	p := httptest.NewTLSServer(f)
	t.Cleanup(p.Close)
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.Certificate().Raw}), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "token"), []byte("t@pve!x=1\n"), 0o600)
	b, err := auth.NewPVE(p.URL, dir)
	if err != nil {
		t.Fatal(err)
	}
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), auth: auth.New(b)}
	h.auth.OnRole = h.roleChanged
	if h.captures, err = newCaptures(filepath.Join(dir, "none.sock"), filepath.Join(dir, "x"), func([]byte) {}); err != nil {
		t.Fatal(err)
	}
	h.captures.files = []schema.Capture{{ID: "secret-capture", State: "running"}}
	sock := filepath.Join(dir, "b.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	asked := make(chan string, 99)
	go func() {
		_ = http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				_, _ = w.Write([]byte(`[{"net":"8.8.8.0/24","by":"secret-name"}]`))
				return
			}
			b, _ := io.ReadAll(r.Body)
			asked <- r.URL.Path + " " + string(b)
			w.WriteHeader(204)
		}))
	}()
	t.Cleanup(func() { ln.Close() })
	h.blocks = &blocks{c: block.Dial(sock), guests: map[int]bool{104: true}}
	h.mine = []string{"203.0.113.5"}
	s := httptest.NewTLSServer(newHandler(h))
	t.Cleanup(s.Close)
	return &rig{t, f, h, s, asked}
}

func (g *rig) call(method, path, body, cookie string) (*http.Response, string) {
	r, _ := http.NewRequest(method, g.srv.URL+path, strings.NewReader(body))
	r.Header.Set("Origin", g.srv.URL)
	r.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w, err := g.srv.Client().Do(r)
	if err != nil {
		g.t.Fatal(err)
	}
	defer w.Body.Close()
	b := make([]byte, 65536)
	n, _ := w.Body.Read(b)
	return w, string(b[:n])
}

func (g *rig) login(user, pw, code string) (int, string, string) {
	name, realm, _ := strings.Cut(user, "@")
	b, _ := json.Marshal(map[string]string{"username": name, "realm": realm, "password": pw, "code": code})
	w, body := g.call("POST", "/api/login", string(b), "")
	c := ""
	for _, x := range w.Cookies() {
		c = x.Name + "=" + x.Value
		if !x.HttpOnly || !x.Secure || x.SameSite != http.SameSiteStrictMode || !strings.HasPrefix(x.Name, "__Host-") {
			g.t.Error("Cookie の属性", x)
		}
	}
	return w.StatusCode, body, c
}

// すべての入口を、ログインなし・見るだけ・キャプチャできる、の 3 通りで総当たりする
func TestEveryDoor(t *testing.T) {
	g := newRig(t)
	_, _, view := g.login("view@pve", "good", "")
	_, _, capt := g.login("cap@pve", "good", "")
	_, _, blk := g.login("blk@pve", "good", "")
	if view == "" || capt == "" || blk == "" {
		t.Fatal("ログインできない")
	}
	const deny, open = 403, 0 // open = 401・403 でなければよい
	for _, d := range []struct {
		method, path, body string
		view, cap, blk     int
	}{
		{"GET", "/api/session", "", open, open, open},
		{"GET", "/api/inbound?span=day&sort=count", "", open, open, open},
		{"POST", "/api/session/touch", "", open, open, open},
		{"GET", "/api/audit", "", deny, open, open},
		{"POST", "/api/dns-names", `{"enabled":true}`, deny, open, deny},
		{"POST", "/api/captures", `{"vmid":1,"nic":"net0"}`, deny, open, deny},
		{"POST", "/api/captures/stop", "", deny, open, deny},
		{"POST", "/api/captures/delete", `{"id":"x"}`, deny, open, deny},
		{"GET", "/api/captures/x/stats", "", deny, open, deny},
		{"GET", "/api/captures/x.pcap", "", deny, open, deny},
		{"GET", "/api/blocks/preview?net=8.8.8.0/24", "", deny, deny, open},
		{"POST", "/api/blocks", `{"net":"8.8.8.0/24","rst":true,"seconds":60}`, deny, deny, open},
		{"POST", "/api/blocks/delete", `{"net":"8.8.8.0/24"}`, deny, deny, open},
		{"POST", "/api/blocks/clear", "", deny, deny, open},
	} {
		for _, c := range []struct {
			who, cookie string
			want        int
		}{{"なし", "", 401}, {"でたらめ", "__Host-bridgedeck=" + strings.Repeat("A", 43), 401}, {"見るだけ", view, d.view}, {"キャプチャ", capt, d.cap}, {"ブロック", blk, d.blk}} {
			w, _ := g.call(d.method, d.path, d.body, c.cookie)
			if bad := w.StatusCode == 401 || w.StatusCode == 403; c.want == open && bad || c.want != open && w.StatusCode != c.want {
				t.Errorf("%s %s %s: %d want %d", c.who, d.method, d.path, w.StatusCode, c.want)
			}
		}
	}
	// 別のサイトからの要求は、ログイン中でも断る
	r, _ := http.NewRequest("POST", g.srv.URL+"/api/captures", strings.NewReader("{}"))
	r.Header.Set("Origin", "https://evil.example")
	r.Header.Set("Cookie", capt)
	if w, _ := g.srv.Client().Do(r); w.StatusCode != 403 {
		t.Error("別のサイト", w.StatusCode)
	}
}

func TestLogin(t *testing.T) {
	g := newRig(t)
	for _, c := range []struct {
		user, pw, code string
		want           int
		text           string
	}{
		{"view@pve", "bad", "", 401, "login failed"}, {"none@pve", "good", "", 403, "may not view all VMs"}, {"part@pve", "good", "", 403, "may not view all VMs"},
		{"tfa@pve", "good", "", 401, "need_code"}, {"tfa@pve", "good", "000000", 401, "login failed"}, {"tfa@pve", "good", "123456", 200, "tfa@pve"},
		{"x\naudit user=root@pve", "bad", "", 401, ""}, {"", "good", "", 400, ""},
	} {
		st, body, _ := g.login(c.user, c.pw, c.code)
		if st != c.want || !strings.Contains(body, c.text) || strings.Contains(body, "secret-ticket") {
			t.Errorf("%q: %d %s", c.user, st, body)
		}
	}
	for i := 0; i < 12; i++ {
		g.login("view@pve", "bad", "")
	}
	if st, _, _ := g.login("view@pve", "good", ""); st != 429 {
		t.Error("続けて失敗しても止まらない", st)
	}
}

func TestSocketAndRoles(t *testing.T) {
	g := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dial := func(cookie string) (*websocket.Conn, error) {
		c, _, err := websocket.Dial(ctx, g.srv.URL+"/ws", &websocket.DialOptions{HTTPClient: g.srv.Client(), HTTPHeader: http.Header{"Cookie": {cookie}, "Origin": {g.srv.URL}}})
		return c, err
	}
	if _, err := dial(""); err == nil {
		t.Fatal("ログインなしでつながった")
	}
	_, _, view := g.login("view@pve", "good", "")
	_, _, capt := g.login("cap@pve", "good", "")
	until := func(c *websocket.Conn, typ string) string {
		for {
			_, b, err := c.Read(ctx)
			if err != nil {
				t.Fatal(typ, err)
			}
			if strings.Contains(string(b), `"type":"`+typ+`"`) {
				return string(b)
			}
		}
	}
	v, err := dial(view)
	if err != nil {
		t.Fatal(err)
	}
	if s := until(v, "capture.status"); strings.Contains(s, "secret-capture") || !strings.Contains(s, `"enabled":false`) {
		t.Error("見るだけの人に届いた", s)
	}
	c, err := dial(capt)
	if err != nil {
		t.Fatal(err)
	}
	if s := until(c, "capture.status"); !strings.Contains(s, "secret-capture") {
		t.Error(s)
	}
	// グループから外れると、つないだまま見るだけになる
	g.pve.mu.Lock()
	delete(g.pve.groups, "cap@pve")
	g.pve.mu.Unlock()
	g.h.auth.Check(ctx)
	if s := until(c, "session.status"); !strings.Contains(s, `"capture":false`) {
		t.Error(s)
	}
	if s := until(c, "capture.status"); strings.Contains(s, "secret-capture") {
		t.Error("外れた後も届いた", s)
	}
	if w, _ := g.call("POST", "/api/captures/stop", "", capt); w.StatusCode != 403 {
		t.Error("外れた後も操作できた", w.StatusCode)
	}
	// 無効にされると切れる
	g.pve.mu.Lock()
	g.pve.off["view@pve"] = true
	g.pve.mu.Unlock()
	g.h.auth.Check(ctx)
	for err == nil {
		_, _, err = v.Read(ctx)
	}
	if websocket.CloseStatus(err) != 4001 {
		t.Error("切れない", err)
	}
	if w, _ := g.call("GET", "/api/session", "", view); w.StatusCode != 401 {
		t.Error("無効の後も見られた", w.StatusCode)
	}
	// ログアウト
	if w, _ := g.call("POST", "/api/logout", "", capt); w.StatusCode != 204 {
		t.Error(w.StatusCode)
	}
	if w, _ := g.call("GET", "/api/session", "", capt); w.StatusCode != 401 {
		t.Error("ログアウトの後も使えた")
	}
}

func TestBlocks(t *testing.T) {
	g := newRig(t)
	_, _, blk := g.login("blk@pve", "good", "")
	for body, want := range map[string]int{
		`{"net":"1.2.3.4/24","rst":true,"seconds":60}`: 202, `{"net":"1.2.3.4/32","vmid":104}`: 202, `{"net":"1.2.3.4/32","vmid":101}`: 400,
		`{"net":"203.0.113.0/24"}`: 400, `{"net":"127.0.0.1/32"}`: 400, `{"net":"192.168.1.0/24"}`: 400, `{"net":"8.0.0.0/8"}`: 400,
		`{"net":"8.8.8.8/32","seconds":-1}`: 400, `{"net":"8.8.8.8/32","by":"root@pam"}`: 400, `{"net":"8.8.8.8/32; ls"}`: 400,
	} {
		if w, b := g.call("POST", "/api/blocks", body, blk); w.StatusCode != want {
			t.Errorf("%s: %d %s", body, w.StatusCode, b)
		}
	}
	for range 2 {
		if s := <-g.asked; !strings.Contains(s, `"by":"blk@pve"`) || !strings.HasPrefix(s, "/add ") {
			t.Error(s)
		}
	}
	if len(g.asked) != 0 {
		t.Error("断ったものが届いた")
	}
	// 始めた人の名前は、ブロックできる人にだけ見せる
	g.h.refreshBlocks()
	for user, want := range map[string]bool{"view@pve": false, "blk@pve": true} {
		_, _, c := g.login(user, "good", "")
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", c)
		if s := string(g.h.blockStatus(g.h.auth.Find(r))); strings.Contains(s, "secret-name") != want || !strings.Contains(s, "8.8.8.0/24") {
			t.Error(user, s)
		}
	}
}
