// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// do は、1 つのブラウザからの要求。cookie は、そのブラウザの全タブで共通。
func (g *rig) do(method, path, body, cookie string) (int, string, string) {
	r, _ := http.NewRequest(method, g.srv.URL+path, strings.NewReader(body))
	r.Header.Set("Origin", g.srv.URL)
	r.Header.Set("Content-Type", "application/json")
	if cookie != "" {
		r.Header.Set("Cookie", cookie)
	}
	w, err := g.srv.Client().Do(r)
	if err != nil {
		g.t.Error(err)
		return 0, "", ""
	}
	defer w.Body.Close()
	b, _ := io.ReadAll(w.Body)
	for _, c := range w.Cookies() {
		cookie = c.Name + "=" + c.Value
	}
	return w.StatusCode, string(b), cookie
}

func (g *rig) enter(user, cookie string) string {
	n, r, _ := strings.Cut(user, "@")
	st, b, c := g.do("POST", "/api/login", fmt.Sprintf(`{"username":%q,"realm":%q,"password":"good"}`, n, r), cookie)
	if st != 200 || c == cookie {
		g.t.Error(user, st, b)
	}
	return c
}

func (g *rig) tab(ctx context.Context, cookie string) *websocket.Conn {
	c, _, err := websocket.Dial(ctx, g.srv.URL+"/ws", &websocket.DialOptions{HTTPClient: g.srv.Client(), HTTPHeader: http.Header{"Cookie": {cookie}, "Origin": {g.srv.URL}}})
	if err != nil {
		g.t.Fatal(err)
	}
	c.SetReadLimit(1 << 20)
	return c
}

func ended(ctx context.Context, c *websocket.Conn) websocket.StatusCode {
	for {
		if _, _, err := c.Read(ctx); err != nil {
			return websocket.CloseStatus(err)
		}
	}
}

// 同じブラウザの別のタブで、ほかの人がログインしたら、前の人のタブは終わる
func TestTabs(t *testing.T) {
	g := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	first := g.enter("cap@pve", "")
	other := g.enter("cap@pve", "") // 別のブラウザの、同じ人
	a, b, o := g.tab(ctx, first), g.tab(ctx, first), g.tab(ctx, other)
	second := g.enter("view@pve", first)
	if x, y := ended(ctx, a), ended(ctx, b); x != 4001 || y != 4001 {
		t.Error("前の人のタブが、動き続けている", x, y)
	}
	if st, _, _ := g.do("GET", "/api/session", "", first); st != 401 {
		t.Error("前の人の Cookie が、まだ使える", st)
	}
	if st, s, _ := g.do("GET", "/api/session", "", second); st != 200 || !strings.Contains(s, `"user":"view@pve"`) || strings.Contains(s, `"capture":true`) {
		t.Error(st, s)
	}
	if st, _, _ := g.do("POST", "/api/captures", `{"vmid":104,"nic":"net0","seconds":1}`, second); st != 403 {
		t.Error("前の人の権限が残っている", st)
	}
	if st, _, _ := g.do("GET", "/api/session", "", other); st != 200 {
		t.Error("別のブラウザまで、ログアウトした", st)
	}
	short, stop := context.WithTimeout(ctx, 300*time.Millisecond)
	defer stop()
	if x := ended(short, o); x == 4001 {
		t.Error("別のブラウザのタブまで、終わった")
	}
	// ログインに失敗したときは、前の人のまま
	if st, _, _ := g.do("POST", "/api/login", `{"username":"cap","realm":"pve","password":"bad"}`, second); st != 401 {
		t.Error(st)
	}
	if st, _, _ := g.do("GET", "/api/session", "", second); st != 200 {
		t.Error("失敗しただけで、ログアウトした", st)
	}
	// どれかのタブでログアウトすると、全部のタブが終わる
	c, d := g.tab(ctx, second), g.tab(ctx, second)
	g.do("POST", "/api/logout", "", second)
	if x, y := ended(ctx, c), ended(ctx, d); x != 4001 || y != 4001 {
		t.Error("ログアウトした後も、タブが動いている", x, y)
	}
}

// 権限の違う人が、同じブラウザと別のブラウザのタブから、一斉に操作する。-race で流す
func TestTabsAtOnce(t *testing.T) {
	g := newRig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	users := []string{"cap@pve", "blk@pve", "view@pve"}
	shared := g.enter("view@pve", "")
	var wg sync.WaitGroup
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for n := range 8 {
				u, c := users[(i+n)%3], ""
				if n%2 == 0 {
					c = shared // みんなが同じ Cookie を持ったまま、別の人としてログインし直す
				}
				c = g.enter(u, c)
				ws := g.tab(ctx, c)
				st, s, _ := g.do("GET", "/api/session", "", c)
				if st != 200 || !strings.Contains(s, `"user":"`+u+`"`) {
					t.Errorf("%s なのに %d %s", u, st, s)
				}
				st, _, _ = g.do("POST", "/api/blocks", `{"net":"8.8.4.0/24","vmid":104}`, c)
				if (st == 403) == (u == "blk@pve") {
					t.Errorf("ブロック: %s が %d", u, st)
				}
				st, _, _ = g.do("POST", "/api/dns-names", `{"enabled":true}`, c)
				if (st == 403) == (u == "cap@pve") {
					t.Errorf("DNS の名前: %s が %d", u, st)
				}
				g.h.auth.Check(ctx) // 権限の確かめ直しも、同時に走る
				if n%3 == 0 {
					g.do("POST", "/api/logout", "", c)
					if x := ended(ctx, ws); x != 4001 {
						t.Error("ログアウトしたのに", x)
					}
				}
				_ = ws.CloseNow()
			}
		}()
	}
	wg.Wait()
}
