// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/connect"
	"github.com/zelogx/bridgedeck/internal/diagnose"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
)

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// 合言葉が見えるのは、作ったときに渡すファイルの中だけ。記録・一覧・保存したファイル・エラーには出ない
func TestTokenStaysSecret(t *testing.T) {
	g := newRig(t)
	g.h.setStatus(true)
	var logs safeBuffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	_, _, cookie := g.login("cap@pve", "good", "")
	r, _ := http.NewRequest("POST", g.srv.URL+"/api/connections", strings.NewReader("{}"))
	r.Header.Set("Origin", g.srv.URL)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Cookie", cookie)
	w, err := g.srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(w.Body)
	z, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	f, _ := z.Open("server/connection.json")
	var v struct{ Token string }
	if json.NewDecoder(f).Decode(&v) != nil || len(v.Token) < 50 {
		t.Fatal("合言葉が読めない")
	}
	secret := v.Token[strings.LastIndex(v.Token[:20], "_")+1:]
	var seen strings.Builder
	ask := func(tok, body string) {
		r, _ := http.NewRequest("POST", g.srv.URL+"/mcp", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+tok)
		w, err := g.srv.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(w.Body)
		seen.Write(b)
		_ = w.Header.Write(&seen)
	}
	for _, body := range []string{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"diagnose"}}`, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"explain"}}`, "[", ""} {
		ask(v.Token, body)
	}
	ask(v.Token+"x", "{}")
	ask(v.Token[:len(v.Token)-1], "{}")
	_, l := g.call("GET", "/api/connections", "", cookie)
	seen.WriteString(l)
	seen.Write(g.h.aiCalls(auth.Local("x")))
	var c []struct{ ID string }
	_ = json.Unmarshal([]byte(l), &c)
	if len(c) != 1 {
		t.Fatal(l)
	}
	g.call("POST", "/api/connections/remove", `{"id":"`+c[0].ID+`"}`, cookie)
	ask(v.Token, "{}")
	if !strings.Contains(logs.String(), "AI connection created") || !strings.Contains(logs.String(), "AI connection removed") {
		t.Error("作ったことと取り消したことが、記録にない")
	}
	if strings.Contains(seen.String(), secret[:20]) {
		t.Error("答えに合言葉が出ている")
	}
	if strings.Contains(logs.String(), secret[:20]) {
		t.Error("記録に合言葉が出ている")
	}
	_, tok, err := g.h.conns.Create("view@pve") // 残したまま、保存したファイルを見る
	if err != nil {
		t.Fatal(err)
	}
	found := false
	dir := os.DirFS(filepath.Dir(g.h.conns.guide))
	_ = fs.WalkDir(dir, ".", func(p string, d fs.DirEntry, _ error) error {
		if !d.Type().IsRegular() {
			return nil
		}
		b, _ := fs.ReadFile(dir, p)
		found = found || bytes.Contains(b, []byte("view@pve"))
		if bytes.Contains(b, []byte(tok[20:])) {
			t.Error("ファイルに合言葉がある", p)
		}
		if i, err := d.Info(); err != nil || filepath.Base(p) == "connections.json" && i.Mode().Perm() != 0o600 {
			t.Error("ファイルの許可", p)
		}
		return nil
	})
	if !found {
		t.Error("保存したファイルが見つからない")
	}
	_ = g.h.dropConnections(func(connect.Conn) bool { return true }, func(connect.Conn) {})
}

// AI への答えに入る「文字」の項目を、全部ここに書いておく。VM の名前、DNS の名前、FW のコメントのように、
// 他人が自由に書ける文は、AI への指示になりうるので入れない。項目を足すと、この試験が止まるので、だれが書ける文かを確かめてから足す
func TestAIAnswersHaveNoFreeText(t *testing.T) {
	want, err := os.ReadFile("testdata/ai-strings.txt")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	var walk func(p string, x reflect.Type, seen []reflect.Type)
	walk = func(p string, x reflect.Type, seen []reflect.Type) {
		switch x.Kind() {
		case reflect.Pointer:
			walk(p, x.Elem(), seen)
		case reflect.Slice, reflect.Array:
			walk(p+"[]", x.Elem(), seen)
		case reflect.Map:
			walk(p+"{key}", x.Key(), seen)
			walk(p+"{}", x.Elem(), seen)
		case reflect.String, reflect.Interface:
			got = append(got, p)
		case reflect.Struct:
			if slices.Contains(seen, x) {
				return
			}
			for i := range x.NumField() {
				f := x.Field(i)
				n, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if n == "-" || !f.IsExported() {
					continue
				}
				if n == "" {
					n = f.Name
				}
				walk(p+"."+n, f.Type, append(slices.Clone(seen), x))
			}
		}
	}
	for n, v := range map[string]any{"diagnose": schema.Diagnosis{}, "network": schema.Network{}, "firewall": schema.FirewallPath{}} {
		walk(n, reflect.TypeOf(v), nil)
	}
	slices.Sort(got)
	if s := strings.Join(got, "\n") + "\n"; s != string(want) {
		_ = os.WriteFile(filepath.Join(os.TempDir(), "ai-strings.txt"), []byte(s), 0o600)
		t.Errorf("AI への答えの項目が変わった。新しい一覧:\n%s", s)
	}
}

// 画面の接続: データを送ってくる相手は切り、読まない相手がいても、ほかの人には届き続ける
func TestWebSocketAbuse(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	web := httptest.NewServer(newHandler(h))
	defer web.Close()
	srv := web.URL
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	open := func() *websocket.Conn {
		c, _, err := websocket.Dial(ctx, srv+"/ws", nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.CloseNow() })
		c.SetReadLimit(-1)
		return c
	}
	good, silent := open(), open()
	_ = silent // 1 度も読まない
	for _, b := range [][]byte{[]byte("{}"), []byte("\x00\xff"), bytes.Repeat([]byte("a"), 1<<20)} {
		c := open()
		_ = c.Write(ctx, websocket.MessageText, b)
		var err error
		for err == nil {
			_, _, err = c.Read(ctx)
		}
		if ctx.Err() != nil {
			t.Fatal("データを送ってきた相手が、切られない")
		}
	}
	big := []byte(`{"schema":"v1","type":"flows.delta","data":{"flows":[],"x":"` + strings.Repeat("a", 60000) + `"}}`)
	const n = 600
	done := make(chan int)
	go func() {
		k := 0
		for k < n {
			_, b, err := good.Read(ctx)
			if err != nil {
				break
			}
			if bytes.Contains(b, []byte("flows.delta")) {
				k++
			}
		}
		done <- k
	}()
	for range n {
		h.line(big)
		time.Sleep(2 * time.Millisecond)
	}
	if k := <-done; k != n {
		t.Errorf("読まない相手がいる間に、ほかの人に届いたのは %d/%d", k, n)
	}
	time.Sleep(200 * time.Millisecond)
	h.mu.Lock()
	left := len(h.browsers)
	h.mu.Unlock()
	if left != 1 {
		t.Errorf("読まない相手と、切った相手が残っている: %d", left)
	}
}
