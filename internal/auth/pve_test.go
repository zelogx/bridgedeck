// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// PVE の答えがおかしい間は、だれもログインできず、前からいる人の権限も 5 分より長くは信じない。PVE が直れば、元に戻る
func TestPVEBroken(t *testing.T) {
	good := func(w http.ResponseWriter, r *http.Request) {
		switch p := strings.TrimPrefix(r.URL.Path, "/api2/json"); {
		case p == "/access/ticket":
			fmt.Fprint(w, `{"data":{"username":"a@pve","ticket":"PVE:x"}}`)
		case strings.HasPrefix(p, "/access/users/"):
			fmt.Fprint(w, `{"data":{"enable":1,"expire":0,"groups":["bridgedeck-capture","bridgedeck-block"]}}`)
		case p == "/access/permissions":
			fmt.Fprint(w, `{"data":{"/":{"Sys.Audit":1},"/vms":{"VM.Audit":1}}}`)
		default:
			w.WriteHeader(404)
		}
	}
	var sent atomic.Int64
	broken := map[string]http.HandlerFunc{
		"500":      func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) },
		"トークンが消えた": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) },
		"遅い":       func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body); <-r.Context().Done() },
		"切れる":      func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
		"HTML":     func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "<html>") },
		"途中で切れた": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"data":{"enable":1,"username":"root@pam","tick`)
		},
		"型が違う":    func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"data":[1,"x"]}`) },
		"空":       func(http.ResponseWriter, *http.Request) {},
		"null":    func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"data":null}`) },
		"別の場所へ転送": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "https://127.0.0.1:1/", http.StatusFound) },
		"終わらない答え": func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, `{"data":{"username":"`)
			for b := []byte(strings.Repeat("a", 1<<20)); ; {
				if _, err := w.Write(b); err != nil {
					return
				}
				sent.Add(1)
			}
		},
	}
	for name, h := range broken {
		t.Run(name, func(t *testing.T) {
			var bad atomic.Bool
			s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if bad.Load() {
					h(w, r)
					return
				}
				good(w, r)
			}))
			s.StartTLS()
			defer s.Close()
			dir := t.TempDir()
			_ = os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw}), 0o600)
			_ = os.WriteFile(filepath.Join(dir, "token"), []byte("t@pve!x=1"), 0o600)
			p, err := NewPVE(s.URL, dir)
			if err != nil {
				t.Fatal(err)
			}
			p.c.Timeout = 500 * time.Millisecond
			now := time.Now()
			m := New(p)
			m.now = func() time.Time { return now }
			m.Owners = func() []string { return []string{"a@pve"} } // AI の接続を持っている人
			login := func() *Session {
				w := httptest.NewRecorder()
				m.Login(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"username":"a","realm":"pve","password":"b"}`)))
				if w.Code != 200 {
					return nil
				}
				r := httptest.NewRequest("GET", "/", nil)
				for _, c := range w.Result().Cookies() {
					r.AddCookie(c)
				}
				return m.Find(r)
			}
			in := login()
			if in == nil || !in.CanBlock() || !m.Fresh(in) {
				t.Fatal("始める前に、ログインできない")
			}
			bad.Store(true)
			if login() != nil {
				t.Error("PVE がおかしいのに、ログインできた")
			}
			for range 13 { // 6 分半
				now = now.Add(30 * time.Second)
				m.Touch(in)
				m.Check(context.Background())
				if name == "遅い" { // 1 回ずつ待つので、まとめて進める
					now = now.Add(6 * time.Minute)
					m.Check(context.Background())
					break
				}
			}
			select {
			case <-in.Done:
			default:
				if m.Fresh(in) {
					t.Error("権限を確かめられないまま、操作できる")
				}
			}
			if m.Confirmed("a@pve") {
				t.Error("権限を確かめられないまま、AI の接続が使える")
			}
			bad.Store(false)
			now = now.Add(20 * time.Minute) // ログインの失敗の数え直し
			if x := login(); x == nil || !m.Fresh(x) {
				t.Error("PVE が直っても、ログインできない")
			}
		})
	}
	if n := sent.Load(); n > 400 {
		t.Errorf("終わらない答えを、%d MB も受け取った", n)
	}
}
