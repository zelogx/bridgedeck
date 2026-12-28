// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/connect"
	"github.com/zelogx/bridgedeck/internal/mcp"
	"github.com/zelogx/bridgedeck/internal/version"
)

// connections は、AI のアプリからの接続。ログインの代わりに合言葉で通すが、できるのは診断を読むことだけ。
type connections struct {
	*connect.Store
	ca    string        // PVE の認証局（PEM）
	guide string        // 数え方の説明書
	busy  chan struct{} // 同時に答える数
}

func newConnections(dir, ca, guide string) (*connections, error) {
	s, err := connect.Load(dir)
	return &connections{s, ca, guide, make(chan struct{}, 16)}, err
}

// connectRoutes: 接続で読めるのは、作った人が画面で見ているものと同じ。だから、ログインできる人なら、自分用に作れる。
// ほかの人の分の一覧と取り消しは、キャプチャできる人だけ。
func (h *hub) connectRoutes(mux *http.ServeMux) {
	anyone := func(*auth.Session) bool { return true } // 権限を確かめてから時間がたっていれば、断る
	mine := func(r *http.Request) func(connect.Conn) bool {
		s := who(r)
		return func(c connect.Conn) bool { return s.CanCapture() || c.User == s.User }
	}
	mux.HandleFunc("GET /api/connections", h.view(func(w http.ResponseWriter, r *http.Request) {
		see := mine(r)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(slices.DeleteFunc(h.conns.List(), func(c connect.Conn) bool { return !see(c) }))
	}))
	mux.HandleFunc("POST /api/connections", h.only(anyone, h.addConnection))
	mux.HandleFunc("POST /api/connections/remove", h.only(anyone, func(w http.ResponseWriter, r *http.Request) {
		var v struct{ ID string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&v) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		see := mine(r)
		if h.dropConnections(func(c connect.Conn) bool { return c.ID == v.ID && see(c) }, func(c connect.Conn) { h.audit(r, "AI connection removed", c.ID+" "+c.User) }) != nil {
			http.Error(w, "removed, but cannot save", http.StatusInsufficientStorage) // もう使えないが、再起動すると戻るかもしれない
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	mux.HandleFunc("POST /mcp", h.serveMCP) // Cookie は見ない。合言葉だけで決める
}

func (h *hub) dropConnections(match func(connect.Conn) bool, each func(connect.Conn)) error {
	gone, err := h.conns.Remove(match)
	if err != nil {
		log.Print("saving AI connections: ", err)
	}
	for _, c := range gone {
		each(c)
	}
	return err
}

// mcpServer は、合言葉で来た人への答え。読むだけの 2 つの入口を、中で呼ぶ。
func (h *hub) mcpServer(id, user string) *mcp.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /diagnose", h.diagnosis)
	mux.HandleFunc("GET /network", h.network)
	mux.HandleFunc("GET /firewall", h.firewallPath)
	mux.HandleFunc("GET /nft", h.nftables)
	return &mcp.Server{Version: version.V,
		Guide: func() ([]byte, error) {
			done := h.aiBegin(id, user, "explain", 0)
			b, err := os.ReadFile(h.conns.guide)
			done(nil, err)
			return b, err
		},
		Get: func(ctx context.Context, path string) ([]byte, error) {
			r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://local"+path, nil)
			if err != nil {
				return nil, err
			}
			wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
			done := h.aiBegin(id, user, strings.TrimPrefix(r.URL.Path, "/"), wait) // だれの接続が、何を読んだか。journal にも残る
			w := &memory{header: http.Header{}, code: http.StatusOK}
			mux.ServeHTTP(w, r)
			if w.code != http.StatusOK {
				err := errors.New(http.StatusText(w.code))
				done(nil, err)
				return nil, err
			}
			done(w.Bytes(), nil)
			return w.Bytes(), nil
		}}
}

// memory は、中で呼んだ入口の答えを受け取る。
type memory struct {
	bytes.Buffer
	header http.Header
	code   int
}

func (m *memory) Header() http.Header { return m.header }
func (m *memory) WriteHeader(c int)   { m.code = c }

func (h *hub) serveMCP(w http.ResponseWriter, r *http.Request) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	c, found := connect.Conn{}, false
	if ok {
		c, found = h.conns.Find(token)
	}
	if !found {
		http.Error(w, "unknown connection", http.StatusUnauthorized)
		return
	}
	if strings.Contains(c.User, "@") && !h.auth.Confirmed(c.User) { // 画面と同じで、PVE に確かめられないまま見せ続けない
		http.Error(w, "cannot confirm the permission with Proxmox VE", http.StatusServiceUnavailable)
		return
	}
	select {
	case h.conns.busy <- struct{}{}:
		defer func() { <-h.conns.busy }()
	default:
		http.Error(w, "too many requests at once", http.StatusTooManyRequests)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64<<10))
	var line, out bytes.Buffer
	if err != nil || json.Compact(&line, b) != nil { // 1 回に 1 件。改行を消して、1 行にする
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if err := h.mcpServer(c.ID, c.User).Serve(r.Context(), &line, &out); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, ok := h.conns.Find(token); !ok { // 待っている間に取り消された
		http.Error(w, "unknown connection", http.StatusUnauthorized)
		return
	}
	if out.Len() == 0 { // 知らせには答えない
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out.Bytes())
}

// addConnection は、合言葉を作り、Claude のアプリに入れるファイルにして返す。
func (h *hub) addConnection(w http.ResponseWriter, r *http.Request) {
	user := who(r).User
	c, token, err := h.conns.Create(user)
	if errors.Is(err, connect.ErrFull) {
		http.Error(w, "too many connections", http.StatusConflict)
		return
	}
	if err != nil {
		log.Print("saving AI connections: ", err)
		http.Error(w, "cannot save", http.StatusInternalServerError)
		return
	}
	host := r.Host // ブラウザで開けている名前なら、同じ PC のアプリからも届く
	p := port(r.Host)
	if i := strings.LastIndex(host, ":"+p); i > 0 {
		host = host[:i]
	}
	t := connect.Target{Node: nodeName(), Host: strings.Trim(host, "[]"), Port: p, Name: strings.Trim(host, "[]"), CA: h.conns.ca, Token: token, Version: version.V}
	if len(h.hosts) > 0 {
		t.Name = h.hosts[0]
	}
	t.Offline, t.Versions = h.mcpServer(c.ID, c.User).Snapshot()
	b, err := t.Bundle(time.Now())
	if err != nil {
		_ = h.dropConnections(func(x connect.Conn) bool { return x.ID == c.ID }, func(connect.Conn) {})
		log.Print("making a connection file: ", err)
		http.Error(w, "cannot make the file", http.StatusInternalServerError)
		return
	}
	h.audit(r, "AI connection created", c.ID)
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="`+t.File()+`"`)
	_, _ = w.Write(b)
}

// lostRights は、作った人が PVE で見る権限を失ったら、その人の接続も消す。
func (h *hub) lostRights(user string) {
	_ = h.dropConnections(func(c connect.Conn) bool { return c.User == user }, func(c connect.Conn) {
		h.auth.Audit(user, "-", "AI connection removed", c.ID+" the user who made it lost permission")
	})
}

// makers は、接続を持っている人。ログインしていなくても、権限を確かめ続ける。
// 30 秒ごとに呼ばれるので、書けていない取り消しも、ここで書き直す。
func (h *hub) makers() (l []string) {
	if err := h.conns.Retry(); err != nil {
		log.Print("saving AI connections: ", err)
	}
	for _, c := range h.conns.List() {
		if strings.Contains(c.User, "@") {
			l = append(l, c.User)
		}
	}
	return l
}
