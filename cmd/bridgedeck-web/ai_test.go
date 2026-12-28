// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/mcp"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// AI の動きは、その接続を作った人と、キャプチャできる人にだけ見せる。答えの要点だけを、直近の分だけ持つ
func TestAICalls(t *testing.T) {
	g := newRig(t)
	user := func(name string) *auth.Session {
		_, _, c := g.login(name, "good", "")
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Cookie", c)
		return g.h.auth.Find(r)
	}
	seen := func(s *auth.Session) []schema.AICall {
		g.h.mu.Lock()
		defer g.h.mu.Unlock()
		var e struct{ Data schema.AICalls }
		if err := json.Unmarshal(g.h.aiCalls(s), &e); err != nil {
			t.Fatal(err)
		}
		return e.Data.Calls
	}
	capt, view, blk := user("cap@pve"), user("view@pve"), user("blk@pve")
	ch, _ := g.h.join(blk)
	for len(ch) > 0 {
		<-ch
	}
	end := g.h.aiBegin("a1", "view@pve", "diagnose", 30)
	if l := seen(view); len(l) != 1 || l[0].Done || l[0].Wait != 30 {
		t.Fatalf("%+v", l)
	}
	answer := func(fixed ...schema.Recovered) []byte {
		b, _ := json.Marshal(schema.Diagnosis{Problems: []schema.Problem{{Client: "192.0.2.1", From: 111, Dst: "192.0.2.9", Port: 80, Kind: "router_stop", At: 110, Seen: "x", Path: []schema.Hop{{VMID: 111}, {VMID: 110}, {VMID: 110}}}}, Recovered: fixed})
		return b
	}
	r := schema.Recovered{Client: "192.0.2.1", Dst: "192.0.2.9", Port: 443}
	end(answer(r), nil)
	if l := seen(view); len(l) != 1 || !l[0].Done || l[0].Count != 1 || l[0].Problems[0].At != 110 || len(l[0].Problems[0].Path) != 2 || len(l[0].Recovered) != 1 {
		t.Fatalf("%+v", l)
	}
	r.Ago = 9 // 同じものは、2 回目からは「直った」と言わない
	g.h.aiBegin("a1", "view@pve", "diagnose", 0)(answer(r), nil)
	if l := seen(view); len(l) != 2 || len(l[1].Recovered) != 0 {
		t.Fatalf("%+v", l)
	}
	g.h.aiBegin("ssh", "", "network", 0)(nil, errors.New("x"))
	if len(seen(view)) != 2 || len(seen(blk)) != 0 || len(seen(capt)) != 3 || !seen(capt)[2].Failed || len(ch) != 0 {
		t.Error("見える範囲", len(seen(view)), len(seen(blk)), len(seen(capt)), len(ch))
	}
	for range maxAICalls + 5 {
		g.h.aiBegin("a1", "view@pve", "explain", 0)(nil, nil)
	}
	if l := seen(capt); len(l) != maxAICalls || !l[0].Done {
		t.Error(len(l))
	}
}

// SSH の先の AI の分だけを出す。人が打った bridgedeck diagnose は出さない
func TestAIOverSSH(t *testing.T) {
	g := newRig(t)
	g.h.setStatus(true)
	h := g.h.localHandler()
	for _, agent := range []string{"curl/8", mcp.Agent} {
		r := httptest.NewRequest("GET", "/diagnose?wait=0", nil)
		r.Header.Set("User-Agent", agent)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		var d schema.Diagnosis
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &d) != nil || !d.Collector || w.Header().Get("Content-Type") != "application/json" {
			t.Error(agent, w.Code, w.Body, w.Header())
		}
	}
	if l := g.h.ai.calls; len(l) != 1 || l[0].Conn != "ssh" || !l[0].Done || time.Since(time.UnixMilli(l[0].Started)) > time.Minute {
		t.Errorf("%+v", l)
	}
}
