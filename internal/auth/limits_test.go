// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func enter(m *Manager, ip string) *httptest.ResponseRecorder {
	w, r := httptest.NewRecorder(), httptest.NewRequest("POST", "/", strings.NewReader(`{"username":"a","realm":"pve","password":"b"}`))
	r.RemoteAddr = ip
	m.Login(w, r)
	return w
}

func TestSessionLimit(t *testing.T) {
	f, now := &fake{}, time.Unix(1e9, 0)
	m := New(f)
	m.now = func() time.Time { return now }
	for i := range maxSessions + 1 {
		if w, want := enter(m, "10.0.0.1:1"), map[bool]int{true: 200, false: 503}[i < maxSessions]; w.Code != want || want == 503 && len(w.Result().Cookies()) != 0 {
			t.Fatal(i, w.Code, w.Body)
		}
	}
	now = now.Add(2 * time.Hour) // 前の分が期限切れになれば、また入れる
	m.Check(context.Background())
	if w := enter(m, "10.0.0.1:1"); w.Code != 200 {
		t.Error(w.Code, w.Body)
	}
	// 権限を確かめられなければ、入れない
	f.down = true
	if w := enter(m, "10.0.0.1:1"); w.Code != 503 || len(w.Result().Cookies()) != 0 {
		t.Error(w.Code, w.Body)
	}
}

// 失敗の記録が増えすぎたら、古い分を捨てる。それでも多ければ、断る（メモリを使い切らない）
func TestFailuresAreBounded(t *testing.T) {
	now := time.Unix(1e9, 0)
	m := New(&fake{})
	m.now = func() time.Time { return now }
	n := 0
	for i := range 20000 {
		if m.allow(fmt.Sprintf("10.0.%d.%d", i/250, i%250), fmt.Sprintf("u%d@pve", i)) {
			n++
		}
	}
	if len(m.fails) > 10002 || n < 5000 {
		t.Error(len(m.fails), n)
	}
	now = now.Add(window + time.Second)
	if !m.allow("10.9.9.9", "x@pve") || len(m.fails) > 2 {
		t.Error("時間がたっても、入れない", len(m.fails))
	}
}

func TestAuditIsBounded(t *testing.T) {
	m := New(&fake{})
	for i := range keepAudit + 50 {
		m.Audit("a", "-", "x", fmt.Sprint(i))
	}
	if len(m.log) != keepAudit || m.log[keepAudit-1].Target != fmt.Sprint(keepAudit+49) {
		t.Error(len(m.log))
	}
	m.Audit("a", "-", "x", strings.Repeat("あ", 5000))
	if x := m.log[len(m.log)-1].Target; len(x) > 2000 || !strings.HasSuffix(x, "…") {
		t.Error("長すぎる文字列を、そのまま残した", len(x))
	}
}
