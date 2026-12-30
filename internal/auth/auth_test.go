// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fake struct{ down bool }

func (f *fake) login(_ context.Context, u, _, _ string) (string, error) { return u, nil }
func (f *fake) realms(context.Context) ([]Realm, error)                 { return nil, nil }
func (f *fake) rights(context.Context, string) (Rights, error) {
	if f.down {
		return Rights{}, errors.New("x")
	}
	return Rights{View: true, Capture: true, Block: true}, nil
}

func TestLimits(t *testing.T) {
	f, now := &fake{}, time.Unix(1e9, 0)
	m := New(f)
	m.now = func() time.Time { return now }
	login := func() *Session {
		w := httptest.NewRecorder()
		m.Login(w, httptest.NewRequest("POST", "/", strings.NewReader(`{"username":"a","realm":"pve","password":"b"}`)))
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(w.Result().Cookies()[0])
		return m.Find(r)
	}
	step := func(d time.Duration, touch bool, s *Session) {
		for end := now.Add(d); now.Before(end); {
			now = now.Add(30 * time.Second)
			if touch {
				m.Touch(s)
			}
			m.Check(context.Background())
		}
	}
	gone := func(s *Session) bool {
		select {
		case <-s.Done:
			return true
		default:
			return false
		}
	}
	s := login()
	step(59*time.Minute, false, s)
	if gone(s) {
		t.Error("早すぎる")
	}
	step(2*time.Minute, false, s)
	if !gone(s) {
		t.Error("1 時間操作がなくても切れない")
	}
	s = login()
	step(11*time.Hour, true, s)
	if gone(s) {
		t.Error("操作しているのに切れた")
	}
	step(2*time.Hour, true, s)
	if !gone(s) {
		t.Error("12 時間で切れない")
	}
	s = login()
	f.down = true
	step(2*time.Minute, true, s)
	if m.Fresh(s) || gone(s) {
		t.Error("確かめられないとき、まず操作だけを止める")
	}
	step(4*time.Minute, true, s)
	if !gone(s) {
		t.Error("確かめられないまま見続けられた")
	}
}

func TestAllowed(t *testing.T) {
	for _, c := range []struct {
		user, groups         string
		view, capture, block bool
	}{
		{"root@pam", "", true, false, false}, {"root@pve", "", false, false, false}, {"a@pve", "", false, false, false},
		{"a@pve", "x bridgedeck bridgedeck-views", false, false, false}, {"a@pve", "x bridgedeck-view", true, false, false},
		{"a@pve", "bridgedeck-capture", true, true, false}, {"a@pve", "bridgedeck-block", true, false, true}, {"root@pam", "bridgedeck-capture", true, true, false},
	} {
		if r := allowed(c.user, strings.Fields(c.groups)); r != (Rights{c.view, c.capture, c.block, !c.view}) {
			t.Error(c, r)
		}
	}
}

func TestSeesAll(t *testing.T) {
	a := map[string]int{"Sys.Audit": 1, "VM.Audit": 1}
	if !seesAll(map[string]map[string]int{"/": a, "/vms": a, "/vms/100": a}) || seesAll(map[string]map[string]int{"/": a, "/vms": a, "/vms/100": {}}) || seesAll(nil) {
		t.Error("全 VM の判定")
	}
}
