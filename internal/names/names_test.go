// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package names

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"One.One.One.One.": "one.one.one.one", "_x.a-b.jp": "_x.a-b.jp",
		"": "", ".": "", "a..b": "", "<img src=x>.example": "", "a b.example": "", "日本.example": "", "a\x1b[31m.example": "",
		strings.Repeat("a", 64) + ".example": "", strings.Repeat("a.", 130) + "b": "",
	} {
		if got, ok := Clean(in); got != want || ok != (want != "") {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}

func TestLookup(t *testing.T) {
	r := &Resolver{
		reverse: func(_ context.Context, ip string) ([]string, error) {
			return map[string][]string{
				"192.0.2.1": {"<bad>.", "good.example."}, "192.0.2.2": {"www.google.com."},
			}[ip], nil
		},
		forward: func(_ context.Context, _, name string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("::ffff:192.0.2.1")}, nil
		},
	}
	if n, ok := r.lookup(context.Background(), netip.MustParseAddr("192.0.2.1")); !ok || !n.Verified || n.Name != "good.example" {
		t.Errorf("%+v %v", n, ok)
	}
	if n, ok := r.lookup(context.Background(), netip.MustParseAddr("192.0.2.2")); !ok || n.Verified {
		t.Errorf("なりすましを確認済みにした: %+v %v", n, ok)
	}
	if _, ok := r.lookup(context.Background(), netip.MustParseAddr("192.0.2.3")); ok {
		t.Error("名前がないのに返した")
	}
}

func TestWant(t *testing.T) {
	r := &Resolver{cache: map[netip.Addr]entry{}, queue: make(chan netip.Addr, 2)}
	for _, ip := range []string{"8.8.8.8", "8.8.8.8", "224.0.0.1", "fe80::1", "0.0.0.0", "255.255.255.255", "x"} {
		r.Want(ip)
	}
	if len(r.queue) != 1 {
		t.Errorf("queue %d", len(r.queue))
	}
	r.Want("8.8.4.4")
	r.Want("1.1.1.1") // いっぱい。待たずに戻り、次の機会に調べる
	if _, ok := r.cache[netip.MustParseAddr("1.1.1.1")]; ok {
		t.Error("調べていないのに記録した")
	}
}

func TestFound(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan schema.Name, 1)
	r := New(ctx, func(n schema.Name) { got <- n })
	r.reverse = func(context.Context, string) ([]string, error) { return []string{"a.example."}, nil }
	r.forward = func(context.Context, string, string) ([]netip.Addr, error) { return nil, nil }
	r.Want("192.0.2.9")
	select {
	case n := <-got:
		if n.Name != "a.example" || len(r.All()) != 1 {
			t.Errorf("%+v", n)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("届かない")
	}
}
