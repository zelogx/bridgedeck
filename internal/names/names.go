// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package names は、通信相手の IP の名前を逆引き（PTR）で調べる。
// PTR は IP の持ち主が自由に書けるので、信頼できない入力として扱う。
package names

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	maxCache = 4096
	maxQueue = 256
	workers  = 4
	pause    = 50 * time.Millisecond // 大量の相手が現れても、問い合わせが殺到しないように
	timeout  = 3 * time.Second
	keepOK   = time.Hour
	keepNG   = 10 * time.Minute
)

type entry struct {
	name  schema.Name
	until time.Time
}

type Resolver struct {
	mu      sync.Mutex
	cache   map[netip.Addr]entry
	queue   chan netip.Addr
	found   func(schema.Name)
	reverse func(context.Context, string) ([]string, error)
	forward func(context.Context, string, string) ([]netip.Addr, error)
}

// New は、名前が分かるたびに found を呼ぶ Resolver を返す。
func New(ctx context.Context, found func(schema.Name)) *Resolver {
	r := &Resolver{
		cache: map[netip.Addr]entry{}, queue: make(chan netip.Addr, maxQueue), found: found,
		reverse: net.DefaultResolver.LookupAddr, forward: net.DefaultResolver.LookupNetIP,
	}
	for i := 0; i < workers; i++ {
		go r.work(ctx)
	}
	return r
}

// Want は、ip を調べる対象に入れる。待たない。混んでいれば、次に見えたときに調べる。
func (r *Resolver) Want(ip string) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !(a.IsGlobalUnicast()) { // マルチキャスト、リンクローカルなどは除く
		return
	}
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.cache[a]; ok && now.Before(e.until) {
		return
	}
	if len(r.cache) >= maxCache {
		for k := range r.cache { // どれか 1 つ捨てる
			delete(r.cache, k)
			break
		}
	}
	select {
	case r.queue <- a:
		r.cache[a] = entry{until: now.Add(keepNG)}
	default:
	}
}

// All は、いま分かっている名前の全体を返す。
func (r *Resolver) All() []schema.Name {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []schema.Name
	for _, e := range r.cache {
		if e.name.Name != "" {
			out = append(out, e.name)
		}
	}
	return out
}

func (r *Resolver) work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case a := <-r.queue:
			if n, ok := r.lookup(ctx, a); ok {
				r.mu.Lock()
				r.cache[a] = entry{n, time.Now().Add(keepOK)}
				r.mu.Unlock()
				r.found(n)
			}
			time.Sleep(pause)
		}
	}
}

func (r *Resolver) lookup(ctx context.Context, a netip.Addr) (schema.Name, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	list, _ := r.reverse(ctx, a.String()) // 一部だけ不正なときも、正しい分は返る
	for _, s := range list {
		name, ok := Clean(s)
		if !ok {
			continue
		}
		n := schema.Name{IP: a.String(), Name: name, Source: "ptr"}
		// 正引きして元の IP に戻るなら、名前の持ち主も認めている
		addrs, _ := r.forward(ctx, "ip", name)
		for _, b := range addrs {
			n.Verified = n.Verified || b.Unmap() == a
		}
		return n, true
	}
	return schema.Name{}, false
}

// Clean は、ホスト名として正しいものだけを通す。
func Clean(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if s == "" || len(s) > 253 {
		return "", false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 {
			return "", false
		}
		for _, c := range []byte(l) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", false
			}
		}
	}
	return s, true
}
