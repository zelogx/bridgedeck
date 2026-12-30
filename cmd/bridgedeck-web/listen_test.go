// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"testing"
	"time"
)

type fakeListener struct {
	net.Listener
	addr string
}

func TestListenAll(t *testing.T) {
	const lo, lan = "127.0.0.1:8787", "192.0.2.10:8787"
	missing := &net.OpError{Op: "listen", Err: syscall.EADDRNOTAVAIL}
	for _, c := range []struct {
		name  string
		addrs []string
		fail  map[string]error
		ok    bool
	}{
		{"両方ある", []string{lo, lan}, nil, true},
		{"LAN の IP がない", []string{lo, lan}, map[string]error{lan: missing}, true},
		{"順番が逆", []string{lan, lo}, map[string]error{lan: missing}, true},
		{"localhost を使わない設定", []string{lan}, map[string]error{lan: missing}, false},
		{"localhost が使えない", []string{lo, lan}, map[string]error{lo: missing}, false},
		{"ポートが使われている", []string{lo, lan}, map[string]error{lan: syscall.EADDRINUSE}, false},
	} {
		ctx, stop := context.WithCancel(context.Background())
		var mu sync.Mutex
		tries, served := 0, make(chan string, 9)
		err := listenAll(ctx, c.addrs, time.Millisecond, func(a string) (net.Listener, error) {
			mu.Lock()
			defer mu.Unlock()
			if e := c.fail[a]; e != nil {
				if tries++; tries < 5 || !errors.Is(e, syscall.EADDRNOTAVAIL) { // 5 回目に、IP が現れる
					return nil, e
				}
			}
			return fakeListener{addr: a}, nil
		}, func(l net.Listener) { served <- l.(fakeListener).addr })
		if (err == nil) != c.ok {
			t.Error(c.name, err)
		}
		if c.ok {
			got := map[string]bool{}
			for range c.addrs {
				select {
				case a := <-served:
					got[a] = true
				case <-time.After(5 * time.Second):
					t.Error(c.name, "待ち受けない", got)
				}
			}
			if !got[lo] || !got[lan] {
				t.Error(c.name, got)
			}
		}
		stop()
	}
}
