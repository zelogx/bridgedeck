// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"context"
	"errors"
	"log"
	"net"
	"slices"
	"syscall"
	"time"
)

// listenAll は、すべてのアドレスで待ち受ける。
// ホストにない IP（IP を変えた後や、起動の途中）は、ほかに 127.0.0.1 などがあれば後回しにし、現れるまで every ごとに試す。
// localhost からは開けるので、設定を直す間も使える。ほかの理由で待てなければ、エラーを返す。
func listenAll(ctx context.Context, addrs []string, every time.Duration, listen func(string) (net.Listener, error), serve func(net.Listener)) error {
	loop := func(a string) bool {
		h, _, _ := net.SplitHostPort(a)
		ip := net.ParseIP(h)
		return ip != nil && ip.IsLoopback()
	}
	for _, a := range addrs {
		ln, err := listen(a)
		if err == nil {
			go serve(ln)
			continue
		}
		if !errors.Is(err, syscall.EADDRNOTAVAIL) || loop(a) || !slices.ContainsFunc(addrs, loop) {
			return err
		}
		log.Printf("%s: this host does not have this IP. Check LISTEN in /etc/bridgedeck/bridgedeck.conf. The page still opens on localhost", a)
		go func() {
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
				}
				if ln, err := listen(a); err == nil {
					log.Printf("%s: now listening", a)
					serve(ln)
					return
				}
			}
		}()
	}
	return nil
}
