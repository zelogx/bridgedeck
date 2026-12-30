// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package line

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/zelogx/bridgedeck/internal/num"
)

const ProbeURL = "https://msl-setup-probe.zelogx.com" // Zelogx の到達性の確認

// Probe は、外から自分の IP の TCP ポートへ接続してもらい、着信が届くかを見る。
type Probe struct {
	URL string
	// Seen は、そのポートに着信が届いたのを、別のところ（受け皿の NIC など）で見たか。
	// nil なら、このホストで待ち受けて確かめる。
	Seen func(port uint16, since time.Time) bool
	// SendOnly なら、試したポートだけを残し、届いたかは判断しない（呼んだ側が確かめる）。
	SendOnly bool

	wait time.Duration // 回数の制限を避けるための間隔
}

const inboundPorts = 3

func pick(r *Report) (out []uint16) {
	for len(out) < inboundPorts {
		n, err := rand.Int(rand.Reader, big.NewInt(65536-20000))
		if err != nil {
			return out
		}
		if p := num.U16(int(n.Int64()) + 20000); r.Set == nil || r.Set.Has(p) {
			out = append(out, p)
		}
	}
	return out
}

func (p *Probe) test(ctx context.Context, o Options, r *Report) {
	base := p.URL
	if base == "" {
		base = ProbeURL
	}
	d := net.Dialer{Timeout: 8 * time.Second, Resolver: resolver(o.Src, o.DNS)}
	if o.Src.IsValid() {
		d.LocalAddr = net.TCPAddrFromAddrPort(netip.AddrPortFrom(o.Src, 0))
	}
	near := false // 確認サーバーが同じ LAN にある
	c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
		n, err := d.DialContext(ctx, "tcp4", addr)
		if err == nil && p.URL == "" {
			if a, e := netip.ParseAddrPort(n.RemoteAddr().String()); e == nil && a.Addr().IsPrivate() {
				near = true
				_ = n.Close()
				return nil, errors.New("the probe server is on the same LAN")
			}
		}
		return n, err
	}}}
	errLimit := errors.New("rate limited")
	post := func(path string, in map[string]any, out any) error {
		b, _ := json.Marshal(in)
		q, err := http.NewRequestWithContext(ctx, http.MethodPost, base+path, bytes.NewReader(b))
		if err != nil {
			return err
		}
		q.Header.Set("Content-Type", "application/json")
		w, err := c.Do(q)
		if err != nil {
			return err
		}
		defer w.Body.Close()
		if w.StatusCode == 503 || w.StatusCode == 429 {
			return errLimit
		}
		if w.StatusCode != 200 {
			return errors.New("probe server replied: " + w.Status)
		}
		return json.NewDecoder(io.LimitReader(w.Body, 4096)).Decode(out)
	}
	// トークンは 5〜10 秒で切れるので、待った後は取り直す
	ask := func(port uint16) (err error) {
		for try := 0; try < 4; try++ {
			if try > 0 {
				time.Sleep(p.wait)
			}
			var t struct{ Token string }
			if err = post("/api/v1/get_token", map[string]any{"magic": "ZELOGX"}, &t); err == nil {
				var out struct{ Connected bool }
				err = post("/api/v1/tcp_probe", map[string]any{"magic": "ZELOGX", "token": t.Token, "port": port}, &out)
			}
			if err != errLimit {
				return err
			}
		}
		return err
	}
	if p.wait == 0 {
		p.wait = 21 * time.Second
	}
	arrived := 0
	for _, port := range pick(r) {
		var ln net.Listener
		got := make(chan bool, 1)
		if p.Seen == nil && !p.SendOnly {
			var err error
			if ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp4", net.JoinHostPort(host(o.Src), strconv.Itoa(int(port)))); err != nil {
				continue
			}
			go func() {
				if n, err := ln.Accept(); err == nil {
					_ = n.Close()
					got <- true
				}
			}()
		}
		start := time.Now()
		err := ask(port)
		if err != nil {
			if ln != nil {
				_ = ln.Close()
			}
			r.Note = "Could not test inbound connections (" + err.Error() + ")"
			if near {
				r.Note = "Cannot test inbound connections from the probe server's own LAN."
			}
			break
		}
		r.Tried = append(r.Tried, port)
		if p.SendOnly {
			continue
		}
		if p.Seen != nil {
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(500 * time.Millisecond) {
				if p.Seen(port, start) {
					arrived++
					break
				}
				if time.Now().After(end) {
					break
				}
			}
			continue
		}
		select {
		case <-got:
			arrived++
		case <-time.After(time.Second):
		}
		_ = ln.Close()
	}
	switch {
	case len(r.Tried) == 0 || p.SendOnly:
	case arrived > 0: // 1 つでも届けば、回線としては届く。届かない分は、途中のルーターが止めている
		r.Inbound = "ok"
	default:
		r.Inbound = "no"
	}
}

func host(a netip.Addr) string {
	if a.IsValid() {
		return a.String()
	}
	return ""
}
