// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package exits は、ブリッジから外に出るときの IP（ホストの IP、次に渡す先、パブリック IP）を調べる。
// いまは IPv4 だけ。
package exits

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// Host は、ホストの設定から分かる分を返す（読むだけ）。
// ホストのデフォルトルートがないブリッジには、ゲストの通信から分かったゲートウェイ（learned）を当てる。
// 2 つ以上あるときに表示が行き来しないよう、前回（before）の値がまだ使われていれば変えない。
func Host(bridges []string, learned map[string][]string, before []schema.Exit) ([]schema.Exit, error) {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	gw := defaults(f)
	seen, out := map[string]bool{"": true}, []schema.Exit{}
	for _, b := range bridges {
		if seen[b] {
			continue
		}
		seen[b] = true
		e := schema.Exit{Bridge: b, Gateway: gw[b]}
		if i, err := net.InterfaceByName(b); err == nil {
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
					e.IP = n.IP.String()
					break
				}
			}
		}
		if l := learned[b]; e.Gateway == "" && len(l) > 0 {
			e.Gateway = l[0]
			for _, o := range before {
				if o.Bridge == b && slices.Contains(l, o.Gateway) {
					e.Gateway = o.Gateway
				}
			}
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Bridge < out[j].Bridge })
	return out, nil
}

// defaults は、/proc/net/route から、デフォルトルートのうち一番優先されるもの（metric が最小）だけを返す。
func defaults(r io.Reader) map[string]string {
	best, dev, gw := -1, "", ""
	for s := bufio.NewScanner(r); s.Scan(); {
		f := strings.Fields(s.Text()) // Iface Destination Gateway Flags RefCnt Use Metric Mask ...
		if len(f) < 8 || f[1] != "00000000" || f[7] != "00000000" {
			continue
		}
		m, err := strconv.Atoi(f[6])
		b, err2 := hex.DecodeString(f[2])
		if err != nil || err2 != nil || len(b) != 4 || binary.BigEndian.Uint32(b) == 0 || best >= 0 && m >= best {
			continue
		}
		best, dev, gw = m, f[0], netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}).String()
	}
	if dev == "" {
		return nil
	}
	return map[string]string{dev: gw}
}

// Parse は、起動時に指定された出口（例: "vmbr1=10.0.9.1/203.0.113.5"）を読む。どちらかは省ける。
func Parse(s string) ([]schema.Exit, error) {
	var out []schema.Exit
	for _, one := range strings.Split(s, ",") {
		if one = strings.TrimSpace(one); one == "" {
			continue
		}
		br, v, ok := strings.Cut(one, "=")
		gw, pub, _ := strings.Cut(v, "/")
		if !ok || br == "" || gw == "" && pub == "" {
			return nil, fmt.Errorf("%q must look like bridge=gateway/public IP", one)
		}
		for _, ip := range []string{gw, pub} {
			if a, err := netip.ParseAddr(ip); ip != "" && (err != nil || !a.Is4()) {
				return nil, fmt.Errorf("%q is not an IPv4 address", ip)
			}
		}
		out = append(out, schema.Exit{Bridge: br, Gateway: gw, Public: pub, Source: "set"})
	}
	return out, nil
}

const staleFile = 20 * time.Minute

// File は、Parse と同じ形のファイルを読む。書いた時刻が古ければ、確かめられていないものとして印を付ける。
func File(path string, now time.Time) []schema.Exit {
	st, err := os.Stat(path)
	if err != nil || st.Size() > 4096 {
		return nil
	}
	b, err := files.Read(filepath.Dir(path), filepath.Base(path))
	if err != nil {
		return nil
	}
	l, err := Parse(strings.TrimSpace(string(b)))
	if err != nil {
		return nil
	}
	for i := range l {
		l[i].Source = "file"
		if now.Sub(st.ModTime()) > staleFile {
			l[i].Source = "old"
		}
	}
	return l
}

const askURL = "https://1.1.1.1/cdn-cgi/trace" // Cloudflare。DNS を使わずに済む

// Public は、このホストが外に出るときの IPv4 を、外のサーバーに聞く。
func Public(ctx context.Context) (string, error) { return ask(ctx, askURL) }

func ask(ctx context.Context, url string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	c := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer r.Body.Close()
	if r.StatusCode != http.StatusOK {
		return "", errors.New(r.Status)
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, 4096))
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, "ip="); ok {
			a, err := netip.ParseAddr(strings.TrimSpace(v))
			if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.IsPrivate() {
				return "", errors.New("the reply is not a public IPv4 address")
			}
			return a.String(), nil
		}
	}
	return "", errors.New("no IP in the reply")
}
