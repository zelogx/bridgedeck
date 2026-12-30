// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package line

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/num"
)

// dice は、毎回同じ順に出る、試験用の数。秘密には使わない
type dice uint64

func (d *dice) Intn(n int) int {
	*d = *d*6364136223846793005 + 1442695040888963407
	return num.Int(uint64(*d>>33)) % n
}

func gen(s PortSet, n int, r *dice) (out []uint16) {
	for len(out) < n {
		if p := num.U16(r.Intn(65536)); s.Has(p) && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func TestFindPortSet(t *testing.T) {
	r := new(dice)
	for _, c := range []struct {
		s     PortSet
		count int
		first string
	}{{PortSet{6, 6, 0x25}, 1008, "1616-1631"}, {PortSet{4, 8, 0x9c}, 240, "6592-6607"}, {PortSet{4, 6, 0}, 960, "4096-4159"}} {
		if c.s.Count() != c.count || c.s.Ranges()[0] != c.first {
			t.Errorf("%+v %d %s", c.s, c.s.Count(), c.s.Ranges()[0])
		}
		miss := 0
		for range 300 {
			if got, ok := FindPortSet(gen(c.s, 40, r)); !ok || got != c.s {
				miss++
			}
		}
		if miss > 0 {
			t.Errorf("%+v を %d 回まちがえた", c.s, miss)
		}
	}
	wrong := 0
	for range 3000 { // 制限のない回線を、制限ありと言わない
		var l []uint16
		for range 40 {
			l = append(l, num.U16(32768+r.Intn(28232))) // Linux の既定の範囲
		}
		if _, ok := FindPortSet(l); ok {
			wrong++
		}
	}
	if wrong > 0 {
		t.Error("誤って制限ありとした", wrong)
	}
	if _, ok := FindPortSet([]uint16{1616, 1617}); ok {
		t.Error("見本が少ない")
	}
}

func TestJudge(t *testing.T) {
	r := new(dice)
	mk := func(ports []uint16, ips ...string) (l []mapped) {
		for i, p := range ports {
			l = append(l, mapped{p, netip.AddrPortFrom(netip.MustParseAddr(ips[i%len(ips)]), p)})
		}
		return l
	}
	any := gen(PortSet{}, 40, r)
	for name, c := range map[string]struct {
		l    []mapped
		hops []string
		want string
	}{
		"普通": {mk(any, "203.0.113.5"), []string{"192.168.1.1", "198.51.100.1"}, Full}, "MAP-E": {mk(gen(PortSet{4, 8, 7}, 40, r), "203.0.113.5"), nil, Shared},
		"CGNAT": {mk(any, "203.0.113.5"), []string{"192.168.1.1", "100.64.0.1"}, CGN}, "DS-Lite": {mk(any, "203.0.113.5"), []string{"192.0.0.1"}, CGN},
		"IP が散る": {mk(any, "203.0.113.5", "203.0.113.6"), nil, CGN}, "返事なし": {nil, nil, Unknown},
	} {
		if got := judge(c.l, c.hops); got.Kind != c.want {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

func TestName(t *testing.T) {
	for want, r := range map[string]Report{
		"MAP-E over IPoE (v6 Plus, etc.)": {Kind: Shared, Set: &PortSet{4, 8, 1}}, "MAP-E over IPoE": {Kind: Shared, Set: &PortSet{6, 6, 1}}, "CGNAT with fixed port ranges": {Kind: Shared, Set: &PortSet{0, 5, 1}},
		"DS-Lite over IPoE (transix, etc.)": {Kind: CGN, Hops: []string{"192.0.0.1"}}, "CGNAT or DS-Lite": {Kind: CGN}, "": {Kind: Unknown},
	} {
		if r.Name() != want {
			t.Errorf("%q want %q", r.Name(), want)
		}
	}
}

func TestSTUN(t *testing.T) {
	msg, id := stunRequest()
	b := binary.BigEndian.AppendUint16(nil, 0x0101)
	b = binary.BigEndian.AppendUint16(b, 12)
	b = append(b, msg[4:20]...)
	b = append(b, 0, 0x20, 0, 8, 0, 1)
	b = binary.BigEndian.AppendUint16(b, 1616^0x2112)
	b = binary.BigEndian.AppendUint32(b, 0xcb007105^cookie)
	if a, err := parseSTUN(b, id); err != nil || a.String() != "203.0.113.5:1616" {
		t.Error(a, err)
	}
	for i := range b {
		_, _ = parseSTUN(b[:i], id) // 途中で切れても止まらない
	}
	if _, err := parseSTUN(b, [12]byte{}); err == nil {
		t.Error("別の要求の返事")
	}
}

func TestProbe(t *testing.T) {
	for _, open := range []bool{true, false} {
		calls := 0
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if calls++; calls == 2 {
				w.WriteHeader(503) // 回数の制限
				return
			}
			var q struct{ Port int }
			_ = json.NewDecoder(r.Body).Decode(&q)
			if r.URL.Path == "/api/v1/tcp_probe" && open {
				if c, err := net.DialTimeout("tcp", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: q.Port}).String(), time.Second); err == nil {
					_ = c.Close()
				}
			}
			_, _ = w.Write([]byte(`{"token":"x","client_ip":"203.0.113.5"}`))
		}))
		r := Report{Kind: Full, Inbound: "untested"}
		p := &Probe{URL: s.URL, wait: time.Millisecond}
		p.test(context.Background(), Options{Src: netip.MustParseAddr("127.0.0.1")}, &r)
		if want := map[bool]string{true: "ok", false: "no"}[open]; r.Inbound != want || len(r.Tried) != 3 {
			t.Errorf("%v %+v", open, r)
		}
		s.Close()
	}
}
