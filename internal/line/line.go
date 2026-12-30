// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package line

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"time"

	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/num"
)

// 回線の種類。確かさは Inbound（着信の確認）と合わせて読む。
const (
	Full    = "full"    // ポートの制限は見当たらない
	Shared  = "shared"  // ポートを分け合う（MAP-E など）
	CGN     = "cgn"     // 事業者の NAT の内側（DS-Lite、CGNAT など）
	Unknown = "unknown" // 調べられなかった
)

type Report struct {
	At      int64    `json:"at"` // UNIX 秒
	Kind    string   `json:"kind"`
	Public  string   `json:"public"`
	Samples int      `json:"samples"`       // 見本の数
	Kept    int      `json:"kept"`          // ポート番号が変わらずに出た数
	Set     *PortSet `json:"set,omitempty"` // shared のとき
	Ports   int      `json:"ports"`         // 使えるポートの数
	Ranges  []string `json:"ranges,omitempty"`
	Hops    []string `json:"hops"`            // 途中のルーター（分かった分）
	Inbound string   `json:"inbound"`         // ok / no / untested
	Tried   []uint16 `json:"tried,omitempty"` // 着信を確かめたポート
	Note    string   `json:"note,omitempty"`
}

// 外から見た自分の IP とポートを返すサーバー（STUN、RFC 8489）
var stunServers = []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}

const perServer = 24

type mapped struct {
	local uint16
	addr  netip.AddrPort
}

const cookie = 0x2112A442

func stunRequest() (msg []byte, id [12]byte) {
	_, _ = rand.Read(id[:])
	msg = binary.BigEndian.AppendUint16(nil, 1)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint32(msg, cookie)
	return append(msg, id[:]...), id
}

// parseSTUN は、返事から XOR-MAPPED-ADDRESS（IPv4）を読む。
func parseSTUN(b []byte, id [12]byte) (netip.AddrPort, error) {
	bad := errors.New("cannot read the STUN reply")
	if len(b) < 20 || binary.BigEndian.Uint16(b) != 0x0101 || binary.BigEndian.Uint32(b[4:]) != cookie || [12]byte(b[8:20]) != id {
		return netip.AddrPort{}, bad
	}
	for i := 20; i+4 <= len(b); {
		k, n := binary.BigEndian.Uint16(b[i:]), int(binary.BigEndian.Uint16(b[i+2:]))
		v := b[i+4:]
		if n > len(v) {
			break
		}
		if k == 0x20 && n == 8 && v[1] == 1 {
			var a [4]byte
			binary.BigEndian.PutUint32(a[:], binary.BigEndian.Uint32(v[4:])^cookie)
			return netip.AddrPortFrom(netip.AddrFrom4(a), binary.BigEndian.Uint16(v[2:])^(cookie>>16)), nil
		}
		i += 4 + (n+3)/4*4
	}
	return netip.AddrPort{}, bad
}

func resolver(src netip.Addr, dns string) *net.Resolver {
	if dns == "" {
		return net.DefaultResolver
	}
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 5 * time.Second}
		if src.IsValid() {
			d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(src, 0))
		}
		return d.DialContext(ctx, "udp4", net.JoinHostPort(dns, "53"))
	}}
}

func samples(ctx context.Context, o Options) (out []mapped) {
	type result struct {
		m  mapped
		ok bool
	}
	ch, n := make(chan result), 0
	for _, s := range o.stun {
		host, port, _ := net.SplitHostPort(s)
		ips, err := resolver(o.Src, o.DNS).LookupNetIP(ctx, "ip4", host)
		if err != nil || len(ips) == 0 {
			continue
		}
		to, err := net.ResolveUDPAddr("udp4", net.JoinHostPort(ips[0].Unmap().String(), port))
		if err != nil {
			continue
		}
		for range perServer {
			n++
			go func() {
				var r result
				defer func() { ch <- r }()
				var from *net.UDPAddr
				if o.Src.IsValid() {
					from = net.UDPAddrFromAddrPort(netip.AddrPortFrom(o.Src, 0))
				}
				c, err := net.DialUDP("udp4", from, to)
				if err != nil {
					return
				}
				defer c.Close()
				msg, id := stunRequest()
				b := make([]byte, 1500)
				for range 3 {
					_, _ = c.Write(msg)
					_ = c.SetReadDeadline(time.Now().Add(time.Second))
					if k, err := c.Read(b); err == nil {
						if a, err := parseSTUN(b[:k], id); err == nil {
							r = result{mapped{c.LocalAddr().(*net.UDPAddr).AddrPort().Port(), a}, true}
							return
						}
					}
				}
			}()
		}
	}
	for range n {
		if r := <-ch; r.ok {
			out = append(out, r.m)
		}
	}
	return out
}

// hops は、途中のルーターの IP を、TTL を 1 つずつ増やして調べる。特別な権限はいらない。
func hops(src netip.Addr, max int) []string {
	out := []string{}
	for ttl := 1; ttl <= max; ttl++ {
		if h := hop(src, ttl); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func hop(src netip.Addr, ttl int) string {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return ""
	}
	defer unix.Close(fd)
	if src.IsValid() && unix.Bind(fd, &unix.SockaddrInet4{Addr: src.As4()}) != nil {
		return ""
	}
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, ttl)
	_ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_RECVERR, 1)
	if unix.Sendto(fd, make([]byte, 8), 0, &unix.SockaddrInet4{Port: 33434 + ttl, Addr: [4]byte{1, 1, 1, 1}}) != nil {
		return ""
	}
	if n, _ := unix.Poll([]unix.PollFd{{Fd: num.I32(fd)}}, 1200); n < 1 {
		return ""
	}
	oob := make([]byte, 512)
	_, n, _, _, err := unix.Recvmsg(fd, make([]byte, 64), oob, unix.MSG_ERRQUEUE)
	if err != nil {
		return ""
	}
	l, err := unix.ParseSocketControlMessage(oob[:n])
	if err != nil {
		return ""
	}
	for _, m := range l { // sock_extended_err（16 バイト）の後ろに、知らせてきたルーターの sockaddr_in
		if m.Header.Level == unix.IPPROTO_IP && m.Header.Type == unix.IP_RECVERR && len(m.Data) >= 24 {
			return netip.AddrFrom4([4]byte(m.Data[20:24])).String()
		}
	}
	return ""
}

var (
	cgnat = netip.MustParsePrefix("100.64.0.0/10")
	dsl   = netip.MustParsePrefix("192.0.0.0/29") // DS-Lite の内側で使う（RFC 6333）
)

// Name は、考えられる回線の種別。外から見える様子だけで判断するので、想定として出す。
func (r Report) Name() string {
	inDSLite := false
	for _, h := range r.Hops {
		if a, err := netip.ParseAddr(h); err == nil && dsl.Contains(a) {
			inDSLite = true
		}
	}
	switch {
	case r.Kind == Shared && r.Set != nil && r.Set.Offset == 4 && r.Set.Bits == 8:
		return "MAP-E over IPoE (v6 Plus, etc.)"
	case r.Kind == Shared && r.Set != nil && r.Set.Offset == 0:
		return "CGNAT with fixed port ranges"
	case r.Kind == Shared:
		return "MAP-E over IPoE"
	case r.Kind == CGN && inDSLite:
		return "DS-Lite over IPoE (transix, etc.)"
	case r.Kind == CGN:
		return "CGNAT or DS-Lite"
	case r.Kind == Full:
		return "Dedicated IP (PPPoE, static IP, etc.)"
	}
	return ""
}

// Text は、1 行の説明。
func (r Report) Text() string {
	switch in := map[string]string{"ok": "Inbound connections arrive.", "no": "However, test connections did not arrive (the router may be stopping them, or you may be behind carrier NAT)."}[r.Inbound]; {
	case r.Kind == Full && in != "":
		return "No port restriction found. " + in
	case r.Kind == Full:
		return "No port restriction found. Inbound connections have not been tested yet."
	case r.Kind == Shared:
		if in == "" {
			in = "Inbound connections have not been tested yet."
		}
		return "You share one IP with other homes and can use only " + strconv.Itoa(r.Ports) + " ports. " + in
	case r.Kind == CGN && r.Inbound == "ok":
		return "Looks like carrier NAT, but inbound connections arrived."
	case r.Kind == CGN:
		return "Probably behind carrier NAT. Inbound connections are unlikely to arrive."
	}
	return "Could not check the line. " + r.Note
}

type Options struct {
	Src   netip.Addr // 調べたい回線に出る送信元。空なら、このホストの普段の出口
	DNS   string     // 使う DNS サーバー。空なら OS の設定
	Probe *Probe     // 外から着信を試す相手。nil なら試さない
	stun  []string
}

// Check は、回線を調べる。10 秒ほどかかる（着信を試すときは、さらに 1 分ほど）。
func Check(ctx context.Context, o Options) Report {
	if o.stun == nil {
		o.stun = stunServers
	}
	l := samples(ctx, o)
	r := judge(l, hops(o.Src, 4))
	r.At = time.Now().Unix()
	if o.Probe != nil && r.Kind != Unknown {
		o.Probe.test(ctx, o, &r)
	}
	return r
}

func judge(l []mapped, route []string) Report {
	r := Report{Kind: Unknown, Samples: len(l), Hops: route, Inbound: "untested"}
	if len(l) < minSamples {
		r.Note = "Not enough replies from external servers."
		return r
	}
	seen := map[netip.Addr]int{}
	var ports []uint16
	for _, m := range l {
		seen[m.addr.Addr()]++
		ports = append(ports, m.addr.Port())
		if m.local == m.addr.Port() {
			r.Kept++
		}
	}
	var ips []netip.Addr
	for a := range seen {
		ips = append(ips, a)
	}
	sort.Slice(ips, func(i, j int) bool { return seen[ips[i]] > seen[ips[j]] })
	r.Public = ips[0].String()
	inside := false
	for _, h := range route {
		if a, err := netip.ParseAddr(h); err == nil && (cgnat.Contains(a) || dsl.Contains(a)) {
			inside = true
		}
	}
	set, ok := FindPortSet(ports)
	switch {
	case len(ips) > 1 || inside:
		r.Kind = CGN
	case ok:
		r.Kind, r.Set, r.Ports, r.Ranges = Shared, &set, set.Count(), set.Ranges()
	default:
		r.Kind, r.Ports = Full, 65535
	}
	return r
}
