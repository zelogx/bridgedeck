// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package routes は、このホストの経路を読む。変えることはしない。特権はいらない。
// ゲストの中の経路は見えない。
package routes

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// Max は、送る経路の上限。BGP などで多いホストのため
const Max = 200

const (
	rtmsgLen   = 12
	tableLocal = 255
	fraPrio    = 6
)

var kinds = map[byte]string{unix.RTN_UNICAST: "", unix.RTN_BLACKHOLE: "blackhole", unix.RTN_UNREACHABLE: "unreachable", unix.RTN_PROHIBIT: "prohibit", unix.RTN_THROW: "throw"}

// Read は、いまの経路を返す。ホスト自身のアドレスやマルチキャストの分は除く。
func Read() (schema.Routing, error) {
	r := schema.Routing{Routes: []schema.Route{}, Forward4: on("ipv4/ip_forward"), Forward6: on("ipv6/conf/all/forwarding")}
	names := map[int]string{}
	l, err := net.Interfaces()
	if err != nil {
		return r, err
	}
	for _, i := range l {
		names[i.Index] = i.Name
		if i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, ok := a.(*net.IPNet); ok && p.IP.To4() != nil {
				r.Own = append(r.Own, schema.BridgeNet{To: p.IP.String(), Dev: i.Name})
			}
		}
	}
	for _, f := range []byte{unix.AF_INET, unix.AF_INET6} {
		if err := dump(unix.RTM_GETROUTE, unix.RTM_NEWROUTE, f, func(m []byte) { r.Routes = append(r.Routes, route(m, names)...) }); err != nil {
			return r, err
		}
		if err := dump(unix.RTM_GETRULE, unix.RTM_NEWRULE, f, func(m []byte) {
			if extra(m) {
				r.Rules++
			}
		}); err != nil {
			return r, err
		}
	}
	r.On4 = each(r.Routes, r.Forward4, "ipv4/conf/", "/forwarding")
	if !r.Forward6 { // IPv6 は全体の設定が先。0 のときだけ、NIC ごとの force_forwarding（6.17 から）が効く
		r.On6 = each(r.Routes, false, "ipv6/conf/", "/force_forwarding")
	}
	order(&r)
	return r, nil
}

// each は、経路に出てくる NIC のうち、転送が有効なもの。すべて全体の設定と同じなら nil。
func each(l []schema.Route, all bool, dir, file string) (out []string) {
	seen, same := map[string]bool{}, true
	for _, x := range l {
		if x.Dev == "" || seen[x.Dev] || strings.ContainsAny(x.Dev, "/") {
			continue
		}
		seen[x.Dev] = true
		if on(dir + x.Dev + file) {
			out = append(out, x.Dev)
		}
		same = same && on(dir+x.Dev+file) == all
	}
	if same {
		return nil
	}
	slices.Sort(out)
	return out
}

func on(file string) bool {
	b, _ := files.Read("/proc/sys/net", file)
	s := strings.TrimSpace(string(b))
	return s != "" && s != "0"
}

// order は、いつも同じ並びにして、多すぎる分を切る。残すのは main の表と、範囲の広いほうから。
func order(r *schema.Routing) {
	bits := func(x schema.Route) int { p, _ := netip.ParsePrefix(x.To); return p.Bits() }
	slices.SortStableFunc(r.Routes, func(a, b schema.Route) int {
		main := func(x schema.Route) int {
			if x.Table == unix.RT_TABLE_MAIN {
				return 0
			}
			return 1
		}
		return cmp.Or(cmp.Compare(main(a), main(b)), cmp.Compare(a.Table, b.Table), cmp.Compare(bits(a), bits(b)),
			strings.Compare(a.To, b.To), cmp.Compare(a.Metric, b.Metric), strings.Compare(a.Via, b.Via), strings.Compare(a.Dev, b.Dev))
	})
	if len(r.Routes) > Max {
		r.Omitted = len(r.Routes) - Max
		r.Routes = r.Routes[:Max]
	}
}

func dump(ask, want uint16, family byte, each func([]byte)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return err
	}
	req := make([]byte, unix.NLMSG_HDRLEN+rtmsgLen)
	binary.NativeEndian.PutUint32(req, num.U32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], ask)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	req[unix.NLMSG_HDRLEN] = family
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("asking for routes: %w", err)
	}
	buf := make([]byte, 64<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return fmt.Errorf("reading routes: %w", err)
		}
		if done, err := parse(buf[:n], want, each); done || err != nil {
			return err
		}
	}
}

func parse(b []byte, want uint16, each func([]byte)) (done bool, err error) {
	for len(b) >= unix.NLMSG_HDRLEN {
		l := int(binary.NativeEndian.Uint32(b))
		if l < unix.NLMSG_HDRLEN || l > len(b) {
			return true, fmt.Errorf("reading routes: bad message")
		}
		m := b[unix.NLMSG_HDRLEN:l]
		switch binary.NativeEndian.Uint16(b[4:]) {
		case unix.NLMSG_DONE:
			return true, nil
		case unix.NLMSG_ERROR:
			if len(m) >= 4 {
				return true, fmt.Errorf("reading routes: %w", unix.Errno(-binary.NativeEndian.Uint32(m)))
			}
			return true, fmt.Errorf("reading routes: bad message")
		case want:
			if len(m) >= rtmsgLen {
				each(m)
			}
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return false, nil
}

// route は 1 件を読む。次の行き先が複数（ECMP）なら、その数だけ返す。
func route(m []byte, names map[int]string) []schema.Route {
	kind, ok := kinds[m[7]]
	a := attrs(m[rtmsgLen:])
	table := uint32(m[4])
	if t := a[unix.RTA_TABLE]; len(t) == 4 {
		table = binary.NativeEndian.Uint32(t)
	}
	if !ok || table == tableLocal || binary.NativeEndian.Uint32(m[8:])&unix.RTM_F_CLONED != 0 {
		return nil
	}
	dst := netip.IPv4Unspecified()
	if m[0] == unix.AF_INET6 {
		dst = netip.IPv6Unspecified()
	}
	if d, ok := netip.AddrFromSlice(a[unix.RTA_DST]); ok {
		dst = d
	}
	if dst.IsLinkLocalUnicast() { // fe80::/64 は NIC ごとに必ずあり、調べる役に立たない
		return nil
	}
	x := schema.Route{To: netip.PrefixFrom(dst, int(m[1])).String(), Kind: kind, Table: int(table)}
	if p := a[unix.RTA_PRIORITY]; len(p) == 4 {
		x.Metric = int(binary.NativeEndian.Uint32(p))
	}
	if h := a[unix.RTA_MULTIPATH]; len(h) > 0 {
		var out []schema.Route
		for len(h) >= 8 { // len, flags, hops, ifindex
			l := int(binary.NativeEndian.Uint16(h))
			if l < 8 || l > len(h) {
				break
			}
			y := x
			y.Via, y.Dev = gateway(attrs(h[8:l])), names[int(int32(binary.NativeEndian.Uint32(h[4:])))]
			y.Down = h[2]&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0
			out = append(out, y)
			h = h[min((l+3)&^3, len(h)):]
		}
		return out
	}
	x.Via = gateway(a)
	if kind == "" {
		if i := a[unix.RTA_OIF]; len(i) == 4 {
			x.Dev = names[int(int32(binary.NativeEndian.Uint32(i)))]
		}
		x.Down = binary.NativeEndian.Uint32(m[8:])&(unix.RTNH_F_DEAD|unix.RTNH_F_LINKDOWN) != 0
	}
	return []schema.Route{x}
}

func gateway(a map[uint16][]byte) string {
	g := a[unix.RTA_GATEWAY]
	if v := a[unix.RTA_VIA]; len(v) > 2 { // IPv4 の経路で、次が IPv6 のもの
		g = v[2:]
	}
	if ip, ok := netip.AddrFromSlice(g); ok {
		return ip.String()
	}
	return ""
}

// extra は、最初からある 3 つ（local・main・default）のほかの規則か。
func extra(m []byte) bool {
	p := attrs(m[rtmsgLen:])[fraPrio]
	if len(p) != 4 {
		return false // 優先度 0（local）では省かれる
	}
	n := binary.NativeEndian.Uint32(p)
	return n != 0 && n != 32766 && n != 32767
}

func attrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			break
		}
		out[binary.NativeEndian.Uint16(b[2:])&0x3fff] = b[4:l]
		b = b[min((l+3)&^3, len(b)):]
	}
	return out
}
