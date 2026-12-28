// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package diagnose

import (
	"net/netip"
	"slices"

	"github.com/zelogx/bridgedeck/internal/bridge"
	"github.com/zelogx/bridgedeck/internal/schema"
)

// Between は、別々のネットワークにいる 2 つのゲストの間で止まったものに、ホストの経路を添える。
// 同じつなぎ先にいるなら、経路は関係しないので何もしない。
func Between(d *schema.Diagnosis, nics []schema.NIC, r *schema.Routing) {
	for i := range d.Problems {
		x := &d.Problems[i]
		dst, err := netip.ParseAddr(x.Dst)
		if n := len(x.Path); n > 0 { // NAT の後の宛先
			if a, err2 := netip.ParseAddrPort(x.Path[n-1].Dst); err2 == nil {
				dst, err = a.Addr(), nil
			}
		}
		if x.Kind != "not_delivered" || x.To == 0 {
			continue
		}
		var from string
		var to []string
		for _, n := range nics {
			if n.VMID == x.At && n.NIC == x.NIC {
				from = n.Bridge
			}
			if n.VMID == x.To && n.Bridge != "" {
				to = append(to, n.Bridge)
			}
		}
		if from == "" || len(to) == 0 || slices.Contains(to, from) {
			continue
		}
		if !slices.ContainsFunc(to, func(t string) bool { return !bridge.Tenant(t) }) && bridge.Tenant(from) {
			x.Tenants = append([]string{from}, to...)
		}
		if r == nil || err != nil {
			continue
		}
		dst = dst.Unmap()
		b := &schema.HostPath{Forwarding: r.Forwards(from, dst.Is6()), IPv6: dst.Is6()}
		b.Route, b.Sure = lookup(dst, r)
		x.Between = b
	}
}

// lookup は、main の表から、いちばん細かい経路を選ぶ。別の表が関わるときや、省いた経路があるときは決めつけない。
func lookup(dst netip.Addr, r *schema.Routing) (*schema.Route, bool) {
	sure := r.Rules == 0 && r.Omitted == 0
	var best *schema.Route
	bits := -1
	for i, x := range r.Routes {
		p, err := netip.ParsePrefix(x.To)
		if x.Table != 254 {
			sure = false
			continue
		}
		if err != nil || x.Down || !p.Contains(dst) {
			continue
		}
		if p.Bits() > bits || p.Bits() == bits && x.Metric < best.Metric {
			best, bits = &r.Routes[i], p.Bits()
		}
	}
	return best, sure
}

// HostRoutes は、guest（bridge の先のゲストの IP）と other の間を、このホストがルーターとして中継するか。
// known が false なら、分からない（別の表が関わる、経路をまだ読めていない、など）。
func HostRoutes(guest netip.Addr, bridge string, other netip.Addr, r *schema.Routing) (yes, known bool) {
	if r == nil || bridge == "" {
		return false, false
	}
	if !r.Forwards(bridge, guest.Is6()) {
		return false, true
	}
	way, sure := lookup(other, r)
	gate := slices.ContainsFunc(r.Routes, func(x schema.Route) bool { // ホストも、そのブリッジの網に足がある
		p, err := netip.ParsePrefix(x.To)
		return err == nil && x.Dev == bridge && x.Via == "" && x.Kind == "" && p.Bits() > 0 && p.Contains(guest)
	})
	return gate && way != nil && way.Kind == "" && way.Dev != bridge, sure
}
