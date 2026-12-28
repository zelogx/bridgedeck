// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// console は、ゲストの管理画面を開くときの道。画面の案内と、bridgedeck tunnel が使う。
// 本当に開けるかは試していない（ここからは、つなぎに行かない）。
type console struct {
	VMID   int    `json:"vmid"`
	IP     string `json:"ip"`
	Bridge string `json:"bridge"`
	Direct bool   `json:"direct"` // 物理ポートのあるネットワークにいるので、PC からそのまま開けそう
	Host   bool   `json:"host"`   // PVE のホストが、同じネットワークに IP を持つ
	Via    []int  `json:"via"`    // 同じつなぎ先にいる CT。ホストが届かないとき、この中を通る
}

// consoles は、ゲストの IPv4 ごとに 1 つ。ホストの既定の経路がない側（ルーターなら LAN 側のことが多い）を先に並べる。
func consoles(n schema.Network) []console {
	uplink, outside, near := map[string]bool{}, map[string]bool{}, map[string][]netip.Prefix{}
	for _, b := range n.Bridges {
		uplink[b.Name] = len(b.Uplinks) > 0 || b.Type == "open-vswitch"
	}
	if n.Routing != nil {
		for _, r := range n.Routing.Routes {
			p, err := netip.ParsePrefix(r.To)
			switch {
			case err != nil || r.Kind != "":
			case p.Bits() == 0:
				outside[r.Dev] = true
			case r.Via == "":
				near[r.Dev] = append(near[r.Dev], p)
			}
		}
	}
	out := []console{}
	for _, x := range n.NICs {
		for _, s := range x.IPs {
			ip, err := netip.ParseAddr(s)
			if err != nil || !ip.Is4() || x.Bridge == "" {
				continue
			}
			c := console{VMID: x.VMID, IP: s, Bridge: x.Bridge, Direct: uplink[x.Bridge], Via: []int{}}
			c.Host = slices.ContainsFunc(near[x.Bridge], func(p netip.Prefix) bool { return p.Contains(ip) })
			for _, y := range n.NICs {
				if y.Bridge == x.Bridge && y.VMID != x.VMID && strings.HasPrefix(y.Host, "veth") && !slices.Contains(c.Via, y.VMID) {
					c.Via = append(c.Via, y.VMID)
				}
			}
			out = append(out, c)
		}
	}
	slices.SortStableFunc(out, func(a, b console) int {
		far := func(c console) int {
			if outside[c.Bridge] {
				return 1
			}
			return 0
		}
		return cmp.Or(cmp.Compare(a.VMID, b.VMID), cmp.Compare(far(a), far(b)))
	})
	return out
}

func (h *hub) listConsoles(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
	defer cancel()
	l := consoles(h.describe(ctx))
	id := r.URL.Query().Get("vmid")
	if id == "" {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(l)
		return
	}
	w.Header().Set("Content-Type", "text/plain") // シェルから読む形: IP、ホストが届くか、通れる CT
	for _, c := range l {
		if strconv.Itoa(c.VMID) != id {
			continue
		}
		via := "-"
		if len(c.Via) > 0 {
			via = strings.Trim(strings.ReplaceAll(fmt.Sprint(c.Via), " ", ","), "[]")
		}
		fmt.Fprintln(w, c.IP, map[bool]string{true: "host", false: "-"}[c.Host], via)
	}
}
