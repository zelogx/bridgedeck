// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/zelogx/bridgedeck/internal/bridge"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const (
	maxMTUs = 1024
	mtuKeep = 10 * time.Minute
)

type seenMTU struct {
	mtu int
	at  time.Time
}

// guestMTU は、SYN の MSS から、送ったゲストの MTU を求める。MSS がなければ 0。
func guestMTU(s schema.SYN) int {
	b, err := hex.DecodeString(s.Opts)
	if err != nil {
		return 0
	}
	for len(b) > 0 {
		switch {
		case b[0] == 0:
			return 0
		case b[0] == 1:
			b = b[1:]
			continue
		case len(b) < 2 || b[1] < 2 || int(b[1]) > len(b):
			return 0
		case b[0] == 2 && b[1] == 4:
			mss := int(b[2])<<8 | int(b[3])
			if s.V6 {
				return mss + 60
			}
			return mss + 40
		}
		b = b[b[1]:]
	}
	return 0
}

// learnMTUs は、IP ごとに覚える。途中のルーターが MSS を小さく書き換えることがあるので、10 分の間の大きいほうを残す。
// h.mu を持って呼ぶ
func (h *hub) learnMTUs(l []schema.SYN, now time.Time) {
	for _, s := range l {
		m := guestMTU(s)
		p, had := h.mtus[s.Src]
		if m == 0 || !had && len(h.mtus) >= maxMTUs {
			continue
		}
		if m >= p.mtu || now.Sub(p.at) > mtuKeep {
			if h.mtus == nil {
				h.mtus = map[string]seenMTU{}
			}
			h.mtus[s.Src] = seenMTU{m, now}
		}
	}
	for ip, x := range h.mtus {
		if now.Sub(x.at) > 6*mtuKeep {
			delete(h.mtus, ip)
		}
	}
}

// links は、NIC とつなぎ先の一覧、MTU のずれを作る。
func (h *hub) links(ctx context.Context, sys string) ([]schema.NetworkNIC, []schema.Bridge, []schema.MTUMismatch) {
	var own struct{ Data schema.Neighbors }
	h.mu.Lock()
	nics := slices.Clone(h.nicList)
	if h.owners != nil {
		_ = json.Unmarshal(h.owners, &own)
	}
	quiet := h.quiet                             // 中身は書き換えない
	addrs, seen := h.addrList, map[string]bool{} // PVE に聞いた分。通信でほかのゲストの IP だと分かったものは足さない
	for _, o := range own.Data.Neighbors {
		seen[o.IP] = true
	}
	mtus := map[string]int{}
	for ip, x := range h.mtus {
		mtus[ip] = x.mtu
	}
	gws := map[string]string{} // ブリッジ → 分かっているゲートウェイ
	var ex struct{ Data schema.ExitsSnapshot }
	if h.exits != nil && json.Unmarshal(h.exits, &ex) == nil {
		for _, e := range ex.Data.Exits {
			gws[e.Bridge] = cmp.Or(e.Gateway, e.IP)
		}
	}
	h.mu.Unlock()
	zones, _ := h.zones(ctx) // SDN が読めなくても、ほかは出す
	out, bridges, bad := []schema.NetworkNIC{}, []schema.Bridge{}, []schema.MTUMismatch{}
	at := map[string]int{}
	for _, n := range nics {
		x := schema.NetworkNIC{VMID: n.VMID, NIC: n.NIC, Host: n.Name, Bridge: n.Bridge, IPs: []string{}}
		for _, o := range own.Data.Neighbors {
			if o.VMID != n.VMID || o.NIC != n.NIC {
				continue
			}
			x.MTU = max(x.MTU, mtus[o.IP])
			if len(x.IPs) < maxIPs {
				x.IPs = append(x.IPs, o.IP)
			}
		}
		gateway := ""
		for _, a := range addrs {
			if a.VMID == n.VMID && a.NIC == n.NIC {
				gateway = a.Gateway
				for _, ip := range a.IPs {
					if len(x.IPs) < maxIPs && !slices.Contains(x.IPs, ip) && !seen[ip] {
						x.IPs = append(x.IPs, ip)
					}
				}
			}
		}
		for _, q := range quiet {
			if q.VMID == n.VMID && q.NIC == n.NIC {
				q.Gateway = q.IP == gateway || gws[n.Bridge] == q.IP
				x.Silent = append(x.Silent, q)
			}
		}
		out = append(out, x)
		if n.Bridge == "" {
			continue
		}
		if _, ok := at[n.Bridge]; !ok {
			b := bridge.Read(sys, n.Bridge, n.Named)
			b.Zone, b.ZoneType = zones[n.Bridge].Name, zones[n.Bridge].Type
			b.Notes = bridge.Notes(b)
			at[n.Bridge] = b.MTU
			bridges = append(bridges, b)
		}
		if m := at[n.Bridge]; m > 0 && x.MTU > m {
			bad = append(bad, schema.MTUMismatch{VMID: n.VMID, NIC: n.NIC, GuestMTU: x.MTU, Bridge: n.Bridge, BridgeMTU: m,
				Meaning: fmt.Sprintf("The guest uses an MTU of %d, but its network carries only %d. Connections open, but some transfers hang while others work, depending on their size, on offload settings (TSO/GSO) and on the MTU of the other end. One successful download does not rule this out. Set the MTU inside the guest to %d.", x.MTU, m, m)})
		}
	}
	return out, bridges, bad
}

const kindEvery = 3 * time.Second

// watchKinds は、つなぎ先の種類と経路を、見ている人がいる間だけ調べ、変わったら画面に送る。
func (h *hub) watchKinds(ctx context.Context, sys string) {
	var last []byte
	tick := time.NewTicker(kindEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		h.mu.Lock()
		want := len(h.browsers) > 0 && h.nics != nil
		h.mu.Unlock()
		if !want {
			continue
		}
		x := h.bridgeKinds(ctx, sys)
		now, _ := json.Marshal(x)
		h.mu.Lock()
		if h.nics != nil && (h.kinds == nil || !bytes.Equal(now, last)) {
			last, h.kinds = now, envelope("bridges.snapshot", x)
			h.send(h.kinds)
		}
		h.mu.Unlock()
	}
}

func (h *hub) bridgeKinds(ctx context.Context, sys string) schema.BridgesSnapshot {
	_, l, _ := h.links(ctx, sys)
	h.mu.Lock()
	r := h.routing // 中身は書き換えない
	h.mu.Unlock()
	out := schema.BridgesSnapshot{Bridges: []schema.BridgeKind{}, Routes: []schema.BridgeNet{}}
	has := map[string]bool{}
	for _, b := range l {
		has[b.Name] = true
	}
	onLink := map[string]bool{}
	if r != nil {
		for _, x := range r.Routes {
			p, err := netip.ParsePrefix(x.To)
			if err != nil || !p.Addr().Is4() || x.Table != 254 || x.Kind != "" || x.Down || x.Dev == "" {
				continue
			}
			out.Routes = append(out.Routes, schema.BridgeNet{To: x.To, Dev: x.Dev})
			onLink[x.Dev] = onLink[x.Dev] || x.Via == "" && p.Bits() > 0
			if !has[x.Dev] { // ゲストのいないブリッジも、相手の置き場所になる
				has[x.Dev] = true
				if b := bridge.Read(sys, x.Dev, false); b.Type != "unknown" {
					l = append(l, b)
				}
			}
		}
	}
	own := map[string][]string{}
	if r != nil {
		for _, a := range r.Own {
			own[a.Dev] = append(own[a.Dev], a.To)
		}
	}
	for _, b := range l {
		out.Bridges = append(out.Bridges, schema.BridgeKind{Name: b.Name, Type: b.Type, VLANAware: b.VLANAware, VXLAN: b.VXLAN, Uplinks: b.Uplinks,
			Zone: b.Zone, ZoneType: b.ZoneType, IPs: own[b.Name], Routed: onLink[b.Name] && r.Forwards(b.Name, false)})
	}
	return out
}
