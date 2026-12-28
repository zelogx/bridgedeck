// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// 1 と "1" のどちらでも来る。ないときは def。
type flag struct{ set, on bool }

func (f *flag) UnmarshalJSON(b []byte) error {
	s := strings.Trim(string(b), `"`)
	if s != "null" {
		f.set, f.on = true, s == "1" || s == "true"
	}
	return nil
}

func (f flag) or(def bool) bool {
	if f.set {
		return f.on
	}
	return def
}

type fwOptions struct {
	Enable, NFTables flag
	In               string `json:"policy_in"`
	Out              string `json:"policy_out"`
	Forward          string `json:"policy_forward"`
}

// 既定値は pve-firewall 6.0.9 の実装から（書いていない項目は、API の返事に出ない）
func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (p *PVE) rules(ctx context.Context, path string) (n int, err error) {
	var l []struct{ Enable flag }
	_, err = p.do(ctx, http.MethodGet, path+"/firewall/rules", nil, &l)
	for _, r := range l {
		if r.Enable.on {
			n++
		}
	}
	return n, err
}

// Firewall は、このノードの FW の設定を、3 つの段（データセンター、ホスト、ゲスト）から読む。
// 読むだけの権限（PVEAuditor）で足りる。nics は、調べるゲストの NIC。
func (p *PVE) Firewall(ctx context.Context, node string, nics []schema.NIC) (*schema.Firewall, error) {
	var dc, host fwOptions
	base := "/nodes/" + url.PathEscape(node)
	if _, err := p.do(ctx, http.MethodGet, "/cluster/firewall/options", nil, &dc); err != nil {
		return nil, err
	}
	if _, err := p.do(ctx, http.MethodGet, base+"/firewall/options", nil, &host); err != nil {
		return nil, err
	}
	f := &schema.Firewall{
		Enable: dc.Enable.or(false), PolicyIn: or(dc.In, "DROP"), PolicyOut: or(dc.Out, "ACCEPT"), Forward: or(dc.Forward, "ACCEPT"),
		Host: host.Enable.or(true), NFTables: host.NFTables.or(false), Guests: []schema.GuestFirewall{},
	}
	f.ForwardOn = f.NFTables
	var err error
	if f.Rules, err = p.rules(ctx, "/cluster"); err != nil {
		return nil, err
	}
	if f.HostRules, err = p.rules(ctx, base); err != nil {
		return nil, err
	}
	kinds := map[int]string{}
	for _, n := range nics {
		kinds[n.VMID] = map[string]string{"tap": "qemu", "veth": "lxc"}[n.Kind]
	}
	for id, kind := range kinds {
		g, err := p.guestFirewall(ctx, fmt.Sprintf("%s/%s/%d", base, kind, id), f.Enable)
		if err != nil { // 消えたばかりのゲストなど。ほかのゲストの分は返す
			f.Unanswered++
			continue
		}
		g.VMID = id
		f.Guests = append(f.Guests, g)
	}
	slices.SortFunc(f.Guests, func(a, b schema.GuestFirewall) int { return a.VMID - b.VMID })
	return f, nil
}

func (p *PVE) guestFirewall(ctx context.Context, path string, dc bool) (g schema.GuestFirewall, err error) {
	var o fwOptions
	if _, err = p.do(ctx, http.MethodGet, path+"/firewall/options", nil, &o); err != nil {
		return g, err
	}
	var conf map[string]json.RawMessage
	if _, err = p.do(ctx, http.MethodGet, path+"/config?current=1", nil, &conf); err != nil {
		return g, err
	}
	g = schema.GuestFirewall{Enable: o.Enable.or(false), PolicyIn: or(o.In, "DROP"), PolicyOut: or(o.Out, "ACCEPT"), NICs: map[string]bool{}, Active: []string{}}
	if g.Rules, err = p.rules(ctx, path); err != nil {
		return g, err
	}
	for k, v := range conf {
		var s string
		if !netKey.MatchString(k) || json.Unmarshal(v, &s) != nil {
			continue
		}
		on := slices.Contains(strings.Split(s, ","), "firewall=1")
		g.NICs[k] = on
		if on && g.Enable && dc {
			g.Active = append(g.Active, k)
		}
	}
	slices.Sort(g.Active)
	return g, nil
}
