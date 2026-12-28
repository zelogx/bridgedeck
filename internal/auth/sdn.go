// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"net/http"
)

// Zone は、SDN のゾーンの名前と種類。
type Zone struct{ Name, Type string }

// VNets は、SDN の VNet → ゾーン。SDN を使っていなければ空。
func (p *PVE) VNets(ctx context.Context) (map[string]Zone, error) {
	var zones []struct{ Zone, Type string }
	if _, err := p.do(ctx, http.MethodGet, "/cluster/sdn/zones", nil, &zones); err != nil {
		return nil, err
	}
	var vnets []struct{ VNet, Zone string }
	if _, err := p.do(ctx, http.MethodGet, "/cluster/sdn/vnets", nil, &vnets); err != nil {
		return nil, err
	}
	types := map[string]string{}
	for _, z := range zones {
		types[z.Zone] = z.Type
	}
	out := map[string]Zone{}
	for _, v := range vnets {
		out[v.VNet] = Zone{v.Zone, types[v.Zone]}
	}
	return out, nil
}
