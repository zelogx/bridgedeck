// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// MSL Setup 2.1.4 が作るものと同じ形のルール
func mslRules() map[string]string {
	return map[string]string{
		"/cluster/firewall/options": `{"enable":1}`, "/nodes/n/firewall/options": `{"enable":1,"nftables":1}`, "/nodes/n/firewall/rules": `[]`,
		"/cluster/firewall/rules": `[
			{"pos":0,"type":"forward","action":"ACCEPT","source":"+sdn/vnetpj01-all","dest":"+sdn/vnetpj01-all","enable":1,"comment":"MSLSetup Allow intra-vnet PJ01"},
			{"pos":1,"type":"forward","action":"ACCEPT","source":"+dc/devpjs","dest":"192.0.2.53","dport":"53","proto":"udp","enable":1,"comment":"MSLSetup Allow DNS UDP"},
			{"pos":2,"type":"forward","action":"DROP","source":"+dc/devpjs","dest":"+dc/all_private_ip","enable":1,"comment":"MSLSetup Drop devpjs to all private networks"},
			{"pos":3,"type":"forward","action":"DROP","source":"+sdn/vnetpj01-all","enable":0,"comment":"MSLSetup Disallow internet access for PJ01"},
			{"pos":4,"type":"in","action":"ACCEPT","proto":"tcp","dport":"8006","enable":1,"comment":"secret words"}]`,
		"/cluster/firewall/ipset":                      `[{"name":"devpjs"},{"name":"all_private_ip"}]`,
		"/cluster/firewall/ipset/devpjs":               `[{"cidr":"10.1.0.0/24"},{"cidr":"10.2.0.0/24"}]`,
		"/cluster/firewall/ipset/all_private_ip":       `[{"cidr":"10.0.0.0/8"},{"cidr":"dc/home"},{"cidr":"10.9.0.0/16","nomatch":1}]`,
		"/cluster/firewall/aliases":                    `[{"name":"home","cidr":"192.0.2.0/24"}]`,
		"/cluster/sdn/vnets":                           `[{"vnet":"vnetpj01"},{"vnet":"vnetpj02"}]`,
		"/cluster/sdn/vnets/vnetpj01/subnets":          `[{"cidr":"10.1.0.0/24","gateway":"10.1.0.254"}]`,
		"/cluster/sdn/vnets/vnetpj01/firewall/options": `{}`,
		"/nodes/n/qemu/1/firewall/options":             `{}`, "/nodes/n/qemu/1/config": `{"net0":"virtio=x,bridge=vnetpj01"}`, "/nodes/n/qemu/1/firewall/rules": `[]`,
		"/nodes/n/lxc/2/firewall/options": `{}`, "/nodes/n/lxc/2/config": `{"net0":"name=eth0,bridge=vnetpj02"}`, "/nodes/n/lxc/2/firewall/rules": `[]`,
	}
}

func TestFirewallPath(t *testing.T) {
	data := mslRules()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := data[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		if !ok {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"data":` + b + `}`))
	}))
	defer srv.Close()
	p := &PVE{base: srv.URL}
	nics := []schema.NetworkNIC{{VMID: 1, NIC: "net0", Host: "tap1i0", Bridge: "vnetpj01", IPs: []string{"10.1.0.2"}}, {VMID: 2, NIC: "net0", Host: "veth2i0", Bridge: "vnetpj02", IPs: []string{"10.2.0.2"}}, {VMID: 1, NIC: "net1", Host: "tap1i1", Bridge: "vnetpj01", IPs: []string{"10.1.0.3"}}}
	ask := func(from, to, proto string, port uint16, routed, known bool) *schema.FirewallPath {
		t.Helper()
		x, err := p.FirewallPath(context.Background(), "n", PathQuery{From: netip.MustParseAddr(from), To: netip.MustParseAddr(to), Proto: proto, Port: port, NICs: nics, Routed: routed, Known: known})
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	want := func(name string, x *schema.FirewallPath, verdict string, shown int) {
		t.Helper()
		n := 0
		for _, s := range x.Stages {
			n += len(s.Rules)
		}
		if x.Verdict != verdict || n != shown {
			b, _ := json.MarshalIndent(x, "", " ")
			t.Errorf("%s: %s のはず\n%s", name, verdict, b)
		}
	}
	x := ask("10.1.0.2", "10.2.0.2", "tcp", 22, true, true)
	want("テナントの間", x, "DROP", 1)
	if b, _ := json.Marshal(x); strings.Contains(string(b), "comment") || strings.Contains(string(b), "Drop devpjs") || !x.Stages[0].Rules[0].MSL || x.Stages[0].Others != 2 || !strings.Contains(x.By, "datacenter rule 2") || len(x.Skipped) != 2 {
		t.Errorf("%s", b)
	}
	want("LAN へ（エイリアス）", ask("10.1.0.2", "192.0.2.9", "tcp", 80, true, true), "DROP", 1)
	want("許された DNS", ask("10.1.0.2", "192.0.2.53", "udp", 53, true, true), "ACCEPT", 1)
	want("DNS のサーバーの別のポート", ask("10.1.0.2", "192.0.2.53", "tcp", 53, true, true), "DROP", 1)
	want("ポートを言わない", ask("10.1.0.2", "192.0.2.53", "udp", 0, true, true), "unsure", 2)
	want("除外された網", ask("10.1.0.2", "10.9.0.1", "tcp", 80, true, true), "ACCEPT", 0)
	want("インターネットへ", ask("10.1.0.2", "198.51.100.1", "tcp", 443, true, true), "ACCEPT", 0)
	want("外からテナントへ", ask("198.51.100.1", "10.2.0.2", "tcp", 443, true, true), "ACCEPT", 0)
	want("同じテナントの中", ask("10.1.0.2", "10.1.0.3", "tcp", 22, false, true), "ACCEPT", 1)
	want("中継するか分からない", ask("10.1.0.2", "10.2.0.2", "tcp", 22, false, false), "unsure", 1)
	want("ほかのノードが中継", ask("10.1.0.2", "10.2.0.2", "tcp", 22, false, true), "ACCEPT", 0)

	data["/nodes/n/firewall/rules"] = `[{"pos":0,"type":"forward","action":"ACCEPT","source":"10.1.0.2","macro":"SSH","enable":1}]`
	want("ホストの段が先に効く", ask("10.1.0.2", "10.2.0.2", "tcp", 22, true, true), "ACCEPT", 1)
	want("マクロのポートが違う", ask("10.1.0.2", "10.2.0.2", "tcp", 80, true, true), "DROP", 1)
	data["/nodes/n/firewall/rules"] = `[{"pos":0,"type":"group","action":"g","enable":1}]`
	data["/cluster/firewall/groups/g"] = `[{"pos":0,"type":"forward","action":"REJECT","dest":"10.2.0.1-10.2.0.9","proto":"tcp","dport":"20:25,80","enable":1}]`
	want("セキュリティグループ", ask("10.1.0.2", "10.2.0.2", "tcp", 22, true, true), "REJECT", 1)
	delete(data, "/cluster/firewall/groups/g")
	want("読めないグループ", ask("10.1.0.2", "198.51.100.1", "tcp", 22, true, true), "unsure", 0)
	data["/nodes/n/firewall/rules"] = `[]`

	data["/nodes/n/lxc/2/config"], data["/nodes/n/lxc/2/firewall/options"] = `{"net0":"name=eth0,bridge=vnetpj02,firewall=1"}`, `{"enable":1}`
	want("ゲストの既定の DROP", ask("198.51.100.1", "10.2.0.2", "tcp", 443, true, true), "DROP", 0)
	data["/nodes/n/lxc/2/firewall/rules"] = `[{"pos":0,"type":"in","action":"ACCEPT","iface":"net1","enable":1},{"pos":1,"type":"in","action":"ACCEPT","macro":"Web","iface":"net0","enable":1}]`
	want("ゲストの許可", ask("198.51.100.1", "10.2.0.2", "tcp", 443, true, true), "ACCEPT", 1)
	data["/nodes/n/lxc/2/firewall/rules"] = `[{"pos":0,"type":"in","action":"REJECT","proto":"tcp","dport":"8000:8100","enable":1}]`
	want("nftables 版では、入る向きの REJECT は DROP になる", ask("198.51.100.1", "10.2.0.2", "tcp", 8080, true, true), "DROP", 1)
	data["/nodes/n/firewall/options"] = `{"enable":1}`
	want("iptables 版の REJECT", ask("198.51.100.1", "10.2.0.2", "tcp", 8080, true, true), "REJECT", 1)
	data["/nodes/n/lxc/2/firewall/rules"] = `[{"pos":1,"type":"in","action":"ACCEPT","macro":"Web","iface":"net0","enable":1}]`
	want("iptables 版では、forward は効かない", ask("10.1.0.2", "10.2.0.2", "tcp", 80, true, true), "ACCEPT", 1)
	data["/cluster/firewall/options"] = `{}`
	want("無効", ask("10.1.0.2", "10.2.0.2", "tcp", 22, true, true), "ACCEPT", 0)
	delete(data, "/cluster/firewall/options")
	if _, err := p.FirewallPath(context.Background(), "n", PathQuery{}); err == nil {
		t.Error("設定が読めないのに、答えを出した")
	}
}
