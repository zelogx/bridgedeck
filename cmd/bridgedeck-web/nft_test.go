// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/nft"
	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestCompare(t *testing.T) {
	rules := func(fwd, in string) *nft.Ruleset {
		return nft.Parse("table inet proxmox-firewall {\nchain forward {\ntype filter hook forward priority filter; policy accept;\n" + fwd + "\n}\n}\n" +
			"table bridge proxmox-firewall-guests {\nmap m {\nelements = { \"veth2i0\" : goto guest-2-in }\n}\nchain vm-in {\ntype filter hook postrouting priority 0; policy accept;\noifname vmap @m\n}\nchain guest-2-in {\n" + in + "\n}\n}\n")
	}
	q := auth.PathQuery{From: netip.MustParseAddr("10.1.0.2"), To: netip.MustParseAddr("10.2.0.2"), Port: 22, Proto: "tcp", Routed: true, Known: true,
		NICs: []schema.NetworkNIC{{Host: "veth1i0", Bridge: "a", IPs: []string{"10.1.0.2"}}, {Host: "veth2i0", Bridge: "b", IPs: []string{"10.2.0.2"}}}}
	for _, c := range []struct {
		name, fwd, in string
		stages        []schema.FirewallStage
		verdict       string
		differs       bool
	}{
		{"設定どおり", "drop", "accept", []schema.FirewallStage{{Hook: "forward", Result: "DROP"}}, "DROP", false},
		{"まだ反映されていない", "accept", "accept", []schema.FirewallStage{{Hook: "forward", Result: "DROP"}}, "ACCEPT", true},
		{"手で足したルール", "ip daddr 10.2.0.2 drop", "accept", nil, "DROP", false},
		{"ゲストの段", "accept", "tcp dport 22 drop", []schema.FirewallStage{{Hook: "in", Result: "REJECT"}}, "DROP", true},
		{"設定で分からないことが、実際のルールで分かる", "drop", "accept", []schema.FirewallStage{{Hook: "forward", Result: "unsure"}}, "DROP", false},
		{"実際のルールが読めないときは、設定のまま", "tcp dport 22 limit rate 3/minute drop", "accept", []schema.FirewallStage{{Hook: "forward", Result: "ACCEPT"}}, "ACCEPT", false},
		{"条件つきの段", "drop", "accept", []schema.FirewallStage{{Hook: "forward", Result: "DROP", Condition: "x"}}, "unsure", false},
	} {
		p := &schema.FirewallPath{Stages: c.stages}
		if c.stages == nil {
			p.Verdict = "ACCEPT" // データセンターの FW が無効
		}
		compare(p, rules(c.fwd, c.in), q)
		differs := false
		for _, s := range p.Stages {
			differs = differs || s.Loaded != nil && strings.Contains(s.Loaded.Differs, "The settings give")
		}
		if p.Verdict != c.verdict || differs != c.differs {
			t.Errorf("%s: %s %v %+v", c.name, p.Verdict, differs, p.Stages)
		}
	}
}

// iptables 版の FW では nft が空。段に Hook が付かないので、設定の DROP を上書きしない
func TestCompareIPTables(t *testing.T) {
	q := auth.PathQuery{From: netip.MustParseAddr("10.1.0.2"), To: netip.MustParseAddr("10.2.0.2"), Port: 22, Proto: "tcp", Routed: true, Known: true,
		NICs: []schema.NetworkNIC{{Host: "veth2i0", Bridge: "b", IPs: []string{"10.2.0.2"}}}}
	p := &schema.FirewallPath{Stages: []schema.FirewallStage{{Where: "guest 2", Result: "DROP"}}}
	if compare(p, nft.Parse(""), q); p.Verdict != "DROP" || p.Stages[0].Loaded != nil {
		t.Errorf("%+v", p)
	}
}

func TestInside(t *testing.T) {
	r := &schema.Routing{Routes: []schema.Route{{To: "0.0.0.0/0", Via: "192.0.2.254", Dev: "vmbr0"}, {To: "192.0.2.0/24", Dev: "vmbr0"}, {To: "10.1.0.0/24", Dev: "vnetpj01"}}}
	l := []schema.Bridge{{Name: "vmbr0", Type: "linux-bridge", Uplinks: []string{"ens18"}}, {Name: "vnetpj01", Type: "linux-bridge"}}
	for ip, want := range map[string]bool{"10.1.0.9": true, "192.0.2.9": false, "198.51.100.1": false} {
		if inside(netip.MustParseAddr(ip), l, r) != want {
			t.Error(ip)
		}
	}
	for name, want := range map[string]bool{"vnetpj01": true, "vmbr0": false, "": false, "none": false} {
		if closed(name, l) != want {
			t.Error(name)
		}
	}
	for x, want := range map[[2]string]bool{{"10.1.0.9", "10.1.0.200"}: true, {"10.1.0.9", "10.0.0.9"}: false, {"10.1.0.9", "8.8.8.8"}: false, {"2001:db8::1", "2001:db8::9"}: true, {"2001:db8::1", "2001:db8:0:1::1"}: false, {"10.1.0.9", "2001:db8::1"}: false} {
		if near(netip.MustParseAddr(x[0]), netip.MustParseAddr(x[1])) != want {
			t.Error(x)
		}
	}
	// vmbr1 は、外への口も、ホストの IP もない（ルーターの VM の内側など）。経路がないので、相手のゲストから考える
	l = append(l, schema.Bridge{Name: "vmbr1", Type: "linux-bridge"})
	at := func(ip netip.Addr) string {
		return map[string]string{"10.0.0.1": "vmbr1", "10.0.0.2": "vmbr1", "192.0.2.7": "vmbr0", "10.1.0.1": "vnetpj01"}[ip.String()]
	}
	for _, c := range [][3]string{
		{"10.0.0.1", "10.0.0.200", "10.0.0.200"}, {"10.0.0.200", "10.0.0.1", "10.0.0.200"}, {"10.0.0.1", "10.0.0.2", ""}, {"10.0.0.1", "8.8.8.8", ""},
		{"192.0.2.7", "192.0.2.99", ""}, {"10.1.0.1", "10.1.0.99", "10.1.0.99"}, {"8.8.8.8", "10.1.0.99", "10.1.0.99"}, {"8.8.8.8", "8.8.4.4", ""},
	} {
		if x := unseen(netip.MustParseAddr(c[0]), netip.MustParseAddr(c[1]), at, l, r); x != c[2] {
			t.Error(c, x)
		}
	}
	// 止まると分かっていれば、だれの IP か分からなくても、答えは変わらない
	for _, c := range [][2]string{{"ACCEPT", "unsure"}, {"DROP", "DROP"}} {
		p := &schema.FirewallPath{Unseen: "10.1.0.9", Stages: []schema.FirewallStage{{Result: c[0]}}}
		if auth.Decide(p); p.Verdict != c[1] {
			t.Error(c, p.Verdict)
		}
	}
}

func TestStopAt(t *testing.T) {
	st := func(where, hook, result, cond string) schema.FirewallStage {
		return schema.FirewallStage{Where: where, Hook: hook, Result: result, Condition: cond}
	}
	for _, c := range []struct {
		verdict, want string
		stages        []schema.FirewallStage
	}{
		{"DROP", "out", []schema.FirewallStage{st("guest 1 net0, out", "", "REJECT", ""), st("this host, forward", "forward", "DROP", "")}},
		{"DROP", "host", []schema.FirewallStage{st("guest 1 net0, out", "out", "ACCEPT", ""), st("this host, forward", "forward", "DROP", "")}},
		{"DROP", "in", []schema.FirewallStage{st("this host, forward", "forward", "DROP", "x"), st("guest 2 net0, in", "in", "DROP", "")}},
		{"DROP", "in", []schema.FirewallStage{st("loaded nftables rules, into the guest", "in", "DROP", "")}},
		{"unsure", "", []schema.FirewallStage{st("this host, forward", "forward", "DROP", "x")}},
		{"ACCEPT", "", nil},
	} {
		if x := stopAt(&schema.FirewallPath{Verdict: c.verdict, Stages: c.stages}); x.At != c.want {
			t.Errorf("%+v: %q", c, x.At)
		}
	}
}
