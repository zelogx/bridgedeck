// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package nft

import (
	"net/netip"
	"strings"
	"testing"
)

// proxmox-firewall 9.2 が作るもの（本物の PVE で採取）から、形を保って短くしたもの
const sample = `table inet proxmox-firewall {
	set v4-dc/devpjs {
		type ipv4_addr
		flags interval
		auto-merge
		elements = { 10.1.0.0/24, 10.2.0.0/24,
			     10.3.0.0-10.3.0.99 }
	}
	set v4-dc/devpjs-nomatch {
		type ipv4_addr
		flags interval
	}
	set v4-dc/private {
		type ipv4_addr
		elements = { 10.0.0.0/8, 192.0.2.0/24 }
	}
	map bridge-map {
		type ifname : verdict
	}
	chain input {
		type filter hook input priority filter; policy accept;
		drop
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ct state vmap { invalid : jump invalid-conntrack, established : accept, related : accept }
		jump host-forward
		jump cluster-forward
	}
	chain invalid-conntrack {
		drop
	}
	chain host-forward {
	}
	chain cluster-forward {
		udp dport 53 ip saddr @v4-dc/devpjs ip saddr != @v4-dc/devpjs-nomatch ip daddr 192.0.2.53 accept
		ip6 saddr 2001:db8::/32 drop
		ip saddr @v4-dc/devpjs ip saddr != @v4-dc/devpjs-nomatch ip daddr @v4-dc/private drop comment "secret note"
		accept
	}
}
table bridge proxmox-firewall-guests {
	map vm-map-in {
		typeof oifname : verdict
		elements = { "veth3i0" : goto guest-3-in, "tap4i0" : goto guest-4-in }
	}
	map vm-map-out {
		typeof iifname : verdict
		elements = { "veth3i0" : goto guest-3-out }
	}
	chain allow-dhcp-in {
		udp sport . udp dport { 547 . 546, 67 . 68 } accept
	}
	chain allow-icmp {
		icmp type { destination-unreachable, time-exceeded } accept
	}
	chain pre-vm-in {
		meta protocol != arp ct state vmap { established : accept, related : accept }
		meta protocol arp accept
	}
	chain vm-in {
		type filter hook postrouting priority 0; policy accept;
		jump allow-icmp
		oifname vmap @vm-map-in
	}
	chain vm-out {
		type filter hook prerouting priority 0; policy accept;
		iifname vmap @vm-map-out
	}
	chain guest-3-in {
		jump pre-vm-in
		jump allow-dhcp-in
		ct mark set 0x00000003
		tcp dport 8000-8100 drop
		tcp dport { 80, 443 } ip saddr 10.1.0.0/28 counter packets 5 bytes 300 accept
		tcp dport 22 limit rate 3/minute accept
		drop
	}
	chain guest-3-out {
		iifname . ether saddr != { "veth3i0" . 02:00:00:00:00:01 } drop
		accept
	}
	chain guest-4-in {
		meta l4proto { icmp, tcp } reject with tcp reset
		accept
	}
}
`

func TestWalk(t *testing.T) {
	inet, br := []string{"inet", "ip", "ip6"}, []string{"bridge"}
	own := sample + `table ip mine {
	chain f {
		type filter hook forward priority filter - 10; policy drop;
		ip daddr 203.0.113.0/24 drop
		iifname "vnetpj09" jump deep
		accept
	}
	chain deep {
		tcp dport ssh drop
		return
	}
}
`
	for _, c := range []struct {
		name, rules, hook string
		fam               []string
		from, to, proto   string
		port              uint16
		in, out           string
		want              string
		lines             int
	}{
		{"テナントの間", sample, "forward", inet, "10.1.0.2", "10.2.0.2", "tcp", 22, "a", "b", "drop", 1},
		{"範囲で書いた送信元", sample, "forward", inet, "10.3.0.50", "10.2.0.2", "tcp", 22, "", "", "drop", 1},
		{"範囲の外", sample, "forward", inet, "10.3.0.150", "10.2.0.2", "tcp", 22, "", "", "accept", 1},
		{"許された DNS", sample, "forward", inet, "10.1.0.2", "192.0.2.53", "udp", 53, "", "", "accept", 1},
		{"ポートを言わない", sample, "forward", inet, "10.1.0.2", "192.0.2.53", "udp", 0, "", "", "unsure", 2},
		{"外へ", sample, "forward", inet, "10.1.0.2", "198.51.100.1", "tcp", 443, "", "", "accept", 1},
		{"IPv6", sample, "forward", inet, "2001:db8::1", "2001:db8:1::1", "tcp", 443, "", "", "drop", 1},
		{"ゲストの許可", sample, "postrouting", br, "10.1.0.2", "10.1.0.3", "tcp", 443, "", "veth3i0", "accept", 1},
		{"ゲストの既定", sample, "postrouting", br, "10.1.0.200", "10.1.0.3", "tcp", 443, "", "veth3i0", "drop", 1},
		{"入る向きの REJECT は drop", sample, "postrouting", br, "10.1.0.2", "10.1.0.3", "tcp", 8080, "", "veth3i0", "drop", 1},
		{"読めない条件", sample, "postrouting", br, "10.1.0.2", "10.1.0.3", "tcp", 22, "", "veth3i0", "unsure", 2},
		{"DHCP と取り違えない", sample, "postrouting", br, "10.1.0.2", "10.1.0.3", "udp", 53, "", "veth3i0", "drop", 1},
		{"reject", sample, "postrouting", br, "10.1.0.2", "10.1.0.4", "tcp", 80, "", "tap4i0", "reject", 1},
		{"FW のないゲスト", sample, "postrouting", br, "10.1.0.2", "10.1.0.5", "tcp", 80, "", "tap5i0", "accept", 0},
		{"送り出す側", sample, "prerouting", br, "10.1.0.3", "10.1.0.5", "tcp", 80, "veth3i0", "", "accept", 1},
		{"手で足した表が先に止める", own, "forward", inet, "10.1.0.2", "203.0.113.9", "tcp", 443, "", "", "drop", 1},
		{"手で足した表を通っても、PVE が止める", own, "forward", inet, "10.1.0.2", "10.2.0.2", "tcp", 443, "vnetpj01", "", "drop", 2},
		{"名前で書いたポート", own, "forward", inet, "10.1.0.2", "198.51.100.1", "tcp", 22, "vnetpj09", "", "unsure", 3},
		{"壊れたもの", "table inet x {\n chain f {\n type filter hook forward priority 0; policy accept;\n jump nothing\n }\n}\n}}{", "forward", inet, "10.1.0.2", "10.2.0.2", "tcp", 1, "", "", "unsure", 0},
	} {
		r := Parse(c.rules).Walk(c.hook, c.fam, Query{From: netip.MustParseAddr(c.from), To: netip.MustParseAddr(c.to), Proto: c.proto, Port: c.port, In: c.in, Out: c.out})
		if r.Action != c.want || len(r.Lines) != c.lines || strings.Contains(strings.Join(r.Lines, ""), "secret") {
			t.Errorf("%s: %+v", c.name, r)
		}
	}
	if r := Parse("").Walk("forward", inet, Query{}); r.Found || r.Action != "accept" {
		t.Error(r)
	}
}

func TestLoop(t *testing.T) {
	r := Parse("table inet x {\nchain f {\ntype filter hook forward priority 0; policy accept;\njump a\n}\nchain a {\njump b\njump b\n}\nchain b {\njump a\njump a\n}\n}")
	if x := r.Walk("forward", []string{"inet"}, Query{From: netip.MustParseAddr("10.0.0.1"), Proto: "tcp"}); x.Action != "unsure" {
		t.Error(x)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample)
	f.Fuzz(func(t *testing.T, s string) {
		q := Query{From: netip.MustParseAddr("10.1.0.2"), To: netip.MustParseAddr("10.2.0.2"), Proto: "tcp", Port: 22, In: "a", Out: "veth3i0", InBridge: "a", OutBrg: "b"}
		for _, h := range []string{"forward", "postrouting", "prerouting"} {
			Parse(s).Walk(h, []string{"inet", "bridge"}, q)
		}
	})
}
