// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package diagnose

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestBetween(t *testing.T) {
	nics := []schema.NIC{{VMID: 1, NIC: "net0", Bridge: "a"}, {VMID: 2, NIC: "net0", Bridge: "b"}, {VMID: 3, NIC: "net0", Bridge: "a"}}
	ok := []schema.Route{{To: "0.0.0.0/0", Via: "192.0.2.254", Dev: "c", Table: 254}, {To: "198.51.100.0/24", Dev: "b", Table: 254}}
	for _, c := range []struct {
		name string
		to   int
		r    *schema.Routing
		want string // 残る原因の 1 番目に入る言葉
	}{
		{"転送が無効", 2, &schema.Routing{Routes: ok}, "net.ipv4.ip_forward=0"},
		{"捨てる経路", 2, &schema.Routing{Forward4: true, Routes: append([]schema.Route{{To: "198.51.100.9/32", Kind: "blackhole", Table: 254}}, ok...)}, "blackhole"},
		{"経路なし", 2, &schema.Routing{Forward4: true}, "no route"},
		{"別の表がある", 2, &schema.Routing{Forward4: true, Rules: 1}, "different networks"},
		{"経路は正しい", 2, &schema.Routing{Forward4: true, Routes: ok}, "different networks"},
		{"VNet だけ転送が有効（PVE の SDN）", 2, &schema.Routing{On4: []string{"a", "b"}, Routes: ok}, "forwarding is on"},
		{"別の NIC だけ転送が有効", 2, &schema.Routing{On4: []string{"b"}, Routes: ok}, "net.ipv4.ip_forward=0"},
		{"同じつなぎ先", 3, &schema.Routing{Routes: ok}, "Wrong bridge or VLAN"},
		{"まだ読めていない", 2, nil, "Wrong bridge or VLAN"},
	} {
		d := schema.Diagnosis{Firewall: &schema.Firewall{}, Problems: []schema.Problem{{Kind: "not_delivered", At: 1, NIC: "net0", To: c.to, Dst: "198.51.100.9"}}}
		Between(&d, nics, c.r)
		Explain(&d, false)
		if p := d.Problems[0].Possible; !strings.Contains(p[0], c.want) {
			t.Errorf("%s: %q", c.name, p)
		}
	}
}

// MSL Setup のテナントの間なら、つなぎ方より先に、意図した分離かもしれないと伝える
func TestTenants(t *testing.T) {
	nics := []schema.NIC{{VMID: 1, NIC: "net0", Bridge: "vnetpj01"}, {VMID: 2, NIC: "net0", Bridge: "vnetpj02"}, {VMID: 3, NIC: "net0", Bridge: "vnetpj01"}, {VMID: 4, NIC: "net0", Bridge: "vmbr0"}, {VMID: 5, NIC: "net0", Bridge: "vnetpj02"}, {VMID: 5, NIC: "net1", Bridge: "vmbr0"}}
	for to, want := range map[int]bool{2: true, 3: false, 4: false, 5: false} { // 5 は、テナントの外にも足がある
		for _, r := range []*schema.Routing{nil, {Forward4: true}} {
			d := schema.Diagnosis{Firewall: &schema.Firewall{Enable: true}, Problems: []schema.Problem{{Kind: "not_delivered", At: 1, NIC: "net0", To: to, Dst: "198.51.100.9"}}}
			Between(&d, nics, r)
			Explain(&d, false)
			if p := d.Problems[0].Possible; strings.HasPrefix(p[0], "Probably on purpose: vnetpj01 and vnetpj02 ") != want {
				t.Errorf("%d: %q", to, p)
			}
		}
	}
}

// forward のルールは NIC のチェックと関係なく効くので、「FW は原因ではない」と言わない
func TestForwardRules(t *testing.T) {
	for _, c := range []struct {
		f    schema.Firewall
		want bool
	}{{schema.Firewall{Enable: true, Host: true, NFTables: true}, true}, {schema.Firewall{Enable: true, Host: true}, false}, {schema.Firewall{Host: true, NFTables: true}, false}} {
		c.f.Guests = []schema.GuestFirewall{{VMID: 1}, {VMID: 2}}
		d := schema.Diagnosis{Firewall: &c.f, Problems: []schema.Problem{{Kind: "not_delivered", At: 1, NIC: "net0", To: 2, Client: "10.1.0.2", Dst: "10.2.0.2", Port: 22}}}
		Explain(&d, false)
		x := d.Problems[0]
		if got := strings.Contains(strings.Join(x.Possible, "\n"), "from=10.1.0.2 to=10.2.0.2 port=22"); got != c.want || strings.Contains(strings.Join(x.Proves, "\n"), "so it is not the cause") == c.want {
			t.Errorf("%+v\n%q\n%q", c.f, x.Proves, x.Possible)
		}
	}
}

func TestHostRoutes(t *testing.T) {
	ip := netip.MustParseAddr
	msl := &schema.Routing{Forward4: true, Routes: []schema.Route{{To: "0.0.0.0/0", Via: "192.0.2.254", Dev: "vmbr0", Table: 254}, {To: "192.0.2.0/24", Dev: "vmbr0", Table: 254}, {To: "10.1.0.0/24", Dev: "vnetpj01", Table: 254}, {To: "10.2.0.0/24", Dev: "vnetpj02", Table: 254}}}
	for _, c := range []struct {
		guest, br, other string
		r                *schema.Routing
		yes, known       bool
	}{
		{"10.1.0.2", "vnetpj01", "10.2.0.2", msl, true, true},
		{"10.1.0.2", "vnetpj01", "198.51.100.1", msl, true, true},
		{"192.0.2.5", "vmbr0", "198.51.100.1", msl, false, true}, // 家のルーターへ、そのまま出ていく
		{"10.3.0.2", "vnetpj03", "10.2.0.2", msl, false, true},   // ゲートウェイが、このホストにない
		{"10.1.0.2", "vnetpj01", "10.2.0.2", &schema.Routing{Routes: msl.Routes}, false, true},
		{"10.1.0.2", "vnetpj01", "10.2.0.2", &schema.Routing{On4: []string{"vmbr0", "vnetpj01", "vnetpj02"}, Routes: msl.Routes}, true, true},
		{"10.1.0.2", "vnetpj01", "10.2.0.2", nil, false, false},
	} {
		if y, k := HostRoutes(ip(c.guest), c.br, ip(c.other), c.r); y != c.yes || k != c.known {
			t.Errorf("%+v: %v %v", c, y, k)
		}
	}
}

// FW が中継を止めうるなら、ホストの経路の一般的な話より先に出す。ホストに確かな原因があれば、そちらが先
func TestForwardRuleOrder(t *testing.T) {
	nics := []schema.NIC{{VMID: 1, NIC: "net0", Bridge: "a"}, {VMID: 2, NIC: "net0", Bridge: "b"}}
	for _, c := range []struct {
		on   bool
		want string
	}{{true, "A forward rule"}, {false, "The two guests are on different networks"}} {
		d := schema.Diagnosis{Firewall: &schema.Firewall{Enable: true, Host: true, NFTables: true}, Problems: []schema.Problem{{Kind: "not_delivered", At: 1, NIC: "net0", To: 2, Dst: "198.51.100.9"}}}
		Between(&d, nics, &schema.Routing{Forward4: c.on, Routes: []schema.Route{{To: "198.51.100.0/24", Dev: "b", Table: 254}}})
		Explain(&d, false)
		if p := d.Problems[0].Possible; !strings.HasPrefix(p[0], c.want) || !strings.Contains(strings.Join(p, "\n"), "A forward rule") {
			t.Errorf("%v: %q", c.on, p)
		}
	}
}
