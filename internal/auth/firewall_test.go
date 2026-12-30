// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// against は、本物の代わりに s へ問い合わせる PVE
func against(s *httptest.Server) *PVE {
	tr := s.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig.ServerName = "example.com" // httptest の証明書の名前
	tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", s.Listener.Addr().String())
	}
	return &PVE{c: http.Client{Transport: tr}}
}

func TestFirewall(t *testing.T) {
	data := map[string]string{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("読むだけのはずが %s", r.Method)
		}
		d, ok := data[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		if !ok {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"data":` + d + `}`))
	}))
	defer srv.Close()
	p := against(srv)
	base := func() {
		clear(data)
		for _, x := range []string{"/cluster", "/nodes/n", "/nodes/n/qemu/110", "/nodes/n/lxc/111"} {
			data[x+"/firewall/options"], data[x+"/firewall/rules"] = `{"digest":"x"}`, `[]`
		}
		data["/nodes/n/qemu/110/config"] = `{"cores":2,"net0":"virtio=AA,bridge=vmbr1,firewall=1","net1":"virtio=BB,bridge=vmbr0","name":"net0"}`
		data["/nodes/n/lxc/111/config"] = `{"net0":"name=eth0,bridge=vmbr1,firewall=0"}`
	}
	nics := []schema.NIC{{VMID: 111, Kind: "veth"}, {VMID: 110, Kind: "tap", NIC: "net0"}, {VMID: 110, Kind: "tap", NIC: "net1"}}
	get := func() *schema.Firewall {
		t.Helper()
		f, err := p.Firewall(context.Background(), "n", nics)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	base()
	f := get()
	want := &schema.Firewall{PolicyIn: "DROP", PolicyOut: "ACCEPT", Forward: "ACCEPT", Host: true, Guests: []schema.GuestFirewall{
		{VMID: 110, PolicyIn: "DROP", PolicyOut: "ACCEPT", NICs: map[string]bool{"net0": true, "net1": false}, Active: []string{}},
		{VMID: 111, PolicyIn: "DROP", PolicyOut: "ACCEPT", NICs: map[string]bool{"net0": false}, Active: []string{}},
	}}
	if !reflect.DeepEqual(f, want) {
		t.Errorf("何も設定していないとき:\n%+v\n%+v", f, want)
	}
	// ゲストだけ有効でも、データセンターが無効なら効かない
	data["/nodes/n/qemu/110/firewall/options"] = `{"enable":1,"policy_in":"ACCEPT","policy_out":"REJECT"}`
	if g := get().Guests[0]; !g.Enable || len(g.Active) != 0 || g.PolicyIn != "ACCEPT" || g.PolicyOut != "REJECT" {
		t.Errorf("%+v", g)
	}
	data["/cluster/firewall/options"] = `{"enable":"1","policy_forward":"DROP"}`
	data["/cluster/firewall/rules"] = `[{"enable":1},{"enable":0},{"type":"in"}]`
	data["/nodes/n/firewall/options"] = `{"enable":0,"nftables":1}`
	f = get()
	if !f.Enable || f.Forward != "DROP" || !f.ForwardOn || f.Host || !f.NFTables || f.Rules != 1 || !reflect.DeepEqual(f.Guests[0].Active, []string{"net0"}) || len(f.Guests[1].Active) != 0 {
		t.Errorf("%+v", f)
	}
	delete(data, "/nodes/n/lxc/111/config") // 読めないゲストがあっても、ほかは返す
	if f = get(); f.Unanswered != 1 || len(f.Guests) != 1 {
		t.Errorf("%+v", f)
	}
	delete(data, "/cluster/firewall/options")
	if _, err := p.Firewall(context.Background(), "n", nics); err == nil {
		t.Error("データセンターの設定が読めないのに、答えを出した")
	}
}

func TestMACs(t *testing.T) {
	conf := ""
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"data":` + conf + `}`)) }))
	defer srv.Close()
	p := against(srv)
	conf = `{"net0":"virtio=02:00:00:AA:00:01,bridge=vmbr1,firewall=1","net12":"bridge=vmbr0,e1000=02:00:00:aa:00:02","name":"net0","net3":"bridge=x"}`
	if m, err := p.MACs(context.Background(), "n", "tap", 1); err != nil || !reflect.DeepEqual(m, map[string]string{"0": "02:00:00:aa:00:01", "12": "02:00:00:aa:00:02"}) {
		t.Error(m, err)
	}
	conf = `{"net0":"name=eth0,bridge=vmbr1,hwaddr=02:00:00:AA:00:03,ip=dhcp,type=veth"}`
	if m, err := p.MACs(context.Background(), "n", "veth", 1); err != nil || m["0"] != "02:00:00:aa:00:03" {
		t.Error(m, err)
	}
	if b, err := p.Bridges(context.Background(), "n", "veth", 1); err != nil || b["0"] != "vmbr1" {
		t.Error(b, err)
	}
}

func TestVNets(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(map[string]string{
			"/api2/json/cluster/sdn/zones": `{"data":[{"zone":"tenant","type":"vxlan","peers":"10.0.0.1"}]}`,
			"/api2/json/cluster/sdn/vnets": `{"data":[{"vnet":"vnet1","zone":"tenant","type":"vnet","tag":5}]}`,
		}[r.URL.Path]))
	}))
	defer srv.Close()
	if m, err := against(srv).VNets(context.Background()); err != nil || m["vnet1"] != (Zone{"tenant", "vxlan"}) {
		t.Error(m, err)
	}
}

func TestAddrs(t *testing.T) {
	data := map[string]string{
		"/api2/json/nodes/n/lxc/1/config":     `{"net0":"name=eth0,gw=192.0.2.254,hwaddr=02:00:00:AA:00:01,ip=192.0.2.1/24","net1":"name=eth1,hwaddr=02:00:00:AA:00:02"}`,
		"/api2/json/nodes/n/lxc/1/interfaces": `[{"name":"lo","hwaddr":"00:00:00:00:00:00","ip-addresses":[{"ip-address":"127.0.0.1"}]},{"name":"eth0","hwaddr":"02:00:00:aa:00:01","inet":"192.0.2.1/24","ip-addresses":[{"ip-address":"192.0.2.1"},{"ip-address":"2001:db8::1"},{"ip-address":"fe80::1"}]},{"name":"eth1","hwaddr":"02:00:00:aa:00:02","inet":"192.0.2.9/24"},{"name":"docker0","hwaddr":"02:00:00:bb:00:01","ip-addresses":[{"ip-address":"172.17.0.1"}]}]`,
		"/api2/json/nodes/n/qemu/2/config":    `{"net0":"virtio=02:00:00:AA:00:03","ipconfig0":"ip=192.0.2.5/24,gw=192.0.2.254","ipconfig1":"ip=dhcp,ip6=auto"}`,
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if data[r.URL.Path] == "" {
			w.WriteHeader(500)
			return
		}
		_, _ = w.Write([]byte(`{"data":` + data[r.URL.Path] + `}`))
	}))
	defer srv.Close()
	p := against(srv)
	if m, err := p.Addrs(context.Background(), "n", "veth", 1); err != nil || !reflect.DeepEqual(m, map[string]NICAddr{"0": {IPs: []string{"192.0.2.1", "2001:db8::1"}, Gateway: "192.0.2.254"}, "1": {IPs: []string{"192.0.2.9"}}}) {
		t.Error(m, err)
	}
	if m, err := p.Addrs(context.Background(), "n", "tap", 2); err != nil || !reflect.DeepEqual(m, map[string]NICAddr{"0": {IPs: []string{"192.0.2.5"}, Gateway: "192.0.2.254"}}) {
		t.Error(m, err)
	}
	agent := "/api2/json/nodes/n/qemu/2/agent/network-get-interfaces"
	data[agent] = `{"result":[{"name":"lo","hardware-address":"00:00:00:00:00:00","ip-addresses":[{"ip-address":"127.0.0.1"}]},{"name":"ens18","hardware-address":"02:00:00:aa:00:03","ip-addresses":[{"ip-address":"192.0.2.77"},{"ip-address":"fe80::3"}]},{"name":"docker0","hardware-address":"02:00:00:bb:00:02","ip-addresses":[{"ip-address":"172.17.0.1"}]},{"name":"wg0"}]}`
	first := func() string {
		m, err := p.Addrs(context.Background(), "n", "tap", 2)
		if err != nil || len(m["0"].IPs) == 0 {
			t.Fatal(m, err)
		}
		return m["0"].IPs[0]
	}
	if first() != "192.0.2.5" {
		t.Error("設定で無効なのに、エージェントに聞いた")
	}
	conf := data["/api2/json/nodes/n/qemu/2/config"]
	data["/api2/json/nodes/n/qemu/2/config"] = `{"agent":"enabled=1,fstrim_cloned_disks=1",` + conf[1:]
	if ip := first(); ip != "192.0.2.77" {
		t.Error(ip)
	}
	good := data[agent]
	data[agent] = "" // 動いていない。ほかの IP は返し、しばらく聞かない
	if ip := first(); ip != "192.0.2.5" {
		t.Error(ip)
	}
	data[agent] = good
	if ip := first(); ip != "192.0.2.5" {
		t.Error("すぐに聞き直した", ip)
	}
	p.quiet.Store(2, silence{wait: agentSoon}) // 待ち時間が過ぎた
	if ip := first(); ip != "192.0.2.77" {
		t.Error("待った後も聞かない", ip)
	}
	var q silence
	for _, want := range []time.Duration{15, 30, 60, 120, 240, 480, 600, 600} {
		if q = q.next(time.Now()); q.wait != want*time.Second {
			t.Error(q.wait, want)
		}
	}
	for s, want := range map[string]bool{"1": true, "0": false, "": false, "enabled=0": false, "type=virtio,enabled=1": true, "0,type=isa": false, "<nil>": false} {
		if agentOn(s) != want {
			t.Error(s)
		}
	}
	if _, err := p.Addrs(context.Background(), "n", "veth", 3); err == nil {
		t.Error("読めないのに、答えを出した")
	}
}
