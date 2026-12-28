// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/auth"
	"github.com/zelogx/bridgedeck/internal/diagnose"
	"github.com/zelogx/bridgedeck/internal/guests"
	"github.com/zelogx/bridgedeck/internal/record"
	"github.com/zelogx/bridgedeck/internal/schema"
	"github.com/zelogx/bridgedeck/internal/tally"
)

// 誰も見ていない間は PVE に聞かず、見始めたら名前と CPU を送る
func TestWatchGuests(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "lxc", "100")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cpu.stat"), []byte("usage_usec 5\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(false)
	asked := make(chan string, 8)
	list := func(_ context.Context, node string) ([]schema.Guest, error) {
		asked <- node
		return []schema.Guest{{VMID: 100, Name: "<b>web</b>", CPUs: 2}}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.watchGuests(ctx, list, guests.NewCPU(root), guests.NewHost(root))
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(asked) != 0 {
		t.Fatal("誰も見ていないのに PVE に聞いた")
	}
	ch, _ := h.join(local)
	want, end := []string{`"guests.snapshot"`, `"guests.cpu"`}, time.After(4*cpuEvery)
	for len(want) > 0 {
		select {
		case b := <-ch:
			if strings.Contains(string(b), want[0]) {
				want = want[1:]
			}
			if strings.Contains(string(b), "<b>") {
				t.Fatalf("名前の記号がそのまま入っている: %s", b)
			}
		case <-end:
			t.Fatalf("届かない: %v", want)
		}
	}
	if node := <-asked; strings.Contains(node, ".") {
		t.Fatalf("ノード名は短い形: %q", node)
	}
	h.mu.Lock()
	kept := h.guests != nil
	h.mu.Unlock()
	if !kept {
		t.Fatal("後から開いたブラウザに渡す分がない")
	}
}

// Linux ブリッジだけなら PVE に聞かない。つなぎ先の分からない NIC が出たら聞いて、collector に伝える
func TestNameBridges(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":100,"name":"veth100i0","kind":"veth","bridge":"vmbr0"}]}}`))
	asked, told := make(chan string, 8), make(chan schema.Request, 8)
	conf := func(_ context.Context, _, kind string, vmid int) (map[string]string, error) {
		asked <- kind + strconv.Itoa(vmid)
		return map[string]string{"0": "vmbr0", "1": "vmbr8"}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.nameBridges(ctx, conf, func(r schema.Request) error { told <- r; return nil })
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(asked) != 0 {
		t.Fatal("Linux ブリッジだけなのに PVE に聞いた")
	}
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":100,"name":"veth100i0","kind":"veth","bridge":"vmbr0"},{"vmid":100,"name":"veth100i1","kind":"veth","bridge":""}]}}`))
	select {
	case r := <-told:
		if r.Type != "bridges.set" || r.Data.Bridges["veth100i1"] != "vmbr8" {
			t.Fatalf("got %+v", r)
		}
	case <-time.After(3 * cpuEvery):
		t.Fatal("伝わらない")
	}
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(asked) != 1 {
		t.Fatalf("同じ一覧で、続けて %d 回聞いた", len(asked))
	}
	// 名前が付いた後に collector を起動し直すと、名前のない前と同じ一覧が届く。すぐに伝え直す
	blank := []byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":100,"name":"veth100i0","kind":"veth","bridge":"vmbr0"},{"vmid":100,"name":"veth100i1","kind":"veth","bridge":""}]}}`)
	h.line(bytes.Replace(blank, []byte(`"bridge":""`), []byte(`"bridge":"vmbr8","named":true`), 1))
	time.Sleep(cpuEvery + 500*time.Millisecond)
	h.line(blank)
	select {
	case <-told:
	case <-time.After(3 * cpuEvery):
		t.Fatal("collector の再起動の後に伝え直さない")
	}
}

// MAC は、NIC の一覧が届くたびに 1 回だけ伝える。collector が再起動したときも伝え直す
func TestTellMACs(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	told := make(chan schema.Request, 8)
	conf := func(context.Context, string, string, int) (map[string]string, error) {
		return map[string]string{"0": "02:00:00:aa:00:01"}, nil
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.tellMACs(ctx, conf, func(r schema.Request) error { told <- r; return nil })
	get := func(what string) {
		t.Helper()
		select {
		case r := <-told:
			if r.Type != "macs.set" || r.Data.MACs["tap110i0"] != "02:00:00:aa:00:01" {
				t.Fatalf("got %+v", r)
			}
		case <-time.After(guestSoon + 3*cpuEvery):
			t.Fatal(what)
		}
	}
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","ts":1,"data":{"nics":[{"vmid":110,"name":"tap110i0","kind":"tap","bridge":"vmbr0"}]}}`))
	get("伝わらない")
	time.Sleep(cpuEvery + 500*time.Millisecond)
	if len(told) != 0 {
		t.Fatal("同じ一覧で、2 回伝えた")
	}
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","ts":2,"data":{"nics":[{"vmid":110,"name":"tap110i0","kind":"tap","bridge":"vmbr0"}]}}`))
	get("collector の再起動の後に伝え直さない")
}

func TestGuestMTU(t *testing.T) {
	for opts, want := range map[string]int{"020405b40402080a00000000000000000103030a": 1500, "01010204058c": 1460, "0402": 0, "02": 0, "0204": 0, "0000": 0, "zz": 0, "": 0, "0300": 0} {
		if m := guestMTU(schema.SYN{Packet: schema.Packet{Opts: opts}}); m != want {
			t.Errorf("%q: %d", opts, m)
		}
	}
	if m := guestMTU(schema.SYN{Packet: schema.Packet{V6: true, Opts: "020405a0"}}); m != 1500 {
		t.Error("IPv6:", m)
	}
}

// ゲストの MTU が、つなぎ先より大きければ知らせる。途中で MSS を小さくされた SYN では消えない
func TestMTUMismatch(t *testing.T) {
	sys := t.TempDir()
	_ = os.MkdirAll(filepath.Join(sys, "vnet1/bridge"), 0o755)
	_ = os.WriteFile(filepath.Join(sys, "vnet1/mtu"), []byte("1450\n"), 0o644)
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.vnets = func(context.Context) (map[string]auth.Zone, error) {
		return map[string]auth.Zone{"vnet1": {Name: "z", Type: "vxlan"}}, nil
	}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":1,"nic":"net0","name":"tap1i0","kind":"tap","bridge":"vnet1"},{"vmid":2,"nic":"net0","name":"tap2i0","kind":"tap","bridge":"vnet1"}]}}`))
	h.line([]byte(`{"schema":"v1","type":"neighbors.learned","data":{"neighbors":[{"vmid":1,"nic":"net0","ip":"10.9.0.1"},{"vmid":2,"nic":"net0","ip":"10.9.0.2"}]}}`))
	_, b, bad := h.links(context.Background(), sys)
	if len(bad) != 0 || len(b) != 1 || b[0].ZoneType != "vxlan" || b[0].MTU != 1450 || len(b[0].Notes) == 0 {
		t.Fatalf("%+v %+v", b, bad)
	}
	h.line([]byte(`{"schema":"v1","type":"syns.seen","data":{"syns":[{"src":"10.9.0.1","opts":"020405b4"},{"src":"10.9.0.2","opts":"02040582"},{"src":"10.9.0.1","opts":"02040582"}]}}`))
	nics, _, bad := h.links(context.Background(), sys)
	if len(bad) != 1 || bad[0].VMID != 1 || bad[0].GuestMTU != 1500 || bad[0].BridgeMTU != 1450 || nics[1].MTU != 1450 {
		t.Errorf("%+v %+v", nics, bad)
	}
}

// ホストの経路の全体は network の答えにだけ出す。ブラウザには、図に要る分だけを bridges.snapshot で渡す。collector が止まったら忘れる
func TestHostRouting(t *testing.T) {
	c := make(chan []byte, 9)
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	h.browsers[c] = &auth.Session{}
	h.line([]byte(`{"schema":"v1","type":"routes.snapshot","data":{"ipv4_forwarding":true,"routes":[{"to":"203.0.113.9/32","kind":"blackhole","table":254}],"host_addresses":[{"to":"10.9.9.9","dev":"vmbr0"}]}}`))
	get := func() string {
		w := httptest.NewRecorder()
		h.network(w, httptest.NewRequest("GET", "/network", nil))
		return w.Body.String()
	}
	if s := get(); !strings.Contains(s, `"host_routing":{"ipv4_forwarding":true`) || !strings.Contains(s, "blackhole") || strings.Contains(s, "10.9.9.9") || len(c) != 0 {
		t.Error(len(c), s)
	}
	h.setStatus(false)
	if s := get(); strings.Contains(s, "host_routing") {
		t.Error(s)
	}
}

// つながった実績のあるポートを、network の答えに出す。中継しただけのものと、頼まれていないゲストは出さない
func TestAnswered(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	get := func(q string) (out schema.Network) {
		w := httptest.NewRecorder()
		h.network(w, httptest.NewRequest("GET", "/network"+q, nil))
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || !strings.Contains(w.Body.String(), `"answered_tcp_ports":[`) {
			t.Fatal(err, w.Body.String())
		}
		return
	}
	if n := get(""); len(n.Answered) != 0 {
		t.Error(n.Answered)
	}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"neighbors.learned","data":{"neighbors":[{"vmid":1,"nic":"net0","ip":"10.9.0.1"},{"vmid":2,"nic":"net0","ip":"10.9.0.2"}]}}`))
	now, flows := time.Now(), []schema.Flow{}
	for i := range 60 {
		f := schema.Flow{VMID: 1, Dir: "out", Proto: 6, Src: "10.9.0.1", Sport: uint16(8000 + i), Dst: "10.9.0.2"}
		f.Flags.SYNACK = 1
		h.record.Add([]schema.Flow{f}, now.Add(time.Duration(i-60)*time.Second), h.tally.Outside)
	}
	f := schema.Flow{VMID: 2, Dir: "out", Proto: 6, Src: "10.9.0.2", Sport: 22, Dst: "203.0.113.9"}
	f.Flags.SYNACK = 1
	relay := f
	relay.VMID, relay.Sport = 1, 443
	h.record.Add(append(flows, f, relay), now, func(ip string) bool { return ip == "203.0.113.9" })
	all, one := get(""), get("?vmid=1")
	if len(all.Answered) != 2 || len(all.Answered[0].Ports) != 10 || all.Answered[0].More != 50 || all.Answered[0].Ports[0].Port != 8059 {
		t.Errorf("%+v", all.Answered)
	}
	if p := all.Answered[1].Ports; len(p) != 1 || p[0].Port != 22 || !p[0].Wan || p[0].N != 1 || p[0].Ago > 2 {
		t.Errorf("%+v", p)
	}
	if len(one.Answered) != 1 || len(one.Answered[0].Ports) != 50 || one.Answered[0].More != 10 || slices.ContainsFunc(one.Answered[0].Ports, func(p schema.AnsweredPort) bool { return p.Port == 443 || p.Wan }) {
		t.Errorf("%+v", one.Answered)
	}
	if n := get("?vmid=9"); len(n.Answered) != 0 {
		t.Error(n.Answered)
	}
}

// ?wait= は、結果が出たらすぐに戻る。出なければ、待った後に「試されていない」と答える
func TestAwait(t *testing.T) {
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"neighbors.learned","data":{"neighbors":[{"vmid":1,"nic":"net0","ip":"10.9.0.1"}]}}`))
	ask := func(wait string) (string, time.Duration) {
		w, at := httptest.NewRecorder(), time.Now()
		h.diagnosis(w, httptest.NewRequest("GET", "/diagnose"+wait, nil))
		return w.Body.String(), time.Since(at)
	}
	if s, d := ask(""); d > 500*time.Millisecond || strings.Contains(s, "waited") {
		t.Error(d, s)
	}
	if s, d := ask("?wait=1"); d < 900*time.Millisecond || !strings.Contains(s, `"waited_seconds":1,"new_attempt_while_waiting":false`) {
		t.Error(d, s)
	}
	go func() { // 拒否は、待たずに判定できる
		time.Sleep(300 * time.Millisecond)
		h.line([]byte(`{"schema":"v1","type":"flows.delta","data":{"flows":[{"vmid":1,"nic":"net0","dir":"out","proto":6,"src":"10.9.0.1","sport":4000,"dst":"10.9.0.2","dport":80,"conn":"a","tcp_flags":{"syn":1}},{"vmid":1,"nic":"net0","dir":"in","proto":6,"src":"10.9.0.2","sport":80,"dst":"10.9.0.1","dport":4000,"tcp_flags":{"rst":1}}]}}`))
	}()
	if s, d := ask("?wait=20"); d > 5*time.Second || !strings.Contains(s, `"new_attempt_while_waiting":true`) || !strings.Contains(s, `"refused"`) {
		t.Error(d, s)
	}
}

// 管理画面への道: ホストの既定の経路がない側を先に、ホストが同じネットワークにいるかと、通れる CT を添える
func TestConsoles(t *testing.T) {
	n := schema.Network{
		NICs: []schema.NetworkNIC{{VMID: 110, Host: "tap110i1", Bridge: "vmbr0", IPs: []string{"192.0.2.9", "fe80::1"}}, {VMID: 110, Host: "tap110i0", Bridge: "vmbr1", IPs: []string{"10.9.0.1"}},
			{VMID: 111, Host: "veth111i0", Bridge: "vmbr1"}, {VMID: 112, Host: "tap112i0", Bridge: "vmbr1"}, {VMID: 113, Host: "tap113i0", Bridge: "v1", IPs: []string{"198.51.100.5"}}},
		Bridges: []schema.Bridge{{Name: "vmbr0", Uplinks: []string{"eno1"}}, {Name: "vmbr1"}, {Name: "v1"}},
		Routing: &schema.Routing{Routes: []schema.Route{{To: "0.0.0.0/0", Via: "192.0.2.1", Dev: "vmbr0"}, {To: "192.0.2.0/24", Dev: "vmbr0"}, {To: "198.51.100.0/24", Dev: "v1"}}}}
	want := []console{{110, "10.9.0.1", "vmbr1", false, false, []int{111}}, {110, "192.0.2.9", "vmbr0", true, true, []int{}}, {113, "198.51.100.5", "v1", false, true, []int{}}}
	if l := consoles(n); !reflect.DeepEqual(l, want) {
		t.Errorf("%+v", l)
	}
}

// 画面に渡す、つなぎ先の種類と経路。経路は IPv4 の main だけで、捨てる経路と、途中の IP は渡さない
func TestBridgeKinds(t *testing.T) {
	sys := t.TempDir()
	for _, d := range []string{"vnetpj01/bridge", "vmbr0/bridge", "vmbr0/brif/ens18", "ens18/device"} {
		_ = os.MkdirAll(filepath.Join(sys, d), 0o755)
	}
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.vnets = func(context.Context) (map[string]auth.Zone, error) {
		return map[string]auth.Zone{"vnetpj01": {Name: "devpj01", Type: "vxlan"}}, nil
	}
	h.setStatus(true)
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":1,"nic":"net0","name":"tap1i0","kind":"tap","bridge":"vnetpj01"}]}}`))
	h.line([]byte(`{"schema":"v1","type":"routes.snapshot","data":{"ipv4_forwarding":false,"ipv4_forwarding_interfaces":["vnetpj01"],"routes":[{"to":"0.0.0.0/0","via":"192.0.2.254","dev":"vmbr0","table":254},{"to":"192.0.2.0/24","dev":"vmbr0","table":254},{"to":"10.1.0.0/24","dev":"vnetpj01","table":254},{"to":"203.0.113.9/32","kind":"blackhole","table":254},{"to":"198.51.100.0/24","dev":"x","table":7},{"to":"2001:db8::/64","dev":"vmbr0","table":254}]}}`))
	x := h.bridgeKinds(context.Background(), sys)
	if len(x.Routes) != 3 || len(x.Bridges) != 2 || !x.Bridges[0].Routed || x.Bridges[0].ZoneType != "vxlan" || x.Bridges[1].Name != "vmbr0" || x.Bridges[1].Routed || len(x.Bridges[1].Uplinks) != 1 {
		t.Errorf("%+v", x)
	}
}

func TestToldOwners(t *testing.T) {
	addrs := []schema.NICAddrs{{VMID: 1, NIC: "net0", IPs: []string{"10.9.0.7", "10.9.0.2", "10.9.0.9"}}, {VMID: 1, NIC: "net1", IPs: []string{"10.8.0.1"}}, {VMID: 3, NIC: "net0", IPs: []string{"10.9.0.9"}}, {VMID: 4, NIC: "net0"}}
	got := toldOwners([]schema.Neighbor{{VMID: 2, NIC: "net0", IP: "10.9.0.2"}}, addrs)
	if want := []schema.Neighbor{{VMID: 1, NIC: "net0", IP: "10.9.0.7"}, {VMID: 1, NIC: "net1", IP: "10.8.0.1"}}; !slices.Equal(got, want) {
		t.Errorf("%+v", got)
	}
}

// PVE に聞いた IP は、通信から分かった分を補う。ほかのゲストのものだと分かっている IP は足さない
func TestWatchAddrs(t *testing.T) {
	c := make(chan []byte, 30)
	h := &hub{browsers: map[chan []byte]*auth.Session{}, tally: tally.New(time.Now()), record: record.New(), diag: diagnose.New(time.Now(), func(string) bool { return false })}
	h.setStatus(true)
	h.browsers[c] = &auth.Session{}
	h.line([]byte(`{"schema":"v1","type":"nics.snapshot","data":{"nics":[{"vmid":1,"nic":"net0","name":"veth1i0","kind":"veth","bridge":"a"},{"vmid":1,"nic":"net1","name":"veth1i1","kind":"veth","bridge":"b"}]}}`))
	h.line([]byte(`{"schema":"v1","type":"neighbors.learned","data":{"neighbors":[{"vmid":1,"nic":"net1","ip":"10.9.0.1"},{"vmid":2,"nic":"net0","ip":"10.9.0.2"}]}}`))
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go h.watchAddrs(ctx, func(context.Context, string, string, int) (map[string]auth.NICAddr, error) {
		return map[string]auth.NICAddr{"0": {IPs: []string{"10.9.0.7", "10.9.0.2"}, Gateway: "10.9.0.254"}, "1": {IPs: []string{"10.9.0.1"}}}, nil
	})
	for end := time.After(3 * cpuEvery); ; {
		select {
		case b := <-c:
			if !strings.Contains(string(b), `"guests.addrs"`) {
				continue
			}
			nics, _, _ := h.links(context.Background(), t.TempDir())
			h.line([]byte(`{"schema":"v1","type":"arp.unanswered","data":{"items":[{"vmid":1,"nic":"net0","ip":"10.9.0.254"},{"vmid":1,"nic":"net0","ip":"10.9.0.88"}]}}`))
			if x, _, _ := h.links(context.Background(), t.TempDir()); len(x[0].Silent) != 2 || !x[0].Silent[0].Gateway || x[0].Silent[1].Gateway || len(x[1].Silent) != 0 {
				t.Errorf("%+v", x)
			}
			if len(nics) != 2 || !slices.Equal(nics[0].IPs, []string{"10.9.0.7"}) || !slices.Equal(nics[1].IPs, []string{"10.9.0.1"}) {
				t.Errorf("%+v", nics)
			}
			return
		case <-end:
			t.Fatal("届かない")
		}
	}
}
