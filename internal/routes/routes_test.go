// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package routes

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestRead(t *testing.T) {
	if _, err := Read(); err != nil { // 経路の有無は環境による
		t.Fatal(err)
	}
}

// 本物のカーネルで、名前空間の中に経路を作って読む。root がなければ飛ばす
func TestReadKernel(t *testing.T) {
	if os.Getenv("ROUTES_IN_NETNS") == "" {
		if os.Geteuid() != 0 {
			t.Skip("root ではない")
		}
		me, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		c := exec.Command("unshare", "-n", me, "-test.run=^TestReadKernel$", "-test.v")
		c.Env = append(os.Environ(), "ROUTES_IN_NETNS=1")
		if b, err := c.CombinedOutput(); err != nil {
			if exec.Command("unshare", "-n", "true").Run() != nil {
				t.Skip("名前空間を作れない")
			}
			t.Fatalf("%v\n%s", err, b)
		} else if strings.Contains(string(b), "--- SKIP") {
			t.Skipf("%s", b)
		}
		return
	}
	for _, s := range []string{
		"link add d0 type dummy", "link add d1 type dummy", "addr add 10.0.0.1/24 dev d0", "addr add 10.0.1.1/24 dev d1",
		"link set d0 up", "link set d1 up", "route add default via 10.0.0.254", "route add blackhole 203.0.113.9",
		"route add 198.51.100.0/24 via 10.0.1.2 table 1000 metric 7", "route add 192.0.2.0/24 nexthop via 10.0.0.2 nexthop via 10.0.1.2",
		"rule add from 198.51.100.0/24 table 1000",
	} {
		if b, err := exec.Command("sh", "-c", "ip "+s).CombinedOutput(); err != nil {
			t.Skipf("ip %s: %s", s, b)
		}
	}
	for _, x := range [][2]string{{"ip_forward", "0"}, {"conf/d0/forwarding", "1"}} { // 名前空間の中の設定だけが変わる。全体を先に書く
		if err := os.WriteFile("/proc/sys/net/ipv4/"+x[0], []byte(x[1]), 0); err != nil {
			t.Skip(err)
		}
	}
	r, err := Read()
	if err != nil {
		t.Fatal(err)
	}
	if want := []schema.BridgeNet{{To: "10.0.0.1", Dev: "d0"}, {To: "10.0.1.1", Dev: "d1"}}; !slices.Equal(r.Own, want) {
		t.Errorf("ホストの IP: %+v", r.Own)
	}
	if r.Forward4 || !slices.Equal(r.On4, []string{"d0"}) || !r.Forwards("d0", false) || r.Forwards("d1", false) || r.Forwards("d0", true) {
		t.Errorf("転送の設定: %+v", r)
	}
	for _, w := range []schema.Route{
		{To: "0.0.0.0/0", Via: "10.0.0.254", Dev: "d0", Table: 254},
		{To: "10.0.0.0/24", Dev: "d0", Table: 254},
		{To: "203.0.113.9/32", Kind: "blackhole", Table: 254},
		{To: "198.51.100.0/24", Via: "10.0.1.2", Dev: "d1", Table: 1000, Metric: 7},
		{To: "192.0.2.0/24", Via: "10.0.0.2", Dev: "d0", Table: 254},
		{To: "192.0.2.0/24", Via: "10.0.1.2", Dev: "d1", Table: 254},
	} {
		if !slices.Contains(r.Routes, w) {
			t.Errorf("ない: %+v\n%+v", w, r.Routes)
		}
	}
	if len(r.Routes) != 7 || r.Rules != 1 {
		t.Errorf("%d 件、規則 %d: %+v", len(r.Routes), r.Rules, r.Routes)
	}
}

func TestOrder(t *testing.T) {
	r := schema.Routing{}
	for i := range Max + 5 {
		r.Routes = append(r.Routes, schema.Route{To: fmt.Sprintf("10.0.%d.0/24", i), Table: 1000})
	}
	r.Routes = append(r.Routes, schema.Route{To: "0.0.0.0/0", Table: 254})
	order(&r)
	if len(r.Routes) != Max || r.Omitted != 6 || r.Routes[0].To != "0.0.0.0/0" {
		t.Error(len(r.Routes), r.Omitted, r.Routes[0])
	}
}

func TestBroken(t *testing.T) {
	if _, err := parse([]byte{255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 24, nil); err == nil {
		t.Error("壊れたものを受け付けた")
	}
}
