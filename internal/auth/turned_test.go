// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// 条件を逆にしても、ほかの試験が気づかなかった所（わざと壊して確かめる試験から）

type role struct {
	fake
	can Rights
	err error
}

func (r *role) rights(context.Context, string) (Rights, error) { return r.can, nil }
func (r *role) realms(context.Context) ([]Realm, error)        { return []Realm{{Realm: "pve"}}, r.err }

// キャプチャの権限だけを失っても知らせ、持っている間は知らせない。知らせは、動いているキャプチャを止めるのに使う
func TestLosingCapture(t *testing.T) {
	f := &role{can: Rights{View: true, Capture: true}}
	m, lost := New(f), 0
	m.OnLost = func(string) { lost++ }
	if w := enter(m, "192.0.2.1"); w.Code != http.StatusOK {
		t.Fatal(w.Code, w.Body)
	}
	m.Check(context.Background())
	if lost != 0 {
		t.Error("権限があるのに、失ったと知らせた")
	}
	f.can.Capture = false
	m.Check(context.Background())
	if lost == 0 {
		t.Error("キャプチャの権限を失ったのに、知らせがない")
	}
}

func TestRealms(t *testing.T) {
	f := &role{}
	m := New(f)
	ask := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		m.Realms(w, httptest.NewRequest("GET", "/api/realms", nil))
		return w
	}
	if w := ask(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"pve"`) {
		t.Error(w.Code, w.Body)
	}
	f.err = errors.New("secret detail")
	if w := ask(); w.Code != http.StatusServiceUnavailable || strings.Contains(w.Body.String(), "secret") {
		t.Error(w.Code, w.Body)
	}
}

func serve(t *testing.T, data map[string]string) *PVE {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, ok := data[strings.TrimPrefix(r.URL.Path, "/api2/json")]
		if !ok {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte(`{"data":` + b + `}`))
	}))
	t.Cleanup(srv.Close)
	return against(srv)
}

func TestGuestsAndDestroyed(t *testing.T) {
	data := map[string]string{
		"/cluster/resources": `[{"vmid":7,"name":"b","node":"n","maxcpu":2},{"vmid":3,"name":"a","node":"n","maxcpu":1},{"vmid":5,"name":"other","node":"m","maxcpu":4}]`,
		"/nodes/n/tasks": `[{"type":"qmdestroy","status":"OK","starttime":200},{"type":"vzdestroy","status":"WARNINGS: 1","starttime":300},{"type":"qmdestroy","status":"can't lock file","starttime":400},
			{"type":"qmstart","status":"OK","starttime":500},{"type":"qmdestroy","status":"OK","starttime":50}]`,
	}
	p, c := serve(t, data), context.Background()
	l, err := p.Guests(c, "n")
	if want := []schema.Guest{{VMID: 3, Name: "a", CPUs: 1}, {VMID: 7, Name: "b", CPUs: 2}}; err != nil || !reflect.DeepEqual(l, want) {
		t.Error(l, err)
	}
	if at, err := p.Destroyed(c, "n", 7, 100); err != nil || at != 300 {
		t.Error("最後に消せた時刻は 300", at, err)
	}
	if at, _ := p.Destroyed(c, "n", 7, 300); at != 0 {
		t.Error("前に消したものを数えた", at)
	}
	delete(data, "/cluster/resources")
	if l, err := p.Guests(c, "n"); err == nil || l != nil {
		t.Error("読めないのに、空の一覧を返した", l)
	}
}

// 同じ VNet の中の段と、名前を探す場所
func TestVNetStage(t *testing.T) {
	data := mslRules()
	p := serve(t, data)
	nics := []schema.NetworkNIC{{VMID: 1, NIC: "net0", Host: "tap1i0", Bridge: "vnetpj01", IPs: []string{"10.1.0.2"}}, {VMID: 3, NIC: "net0", Host: "tap3i0", Bridge: "vnetpj01", IPs: []string{"10.1.0.3"}}}
	data["/nodes/n/qemu/3/firewall/options"], data["/nodes/n/qemu/3/config"], data["/nodes/n/qemu/3/firewall/rules"] = `{}`, `{"net0":"virtio=x,bridge=vnetpj01"}`, `[]`
	ask := func() (*schema.FirewallPath, *schema.FirewallStage) {
		t.Helper()
		x, err := p.FirewallPath(context.Background(), "n", PathQuery{From: netip.MustParseAddr("10.1.0.2"), To: netip.MustParseAddr("10.1.0.3"), Proto: "tcp", Port: 22, NICs: nics, Known: true})
		if err != nil {
			t.Fatal(err)
		}
		for i, s := range x.Stages {
			if s.Hook == "vnet" {
				return x, &x.Stages[i]
			}
		}
		return x, nil
	}
	if x, s := ask(); s != nil || x.Verdict != "ACCEPT" || !strings.Contains(strings.Join(x.Skipped, "\n"), "off for this VNet") {
		t.Errorf("FW を使っていない VNet: %+v", x)
	}
	data["/cluster/sdn/vnets/vnetpj01/firewall/options"] = `{"enable":1}`
	if x, s := ask(); s == nil || s.Result != "unsure" || x.Verdict == "ACCEPT" {
		t.Errorf("VNet のルールを読めないのに、言い切った: %+v", x)
	}
	data["/cluster/sdn/vnets/vnetpj01/firewall/rules"] = `[{"pos":0,"type":"forward","action":"DROP","enable":1}]`
	if x, s := ask(); s == nil || x.Verdict != "DROP" {
		t.Errorf("VNet の DROP: %+v", x)
	}
	data["/cluster/sdn/vnets"] = `[{"vnet":"another"}]`
	if x, s := ask(); s != nil || strings.Contains(strings.Join(x.Skipped, "\n"), "VNet") {
		t.Errorf("ただのブリッジに、VNet の段がある: %+v", x)
	}
}

func TestScopes(t *testing.T) {
	const g = "/nodes/n/qemu/1"
	for _, x := range []struct {
		name, guest, left string
		want              []string
	}{
		{"a", g, "a", []string{g, "/cluster"}}, {"a", "", "a", []string{"/cluster"}}, {"dc/a", g, "a", []string{"/cluster"}}, {"guest/a", g, "a", []string{g}}, {"guest/a", "", "a", []string{}},
	} {
		n := x.name
		if l := scopes(fwSet{guest: x.guest}, &n); !reflect.DeepEqual(l, x.want) || n != x.left {
			t.Errorf("%+v: %v %q", x, l, n)
		}
	}
}

func TestDecideNothingOnPath(t *testing.T) {
	x, y := schema.FirewallPath{}, schema.FirewallPath{Stages: []schema.FirewallStage{{Where: "a", Result: "ACCEPT"}}}
	Decide(&x)
	Decide(&y)
	if x.Verdict != "ACCEPT" || !strings.Contains(x.By, "not active") || y.Verdict != "ACCEPT" || strings.Contains(y.By, "not active") {
		t.Error(x.By, "/", y.By)
	}
}
