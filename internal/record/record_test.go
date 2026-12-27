// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package record

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

var t0 = time.Unix(1_800_000_000/3600*3600, 0)

func reply(vmid int, src, dst string, sport uint16) schema.Flow {
	return schema.Flow{VMID: vmid, Dir: "out", Proto: 6, Src: src, Dst: dst, Sport: sport, Dport: 50000, Flags: schema.TCPFlags{SYNACK: 1}}
}

func TestListening(t *testing.T) {
	r, wan := New(), func(ip string) bool { return ip == "203.0.113.9" }
	r.SetOwn([]schema.Neighbor{{VMID: 100, IP: "10.0.0.5"}, {VMID: 103, IP: "10.0.0.1"}})
	rst := reply(100, "10.0.0.5", "10.0.0.9", 23)
	rst.Flags = schema.TCPFlags{RST: 1}
	in := reply(100, "10.0.0.9", "10.0.0.5", 443)
	in.Dir = "in"
	r.Add([]schema.Flow{
		reply(100, "10.0.0.5", "10.0.0.9", 80), reply(100, "10.0.0.5", "10.0.0.9", 22),
		reply(103, "10.0.0.5", "203.0.113.9", 80),   // ルーターが中継した、ほかのゲストの返信
		reply(103, "198.51.100.1", "10.0.0.5", 443), // ルーターが中継した、外のサーバーの返信
		reply(104, "10.0.0.7", "10.0.0.9", 80),      // 持ち主の分からない IP
		rst, in,
	}, t0, wan)
	kinds := r.Kinds()
	l := r.Listening(t0).Guests
	if len(l) != 1 || l[0].VMID != 100 || len(l[0].Ports) != 2 || l[0].Ports[0].Port != 22 || l[0].Ports[1].Port != 80 || l[0].Ports[1].Wan != 0 {
		t.Fatalf("got %+v", l)
	}
	r.Add([]schema.Flow{reply(100, "10.0.0.5", "10.0.0.9", 80)}, t0.Add(time.Minute), wan)
	if r.Kinds() != kinds {
		t.Fatal("同じポートへの接続は、急いで伝える変化ではない")
	}
	r.Add([]schema.Flow{reply(100, "10.0.0.5", "203.0.113.9", 80)}, t0.Add(2*time.Minute), wan)
	p := r.Listening(t0).Guests[0].Ports[1]
	if r.Kinds() == kinds || p.N != 3 || p.Wan != t0.Unix()+120 || p.First != t0.Unix() {
		t.Fatalf("外部に返したことが残らない: %+v", p)
	}
	if l := r.Listening(t0.Add(keepPorts + time.Hour)).Guests; len(l) != 0 {
		t.Fatalf("使われなくなったポートが残る: %+v", l)
	}
}

func TestPortLimitAndKeep(t *testing.T) {
	r := New()
	r.SetOwn([]schema.Neighbor{{VMID: 100, IP: "10.0.0.5"}, {VMID: 101, IP: "10.0.0.6"}})
	no := func(string) bool { return false }
	for i := range maxPorts + 10 {
		r.Add([]schema.Flow{reply(100, "10.0.0.5", "10.0.0.9", uint16(1000+i))}, t0.Add(time.Duration(i)*time.Second), no)
	}
	r.Add([]schema.Flow{reply(101, "10.0.0.6", "10.0.0.9", 22)}, t0, no)
	l := r.Listening(t0).Guests
	if len(l) != 2 || len(l[0].Ports) != maxPorts || l[0].Ports[0].Port != 1010 {
		t.Fatalf("古いものから捨てていない: %d 件、先頭 %d", len(l[0].Ports), l[0].Ports[0].Port)
	}
	r.Keep([]int{101})
	if l := r.Listening(t0).Guests; len(l) != 1 || l[0].VMID != 101 {
		t.Fatalf("消えたゲストが残る: %+v", l)
	}
}

func TestCount(t *testing.T) {
	r, c := New(), map[string][2]uint64{"tap100i0": {1000, 5000}, "tap100i1": {0, 0}}
	read := func(n string) (uint64, uint64, bool) { v, ok := c[n]; return v[0], v[1], ok }
	nics := []schema.NIC{{VMID: 100, Name: "tap100i0"}, {VMID: 100, Name: "tap100i1"}, {VMID: 101, Name: "veth101i0"}}
	cpu := uint64(9_000_000)
	step := func(at time.Duration) { r.Count(nics, map[int]uint64{100: cpu, 200: 7}, t0.Add(at), read) }
	r.Count(nil, nil, t0.Add(-time.Minute), read) // NIC がまだ届いていない間は、数えた時間に入れない
	step(0)                                       // 始める前の分は数えない
	c["tap100i0"], c["tap100i1"] = [2]uint64{1100, 5700}, [2]uint64{10, 20}
	cpu += 30_000_000
	step(time.Minute)
	c["tap100i0"] = [2]uint64{50, 60} // 再起動で 0 に戻った
	cpu = 2_000_000
	step(2 * time.Minute)
	if g := r.st.Hours[0].G[100]; g != [2]uint64{160, 780} || r.st.Hours[0].S != 120 {
		t.Fatalf("got %v、%d 秒", g, r.st.Hours[0].S)
	}
	if c := r.st.Hours[0].C; c[100] != 32_000 || len(c) != 2 { // NIC のないゲストの CPU も数える
		t.Fatalf("CPU 時間: %v", c)
	}
	c["tap100i0"] = [2]uint64{9050, 60}
	step(time.Hour) // 長く空いた間の分は、どの時間のものか分からない
	if len(r.st.Hours) != 1 {
		t.Fatal("空いた間の分を数えた")
	}
	step(time.Hour + time.Minute)
	if len(r.st.Hours) != 2 || r.st.Hours[1].S != 60 {
		t.Fatalf("次の時間に分かれない: %+v", r.st.Hours)
	}
	for i := range maxHours + 5 {
		r.hour(t0.Add(time.Duration(i+2) * time.Hour))
	}
	if len(r.st.Hours) != maxHours {
		t.Fatalf("%d 時間分も残っている", len(r.st.Hours))
	}
}

func TestSave(t *testing.T) {
	dir, r := t.TempDir(), New()
	if b, err := r.Encode(); b != nil || err != nil {
		t.Fatal("変わっていないのに書こうとした")
	}
	r.SetOwn([]schema.Neighbor{{VMID: 100, IP: "10.0.0.5"}})
	r.Add([]schema.Flow{reply(100, "10.0.0.5", "10.0.0.9", 80)}, t0, func(string) bool { return true })
	r.Count([]schema.NIC{{VMID: 100, Name: "a"}}, nil, t0, func(string) (uint64, uint64, bool) { return 1, 1, true })
	r.Count([]schema.NIC{{VMID: 100, Name: "a"}}, nil, t0.Add(time.Minute), func(string) (uint64, uint64, bool) { return 5, 8, true })
	b, err := r.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if err := Write(dir, b); err != nil {
		t.Fatal(err)
	}
	r, err = Load(dir)
	if err != nil || r.Listening(t0).Guests[0].Ports[0].Port != 80 || r.st.Hours[0].G[100] != [2]uint64{4, 7} {
		t.Fatalf("続きから始まらない: %v %+v", err, r.st)
	}
	path := filepath.Join(dir, fileName)
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if r, err = Load(dir); err == nil || r == nil {
		t.Fatal("壊れたファイルを知らせない")
	}
	if _, err := os.Stat(path + ".bad"); err != nil {
		t.Fatal("壊れたファイルを残していない")
	}
}

// 起動した直後は、IP の持ち主が分からない。名乗ったところで、待っていた分を数える
func TestLateOwner(t *testing.T) {
	r, wan := New(), func(ip string) bool { return ip == "203.0.113.9" }
	r.Add([]schema.Flow{
		reply(100, "10.0.0.5", "203.0.113.9", 80), reply(100, "10.0.0.5", "10.0.0.9", 80),
		reply(103, "10.0.0.5", "203.0.113.9", 80), // 同じ通信を、ルーターが中継した分
		reply(103, "203.0.113.9", "10.0.0.5", 443),
	}, t0, wan)
	if len(r.Listening(t0).Guests) != 0 || len(r.wait) != 2 {
		t.Fatalf("待ち方がおかしい: %v", r.wait)
	}
	r.SetOwn([]schema.Neighbor{{VMID: 100, IP: "10.0.0.5"}})
	l := r.Listening(t0).Guests
	if len(l) != 1 || l[0].VMID != 100 || l[0].Ports[0].N != 2 || l[0].Ports[0].Wan == 0 || len(r.wait) != 0 {
		t.Fatalf("got %+v、残り %v", l, r.wait)
	}
}
