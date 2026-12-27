// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package tally

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

var t0 = time.Date(2026, 12, 23, 10, 30, 0, 0, time.UTC)

func in(src string, port uint16, syn uint32) schema.Flow {
	return schema.Flow{VMID: 9, Dir: "in", Proto: 6, Src: src, Dst: "10.0.0.1", Dport: port, Flags: schema.TCPFlags{SYN: syn}}
}

func where(ip string) schema.Geo {
	if ip == "8.8.8.8" {
		return schema.Geo{Country: "US", Org: "Example"}
	}
	return schema.Geo{}
}

func TestOnlyFromOutside(t *testing.T) {
	x := New(t0)
	x.SetOwn([]schema.Neighbor{{IP: "2001:db8:1:2::5"}, {IP: "9.9.9.9"}})
	out := in("8.8.8.8", 22, 1)
	out.Dir = "out"
	udp := in("8.8.8.8", 53, 1)
	udp.Proto = 17
	x.Add([]schema.Flow{
		in("8.8.8.8", 22, 3), in("8.8.8.8", 443, 0), out, udp,
		in("192.168.0.9", 22, 1), in("100.64.1.1", 22, 1), in("9.9.9.9", 22, 1), in("2001:db8:1:2::9", 22, 1), in("fe80::1", 22, 1), in("x", 22, 1),
		{Dir: "out", Proto: 6, Src: "10.0.0.1", Dst: "8.8.8.8", Sport: 22, Flags: schema.TCPFlags{SYNACK: 2}},
		{Dir: "out", Proto: 6, Src: "10.0.0.1", Dst: "7.7.7.7", Sport: 22, Flags: schema.TCPFlags{SYNACK: 2}},
	}, false, t0, where)
	s := x.Snapshot(t0)
	w := s.Windows["day"]
	if w.Syn != 3 || w.Sources != 1 || len(recent(x, t0)) != 1 || recent(x, t0)[0].Answered != 2 || w.Countries[0].Code != "US" || w.Hours[23] != 3 {
		t.Errorf("%+v", s)
	}
}

func TestOwnPublicIPIsNotOutside(t *testing.T) {
	x := New(t0)
	x.Add([]schema.Flow{in("8.8.8.8", 22, 1), in("8.8.8.9", 22, 1), in("7.7.7.7", 22, 1)}, false, t0, where)
	x.SetPublic([]string{"8.8.8.8", "7.7.7.7", ""})
	x.Add([]schema.Flow{in("8.8.8.8", 23, 5)}, false, t0, where)
	x.SetPublic([]string{"6.6.6.6"}) // IP が変わっても、前のものは数えない
	x.Add([]schema.Flow{in("8.8.8.8", 23, 5)}, false, t0, where)
	if l := recent(x, t0); len(l) != 1 || l[0].IP != "8.8.8.9" || len(x.st.Nets) != 1 || x.netPorts != 1 || x.Snapshot(t0).Windows["day"].Syn != 3 {
		t.Errorf("%+v %+v", l, x.st.Nets)
	}
}

func TestWindows(t *testing.T) {
	x := New(t0)
	x.Add([]schema.Flow{in("8.8.8.8", 22, 1)}, false, t0, where)
	x.Add([]schema.Flow{in("1.1.1.1", 8006, 2)}, true, t0.Add(30*time.Hour), where)
	s := x.Snapshot(t0.Add(30 * time.Hour))
	for name, want := range map[string][2]uint64{"day": {2, 1}, "week": {3, 2}, "all": {3, 2}} {
		if w := s.Windows[name]; w.Syn != want[0] || w.Sources != want[1] || w.PVE != 2 || !w.Truncated {
			t.Errorf("%s %+v", name, w)
		}
	}
	if h := s.Windows["week"].Hours; h[167] != 2 || h[137] != 1 {
		t.Error(h)
	}
}

// 上位に入らなくても、種類が上限を超えていても、PVE の画面を狙ったものは数え落とさない
func TestPVEPortIsNeverTrimmed(t *testing.T) {
	x := New(t0)
	for p := range maxKeys {
		x.Add([]schema.Flow{in("8.8.8.8", uint16(10000+p), 2)}, false, t0, where)
	}
	x.Add([]schema.Flow{in("1.1.1.1", 8006, 1)}, false, t0, where)
	x.Add([]schema.Flow{in("1.1.1.1", 22, 1)}, false, t0.Add(time.Hour), where) // 前の時間を上位だけにする
	if n := len(x.st.Hours[0].Ports); n != keepTop+1 {
		t.Error(n)
	}
	for name, w := range x.Snapshot(t0.Add(time.Hour)).Windows {
		if w.PVE != 1 {
			t.Error(name, w.PVE)
		}
	}
}

// ゲストが何を返したか（SYN-ACK・RST・何も返さない）を分ける
func TestReplies(t *testing.T) {
	x := New(t0)
	out := func(dst string, fl schema.TCPFlags) schema.Flow {
		return schema.Flow{Dir: "out", Proto: 6, Src: "10.0.0.1", Dst: dst, Flags: fl}
	}
	x.Add([]schema.Flow{in("8.8.8.8", 22, 1), in("1.1.1.1", 23, 1), in("9.9.9.9", 24, 1),
		out("8.8.8.8", schema.TCPFlags{SYNACK: 1, RST: 1}), out("1.1.1.1", schema.TCPFlags{RST: 1}), out("7.7.7.7", schema.TCPFlags{RST: 1})}, false, t0, where)
	want := map[string][2]uint64{"8.8.8.8": {1, 0}, "1.1.1.1": {0, 1}, "9.9.9.9": {0, 0}}
	l := recent(x, t0)
	if len(l) != len(want) {
		t.Fatal(l)
	}
	for _, s := range l {
		if w := want[s.IP]; s.Answered != w[0] || s.Reset != w[1] {
			t.Error(s.IP, s.Answered, s.Reset)
		}
	}
}

func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	x, err := Load(dir, t0)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := x.Encode(); b != nil {
		t.Error("変わっていないのに書こうとした")
	}
	x.Add([]schema.Flow{in("8.8.8.8", 22, 5), in("2606:4700::1", 23, 1)}, false, t0, where)
	b, err := x.Encode()
	if err != nil || Write(dir, b) != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(dir, fileName)); st.Mode().Perm() != 0o600 {
		t.Error(st.Mode())
	}
	y, err := Load(dir, t0.Add(time.Hour))
	if err != nil || !reflect.DeepEqual(x.Snapshot(t0), y.Snapshot(t0)) {
		t.Errorf("%v\n%+v\n%+v", err, x.Snapshot(t0), y.Snapshot(t0))
	}
	y.Add([]schema.Flow{in("8.8.8.8", 22, 1)}, false, t0.Add(time.Hour), where) // 続きから数えられる
	if n := y.Snapshot(t0.Add(time.Hour)).Windows["all"].Syn; n != 7 {
		t.Error(n)
	}
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte("broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if z, err := Load(dir, t0); err == nil || z == nil || z.Snapshot(t0).Windows["all"].Syn != 0 {
		t.Error("壊れたファイル", err)
	}
	if _, err := os.Stat(filepath.Join(dir, fileName+".bad")); err != nil {
		t.Error(err)
	}
}

func TestLimits(t *testing.T) {
	x := New(t0)
	for i := 0; i < maxSources+10; i++ {
		x.Add([]schema.Flow{in(fmt.Sprintf("5.%d.%d.%d", i>>16, i>>8&255, i&255), uint16(i), 1)}, false, t0.Add(time.Duration(i)*time.Millisecond), where)
	}
	x.Add([]schema.Flow{in("8.8.8.8", 1, 1)}, false, t0.Add(time.Hour), where)
	w := x.Snapshot(t0.Add(time.Hour)).Windows["all"]
	if w.Syn != maxSources+11 || w.Sources > maxSources || !w.More {
		t.Errorf("%d %d %v", w.Syn, w.Sources, w.More)
	}
	if n := len(x.st.Hours[0].Ports); n != keepTop+1 { // 上位と、必ず残す 8006
		t.Error(n)
	}
	b, _ := x.Encode()
	t.Log("保存の大きさ（圧縮前）", len(b))
}

func BenchmarkSnapshot(b *testing.B) {
	x := New(t0)
	for i := 0; i < maxSources; i++ {
		x.Add([]schema.Flow{in(fmt.Sprintf("5.%d.%d.%d", i>>16, i>>8&255, i&255), uint16(i), 1)}, false, t0.Add(time.Duration(i)*30*time.Second), where)
	}
	for b.Loop() {
		x.Snapshot(t0.Add(maxSources * 30 * time.Second))
	}
}

func recent(x *Tally, now time.Time) []schema.InSource {
	l, _ := x.List(now, "all", nil, false, 100)
	return l.Sources
}

func TestList(t *testing.T) {
	x := New(t0)
	x.Add([]schema.Flow{in("8.8.8.8", 22, 5)}, false, t0, where)
	x.Add([]schema.Flow{in("1.1.1.1", 22, 1)}, false, t0.Add(time.Minute), where)
	us, none, now := "US", "", t0.Add(time.Hour)
	for _, c := range []struct {
		country *string
		top     bool
		first   string
		total   int
	}{{nil, true, "8.8.8.8", 2}, {nil, false, "1.1.1.1", 2}, {&us, false, "8.8.8.8", 1}, {&none, true, "1.1.1.1", 1}} {
		l, ok := x.List(now, "day", c.country, c.top, 1)
		if !ok || l.Total != c.total || len(l.Sources) != 1 || l.Sources[0].IP != c.first {
			t.Errorf("%+v %+v", c, l)
		}
	}
	if l, _ := x.List(t0.Add(72*time.Hour), "day", nil, true, 9); l.Total != 0 || l.Sources == nil {
		t.Error("期間", l)
	}
	if _, ok := x.List(now, "x", nil, true, 9); ok {
		t.Error("期間の名前")
	}
}

func TestTool(t *testing.T) {
	const pub = "203.0.113.5" // 0xcb007105
	base := schema.SYN{Src: "8.8.8.8", Dst: "10.0.9.21", Seq: 7, Packet: schema.Packet{Dport: 23, ID: 1, Opts: "020405b4", TTL: 50}}
	for want, f := range map[string]func(*schema.SYN){
		"": func(*schema.SYN) {}, "mirai": func(s *schema.SYN) { s.Seq = 0xcb007105 }, "zmap": func(s *schema.SYN) { s.ID = 54321 },
		"masscan": func(s *schema.SYN) { s.ID = 0x7105 ^ 23 ^ 7 }, "crafted": func(s *schema.SYN) { s.Opts = "" },
	} {
		s := base
		f(&s)
		if got := tool(s, []string{pub}); got != want {
			t.Errorf("%q want %q", got, want)
		}
	}
	x := New(t0)
	x.AddSYNs([]schema.SYN{base}, nil, t0) // まだ数えていない相手
	x.Add([]schema.Flow{in("8.8.8.8", 23, 1)}, false, t0, where)
	x.AddSYNs([]schema.SYN{base}, nil, t0)
	later := base
	later.TTL = 9
	x.AddSYNs([]schema.SYN{later}, nil, t0)
	if p := recent(x, t0)[0].Packet; p == nil || p.TTL != 50 {
		t.Errorf("%+v", p)
	}
	if k := fmt.Sprint(kinds("020405b40402080a00000000000000000103030a")); k != "[2 4 8 1 3]" {
		t.Error(k)
	}
	kinds("02") // 壊れていても止まらない
	kinds("0500ff")
}
