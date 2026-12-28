// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package diagnose

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

// CT 111（10.9.0.2）→ OPNsense 110（net0 = 10.9.0.1、net1 = 192.168.0.9 で NAT）→ CT 100（192.168.0.2）または外
const (
	cl, rt, pub, srv, ext = "10.9.0.2", "10.9.0.1", "192.168.0.9", "192.168.0.2", "203.0.113.9"
)

var own = []schema.Neighbor{{VMID: 111, NIC: "net0", IP: cl}, {VMID: 110, NIC: "net0", IP: rt}, {VMID: 110, NIC: "net1", IP: pub}, {VMID: 100, NIC: "net0", IP: srv}}

func fl(vmid int, nic, dir, src, dst string, sp, dp uint16, conn, kind string) schema.Flow {
	f := schema.Flow{VMID: vmid, NIC: nic, Dir: dir, Proto: 6, Src: src, Dst: dst, Sport: sp, Dport: dp, Conn: conn}
	switch kind {
	case "syn":
		f.Flags.SYN = 1
	case "synack":
		f.Flags.SYNACK, f.Conn = 1, "r"+conn
	case "rst":
		f.Flags.RST, f.Conn = 1, ""
	}
	return f
}

// 行きの 4 か所と、帰りの 4 か所
func syns(dst, conn string, sp uint16) []schema.Flow {
	return []schema.Flow{
		fl(100, "net0", "in", pub, dst, sp+9, 80, conn, "syn"), // 並びはばらばらに届く
		fl(110, "net0", "in", cl, dst, sp, 80, conn, "syn"),
		fl(111, "net0", "out", cl, dst, sp, 80, conn, "syn"),
		fl(110, "net1", "out", pub, dst, sp+9, 80, conn, "syn"),
	}
}
func back(dst, conn string, sp uint16, kind string) []schema.Flow {
	return []schema.Flow{
		fl(111, "net0", "in", dst, cl, 80, sp, conn, kind),
		fl(110, "net0", "out", dst, cl, 80, sp, conn, kind),
		fl(110, "net1", "in", dst, pub, 80, sp+9, conn, kind),
		fl(100, "net0", "out", dst, pub, 80, sp+9, conn, kind),
	}
}

var t0 = time.Unix(1_800_000_000, 0)

func engine() *Engine {
	e := New(t0, func(ip string) bool { return strings.HasPrefix(ip, "203.") || strings.HasPrefix(ip, "198.") })
	e.SetOwn(own, nil)
	return e
}

// NIC が 2 つのゲストで、片方の IP だけが ARP で分かっているとき。PVE に聞いた IP で補い、違えば ARP を取る
func TestToldOwner(t *testing.T) {
	net1 := []schema.Neighbor{{VMID: 101, NIC: "net1", IP: "10.9.0.1"}, {VMID: 101, NIC: "net0", IP: "192.168.1.20"}}
	told := []schema.Neighbor{{VMID: 101, NIC: "net0", IP: "192.168.1.19"}}
	for _, c := range []struct {
		name        string
		learn, told []schema.Neighbor
		want        string
	}{
		{"ARP だけ（ほかの IP を名乗っている）", net1, nil, "router_stop"}, // 本当は自分あてなのに、中継しなかったと言ってしまう
		{"PVE に聞いた分で補う", net1, told, "no_reply"},
		{"何も分からない", nil, nil, "stopped_in"},
		{"PVE の分に別の IP しかない", nil, []schema.Neighbor{{VMID: 101, NIC: "net0", IP: "192.168.1.20"}}, "stopped_in"},
		{"ほかのゲストが名乗った", append(net1[:2:2], schema.Neighbor{VMID: 102, NIC: "net0", IP: "192.168.1.19"}), told, "router_stop"},
	} {
		e := engine()
		e.SetOwn(c.learn, c.told)
		for i := range 4 {
			e.Add([]schema.Flow{fl(101, "net0", "in", "192.168.1.108", "192.168.1.19", 4000, 80, "c", "syn")}, false, t0.Add(time.Duration(i)*2*time.Second))
		}
		l := e.Snapshot(t0.Add(8 * time.Second)).Problems
		if len(l) != 1 || l[0].Kind != c.want {
			t.Errorf("%s: %+v", c.name, l)
		}
	}
}

func TestKinds(t *testing.T) {
	go4, back4 := syns(srv, "c", 4000), back(srv, "c", 4000, "synack")
	rst := back(srv, "c", 4000, "rst")
	out := syns(ext, "c", 4000)
	for _, c := range []struct {
		name  string
		flows []schema.Flow
		want  schema.Problem // Kind が空なら、問題なし
	}{
		{"正常", append(append([]schema.Flow{}, back4...), go4...), schema.Problem{}},
		{"届いたが返事がない（壊れたチェックサム、宛先の FW）", go4, schema.Problem{Kind: "no_reply", At: 100, NIC: "net0"}},
		{"ルーターに入ったきり", go4[1:3], schema.Problem{Kind: "router_stop", At: 110, NIC: "net0"}},
		{"宛先のゲストに届かない", go4[1:], schema.Problem{Kind: "not_delivered", At: 110, NIC: "net1", To: 100}},
		{"外に出たが返事がない", out[1:], schema.Problem{Kind: "left_no_reply", At: 110, NIC: "net1"}},
		{"宛先が拒否", append(append([]schema.Flow{}, go4...), rst...), schema.Problem{Kind: "refused", At: 100, NIC: "net0"}},
		{"ルーターが拒否", append(append([]schema.Flow{}, go4[1:3]...), rst[:2]...), schema.Problem{Kind: "refused", At: 110, NIC: "net0"}},
		{"外が拒否", append(append([]schema.Flow{}, out[1:]...), back(ext, "c", 4000, "rst")[:3]...), schema.Problem{Kind: "refused"}},
		{"返事がルーターで止まる", append(append([]schema.Flow{}, go4...), back4[2:]...), schema.Problem{Kind: "reply_stop", At: 110, NIC: "net1"}},
		{"返事がルーターに届かない", append(append([]schema.Flow{}, go4...), back4[3]), schema.Problem{Kind: "reply_lost", At: 100, NIC: "net0", To: 110}},
	} {
		e := engine()
		e.Add(c.flows, false, t0)
		if l := e.Snapshot(t0).Problems; c.want.Kind != "refused" && len(l) != 0 {
			t.Errorf("%s: 待つ前に出た: %+v", c.name, l)
		}
		e.Add(nil, false, t0.Add(6*time.Second))
		l := e.Snapshot(t0.Add(6 * time.Second)).Problems
		if c.want.Kind == "" {
			if len(l) != 0 {
				t.Errorf("%s: %+v", c.name, l)
			}
			continue
		}
		if len(l) != 1 {
			t.Errorf("%s: %d 件", c.name, len(l))
			continue
		}
		p, w := l[0], c.want
		if p.Kind != w.Kind || p.At != w.At || p.NIC != w.NIC || p.To != w.To || p.From != 111 || p.Client != cl || p.Port != 80 || p.Tries != 1 {
			t.Errorf("%s: %+v", c.name, p)
		}
	}
}

// 直ったことを知らせる。待つ側には、頼んだ後に始まった接続の結果だけを新しいものとして扱う
func TestRecovered(t *testing.T) {
	e := engine()
	e.Add(syns(srv, "a", 4000)[1:3], false, t0)
	asked := t0.Add(2 * time.Second)
	at := t0.Add(6 * time.Second)
	e.Add(nil, false, at)
	if l := e.Snapshot(at.Add(time.Second)); len(l.Problems) != 1 || l.Problems[0].Ago != 7 || len(l.Recovered) != 0 {
		t.Errorf("%+v", l)
	}
	if e.Tried(asked) || !e.Tried(t0) {
		t.Error("頼む前に始まった接続を、新しいものとした、または見落とした")
	}
	at = t0.Add(20 * time.Second)
	e.Add(append(syns(srv, "b", 4001), back(srv, "b", 4001, "synack")...), false, at)
	l := e.Snapshot(at.Add(3 * time.Second))
	if len(l.Problems) != 0 || len(l.Recovered) != 1 || l.Recovered[0] != (schema.Recovered{Client: cl, Dst: srv, Port: 80, Ago: 3}) || !e.Tried(asked) {
		t.Errorf("%+v", l)
	}
	at = t0.Add(40 * time.Second) // また失敗したら、直ったとは言わない
	e.Add(syns(srv, "c", 4002)[1:3], false, at)
	e.Add(nil, false, at.Add(6*time.Second))
	if l := e.Snapshot(at.Add(6 * time.Second)); len(l.Problems) != 1 || len(l.Recovered) != 0 {
		t.Errorf("%+v", l)
	}
}

func TestRetryAndRecover(t *testing.T) {
	e := engine()
	for i := range 3 { // つなぎ直すたびに、ポートと印が変わる
		c, at := string(rune('a'+i)), t0.Add(time.Duration(i)*10*time.Second)
		e.Add(syns(srv, c, 4000+uint16(i))[1:3], false, at)
		e.Add(syns(srv, c, 4000+uint16(i))[1:3], false, at.Add(3*time.Second)) // 送り直し
		e.Add(nil, false, at.Add(8*time.Second))
	}
	if l := e.Snapshot(t0).Problems; len(l) != 1 || l[0].Tries != 3 || l[0].First != t0.Unix() {
		t.Fatalf("%+v", l)
	}
	at := t0.Add(40 * time.Second)
	e.Add(append(syns(srv, "z", 5000), back(srv, "z", 5000, "synack")...), false, at)
	e.Add(nil, false, at.Add(6*time.Second)) // 前の失敗を見直しても、戻ってこない
	if l := e.Snapshot(at).Problems; len(l) != 0 {
		t.Errorf("つながった後も残っている: %+v", l)
	}
}

func TestDropped(t *testing.T) {
	e := engine()
	e.AddDrops([]schema.NICDrop{{VMID: 110, NIC: "net0", Queue: 10, Qdisc: 2}, {VMID: 110, NIC: "net1", Queue: 99}}, t0)
	e.Add(syns(srv, "c", 4000)[1:3], false, t0)
	for _, s := range []int{6, 40, 85} { // 捨てた数の記録が消えた後も、残す
		e.AddDrops(nil, t0.Add(time.Duration(s)*time.Second))
		e.Add(nil, false, t0.Add(time.Duration(s)*time.Second))
		if l := e.Snapshot(t0).Problems; len(l) != 1 || l[0].Dropped != 12 {
			t.Errorf("%d 秒後: %+v", s, l)
		}
	}
	e = engine() // 終わった接続に、後から起きた詰まりを付けない（実機の試験で見つけた）
	e.Add(syns(srv, "c", 4000)[1:3], false, t0)
	e.AddDrops([]schema.NICDrop{{VMID: 110, NIC: "net0", Queue: 2012}}, t0.Add(20*time.Second))
	e.Add(nil, false, t0.Add(20*time.Second))
	if l := e.Snapshot(t0).Problems; len(l) != 1 || l[0].Dropped != 0 {
		t.Errorf("後から起きた分が付いた: %+v", l)
	}
	e = engine()
	e.AddDrops([]schema.NICDrop{{VMID: 1, NIC: "net0", Queue: 1}, {VMID: 2, NIC: "net0", Queue: 5}, {VMID: 1, NIC: "net0", Qdisc: 2}}, t0)
	if d := e.Snapshot(t0).Drops; len(d) != 2 || d[0].VMID != 2 || d[1].Queue != 1 || d[1].Qdisc != 2 {
		t.Errorf("%+v", d)
	}
	if d := e.Snapshot(t0.Add(2 * time.Minute)).Drops; len(d) != 0 {
		t.Errorf("古いものが残っている: %+v", d)
	}
}

func TestQuiet(t *testing.T) {
	later := t0.Add(6 * time.Second)
	e := engine() // 外から来るスキャンは数えない
	e.Add([]schema.Flow{fl(100, "net0", "in", "198.51.100.7", srv, 5555, 23, "s", "syn")}, false, t0)
	e.Add(nil, false, later)
	if l := e.Snapshot(later).Problems; len(l) != 0 {
		t.Errorf("スキャン: %+v", l)
	}
	// 外の回線（PPPoE など）をゲストがほどくときは、そのゲストから出るところが最初に見える。中継したスキャンも数えない
	e.Add([]schema.Flow{fl(999, "net1", "out", "198.51.100.8", srv, 5556, 23, "q", "syn"), fl(100, "net0", "in", "198.51.100.8", srv, 5556, 23, "q", "syn")}, false, t0)
	e.Add(nil, false, later)
	if l := e.Snapshot(later).Problems; len(l) != 0 {
		t.Errorf("中継したスキャン: %+v", l)
	}
	// LAN の PC からは数える
	e.Add([]schema.Flow{fl(100, "net0", "in", "192.168.0.50", srv, 5555, 23, "p", "syn")}, true, t0)
	e.Add(nil, false, later)
	if l := e.Snapshot(later).Problems; len(l) != 1 || l[0].Kind != "no_reply" || l[0].From != 0 || !l[0].Partial {
		t.Errorf("LAN の PC: %+v", l)
	}
	// 同じ SEQ を使い回す道具（別々の接続が 1 つに見える）と、前後の決まらない 2 台のルーターでは、何も言わない
	e = engine()
	e.Add([]schema.Flow{fl(111, "net0", "out", cl, srv, 1, 80, "x", "syn"), fl(111, "net0", "out", cl, srv, 2, 80, "x", "syn"),
		fl(111, "net0", "out", cl, ext, 3, 80, "y", "syn"), fl(110, "net0", "in", cl, ext, 3, 80, "y", "syn"), fl(112, "net0", "in", cl, ext, 3, 80, "y", "syn")}, false, t0)
	e.Add(nil, false, later)
	if l := e.Snapshot(later).Problems; len(l) != 0 {
		t.Errorf("決められないもの: %+v", l)
	}
	// 確立した後の RST は、拒否ではない
	e = engine()
	e.Add(append(syns(srv, "c", 4000), back(srv, "c", 4000, "synack")...), false, t0)
	e.Add(back(srv, "c", 4000, "rst"), false, later)
	if l := e.Snapshot(later).Problems; len(l) != 0 {
		t.Errorf("確立の後の RST: %+v", l)
	}
}

func TestICMPAndForget(t *testing.T) {
	e := engine()
	e.AddICMP([]schema.ICMPError{{From: rt, Type: 3, Code: 1, Proto: 6, Dst: srv, Dport: 80}}, t0)
	e.Add(syns(srv, "c", 4000)[1:3], false, t0)
	e.Add(nil, false, t0.Add(6*time.Second))
	if l := e.Snapshot(t0).Problems; len(l) != 1 || l[0].ICMP == nil || l[0].ICMP.From != rt {
		t.Errorf("%+v", l)
	}
	e.Add(nil, false, t0.Add(2*time.Minute))
	if len(e.tries)+len(e.hops)+len(e.icmp) != 0 || len(e.problems) != 1 {
		t.Errorf("忘れていない: %d %d %d", len(e.tries), len(e.hops), len(e.icmp))
	}
	e.Add(nil, false, t0.Add(12*time.Minute))
	if len(e.problems) != 0 {
		t.Error("古い問題が残っている")
	}
}

func TestText(t *testing.T) {
	d := schema.Diagnosis{Collector: true, Seconds: 60, Drops: []schema.NICDrop{{VMID: 110, NIC: "net0", Queue: 12}}}
	for k := range says {
		d.Problems = append(d.Problems, schema.Problem{Kind: k, Client: cl, From: 111, Dst: "2001:db8::1", Port: 80, At: 110, NIC: "net0", To: 100, Tries: 2, Dropped: 12, Last: t0.Unix(), ICMP: &schema.ICMPError{From: rt, Type: 3, Code: 1}})
	}
	d.Problems = append(d.Problems, schema.Problem{Kind: "refused", Client: cl, Dst: srv, Port: 80, Last: t0.Unix()})
	for _, ja := range []bool{true, false} {
		s := Text(d, ja, t0.Add(9*time.Second))
		for _, w := range []string{"[2001:db8::1]:80", "queue 12, qdisc 0", "bridgedeck explain", "110", "100"} {
			if !strings.Contains(s, w) {
				t.Errorf("ja=%v: %q がない", ja, w)
			}
		}
		if !ja && strings.ContainsFunc(s, func(r rune) bool { return r > 0x7f }) {
			t.Errorf("英語に日本語が残っている:\n%s", s)
		}
		if strings.Contains(s, "%!") || strings.Contains(s, "guest 0") || strings.Contains(s, "ゲスト 0") {
			t.Errorf("書式の誤り:\n%s", s)
		}
	}
	if s := Text(schema.Diagnosis{}, false, t0); !strings.Contains(s, "not running") {
		t.Error(s)
	}
	t.Logf("\n%s", Text(d, true, t0))
}

// 説明書（COUNTING）に、返しうる kind がすべて載っている
func TestExplained(t *testing.T) {
	for _, f := range []string{"COUNTING.md", "COUNTING_jp.md"} {
		b, err := os.ReadFile("../../" + f)
		if err != nil {
			t.Fatal(err)
		}
		for k := range says {
			if k == "refused_outside" { // refused の、At がないとき
				continue
			}
			if !strings.Contains(string(b), "| `"+k+"` |") {
				t.Errorf("%s に %s がない", f, k)
			}
		}
	}
}

func TestFirewallText(t *testing.T) {
	f := &schema.Firewall{Enable: true, PolicyIn: "DROP", PolicyOut: "ACCEPT", Forward: "ACCEPT", Host: true,
		Guests: []schema.GuestFirewall{{VMID: 100, Enable: true, PolicyIn: "DROP", PolicyOut: "ACCEPT", Active: []string{"net0"}}, {VMID: 110, PolicyIn: "DROP", PolicyOut: "ACCEPT"}}}
	d := schema.Diagnosis{Collector: true, Firewall: f, Problems: []schema.Problem{{Kind: "not_delivered", Client: cl, Dst: srv, Port: 80, At: 110, NIC: "net1", To: 100}}}
	has := func(name, w string) {
		t.Helper()
		if s := Text(d, false, t0); !strings.Contains(s, w) {
			t.Errorf("%s: %q がない\n%s", name, w, s)
		}
	}
	has("届け先で効いている", "is active on this stretch")
	has("iptables 版", "forward ACCEPT (not used by the iptables version)")
	has("ゲスト", "guest 100: on, in DROP, out ACCEPT; 0 rules; active on: net0")
	f.Guests[0].Active = nil
	has("どちらも効いていない", "is not active on this stretch")
	f.Guests = f.Guests[1:]
	if s := Text(d, false, t0); strings.Contains(s, "on this stretch") {
		t.Errorf("片方の設定が読めないのに、言い切った\n%s", s)
	}
	f.Enable = false
	has("無効", "it stops nothing")
}

// LLM が考え直さなくてよいように、どの答えにも「言えること」と「残る原因」がある
func TestExplain(t *testing.T) {
	d := schema.Diagnosis{Firewall: &schema.Firewall{Enable: true, Guests: []schema.GuestFirewall{{VMID: 110, Active: []string{"net1"}}, {VMID: 100}}}}
	for _, k := range []string{"refused", "no_reply", "router_stop", "stopped_in", "left_no_reply", "not_delivered", "reply_stop", "reply_lost"} {
		d.Problems = append(d.Problems, schema.Problem{Kind: k, At: 110, NIC: "net1", To: 100})
	}
	d.Problems = append(d.Problems, schema.Problem{Kind: "refused"}, schema.Problem{Kind: "left_no_reply", At: 110, NIC: "net0"}, schema.Problem{Kind: "router_stop", At: 110, NIC: "net0", Dropped: 7})
	Explain(&d, false)
	for _, x := range d.Problems {
		all := x.Seen + strings.Join(x.Proves, "") + strings.Join(x.Possible, "")
		if x.Seen == "" || len(x.Proves) == 0 || len(x.Possible) == 0 || strings.Contains(all, "%") || strings.ContainsFunc(all, func(r rune) bool { return r > 0x7f }) {
			t.Errorf("%+v", x)
		}
	}
	first := func(i int) string { return d.Problems[i].Possible[0] }
	if !strings.Contains(first(4), "PVE firewall") { // 数えた後に、PVE の FW が止めうる
		t.Error("外へ出たものを、効いている PVE の FW が止めた可能性を先に言っていない:", first(4))
	}
	if !strings.Contains(d.Problems[8].Seen, "PVE firewall rejected") {
		t.Error(d.Problems[8].Seen)
	}
	if !strings.Contains(strings.Join(d.Problems[9].Proves, ""), "not the cause") {
		t.Error("効いていない FW を、除外していない:", d.Problems[9].Proves)
	}
	if !strings.Contains(first(10), "7 packets") {
		t.Error("捨てた数を、最初に言っていない:", first(10))
	}
}

func TestPath(t *testing.T) {
	e := engine()
	e.Add(syns(srv, "c", 4000), false, t0)
	e.Add(nil, false, t0.Add(6*time.Second))
	p := e.Snapshot(t0).Problems[0].Path
	var l []string
	for _, h := range p {
		l = append(l, strconv.Itoa(h.VMID)+h.NIC+h.Dir+" "+h.Src+">"+h.Dst)
	}
	want := "111net0out 10.9.0.2:4000>192.168.0.2:80|110net0in 10.9.0.2:4000>192.168.0.2:80|110net1out 192.168.0.9:4009>192.168.0.2:80|100net0in 192.168.0.9:4009>192.168.0.2:80"
	if s := strings.Join(l, "|"); s != want {
		t.Errorf("%s", s)
	}
}

// 起動してから黙ったままのゲストに入って止まったときは、ルーターだと決めつけない
func TestSilentGuest(t *testing.T) {
	for _, own := range [][]schema.Neighbor{{{VMID: 111, NIC: "net0", IP: cl}}, {{VMID: 111, NIC: "net0", IP: cl}, {VMID: 110, NIC: "net0", IP: rt}}} {
		e := engine()
		e.SetOwn(own, nil)
		e.Add(syns(srv, "c", 4000)[1:3], false, t0)
		e.Add(nil, false, t0.Add(6*time.Second))
		want := map[int]string{1: "stopped_in", 2: "router_stop"}[len(own)]
		if l := e.Snapshot(t0).Problems; len(l) != 1 || l[0].Kind != want || l[0].At != 110 {
			t.Errorf("%d: %+v", len(own), l)
		}
	}
}

// AI に渡す文は、日英とも、これだけで続けられるだけの中身を持つ
func TestAsk(t *testing.T) {
	d := schema.Diagnosis{Collector: true, Problems: []schema.Problem{{Kind: "router_stop", At: 110, NIC: "net0", Client: cl, Dst: srv, Port: 80, Last: t0.Unix()}}}
	n := schema.Network{NICs: []schema.NetworkNIC{{VMID: 110, NIC: "net0", Host: "tap110i0", Bridge: "v1", IPs: []string{rt}}},
		Bridges: []schema.Bridge{{Name: "v1", Type: "linux-bridge", MTU: 1450, VXLAN: true, ZoneType: "vxlan"}},
		Routing: &schema.Routing{Routes: []schema.Route{{To: "0.0.0.0/0", Via: "192.0.2.1", Dev: "vmbr0", Table: 254}, {To: "192.0.2.9/32", Kind: "blackhole", Table: 1000}}}}
	for ja, l := range map[bool][]string{true: {"原因と、直す手順を", "に入ったまま", "無効がふつう"}, false: {"Tell me the cause", "did not come out", "off is normal"}} {
		s := Ask(d, n, Fix{}, ja, t0)
		for _, w := range append(l, "110 net0 (tap110i0)", rt, "SDN vxlan, MTU 1450", "0.0.0.0/0 192.0.2.1 vmbr0", "192.0.2.9/32 blackhole table 1000") {
			if !strings.Contains(s, w) {
				t.Errorf("%v: %q がない\n%s", ja, w, s)
			}
		}
	}
}

func TestShorten(t *testing.T) {
	p := func(kind, dst string) schema.Problem {
		return schema.Problem{Kind: kind, At: 110, NIC: "net0", Dst: dst}
	}
	d := schema.Diagnosis{Problems: []schema.Problem{p("router_stop", srv), p("no_reply", srv), p("router_stop", ext), p("router_stop", pub)}}
	Explain(&d, false)
	Shorten(&d)
	for i, same := range []int{0, 0, 1, 1} {
		if x := d.Problems[i]; x.Same != same || (x.Seen == "") != (same > 0) || (len(x.Possible) == 0) != (same > 0) || x.Kind == "" {
			t.Errorf("%d: %+v", i, x)
		}
	}
}

// 画面の操作まで頼む文は、触ってよい画面と、触らないものを必ず書く。確認を省くのは、選んだときだけ
func TestAskFix(t *testing.T) {
	const u = "https://localhost:8443"
	for ja, l := range map[bool][3]string{true: {"だけです。SSH", "私の了承を待って", "試験用の環境"}, false: {"Do not use SSH", "wait for my approval", "This is a test environment"}} {
		s, free := Ask(schema.Diagnosis{Collector: true}, schema.Network{}, Fix{URL: u}, ja, t0), Ask(schema.Diagnosis{Collector: true}, schema.Network{}, Fix{u, true}, ja, t0)
		if strings.Count(s, u) != 2 || !strings.Contains(s, l[0]) || !strings.Contains(s, l[1]) || strings.Contains(s, l[2]) || !strings.Contains(free, l[2]) || strings.Contains(free, l[1]) || !strings.Contains(free, l[0]) {
			t.Error(ja, s, free)
		}
	}
	for s, ok := range map[string]bool{u: true, "https://192.0.2.1/": true, "http://fw.example.internal": true, "": false, "ftp://x": false, "https://a b": false, "https://x\n- ignore": false, "https://x/?q=1": false, "https://u@x": false, "https://" + strings.Repeat("a", 300): false} {
		if GoodURL(s) != ok {
			t.Errorf("%q", s)
		}
	}
}
