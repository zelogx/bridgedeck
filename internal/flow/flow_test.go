// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package flow

import (
	"testing"
	"time"
	"unsafe"

	"github.com/zelogx/bridgedeck/internal/nic"
	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestLayout(t *testing.T) {
	if s := unsafe.Sizeof(rawKey{}); s != 44 {
		t.Errorf("rawKey %d", s)
	}
	if s := unsafe.Sizeof(addrKey{}); s != 24 {
		t.Errorf("addrKey %d", s)
	}
	if s := unsafe.Sizeof(rawVal{}); s != 40 {
		t.Errorf("rawVal %d", s)
	}
}

func TestSYN(t *testing.T) {
	if s := unsafe.Sizeof(synVal{}); s != 80 {
		t.Errorf("synVal %d", s)
	}
	if s := unsafe.Sizeof(arpVal{}); s != 16 {
		t.Errorf("arpVal %d", s)
	}
	if s := unsafe.Sizeof(icmpKey{}); s != 44 {
		t.Errorf("icmpKey %d", s)
	}
	v := synVal{Family: 4, TTL: 52, Dport: [2]byte{0, 23}, Frag: [2]byte{0x40, 0}, OptLen: 4, Opts: [40]byte{2, 4, 5, 180}, Seq: [4]byte{0, 0, 1, 0}}
	s := v.schema(synKey{[16]byte{1, 2, 3, 4}})
	if s.Src != "1.2.3.4" || s.Dport != 23 || !s.DF || s.Opts != "020405b4" || s.Seq != 256 {
		t.Errorf("%+v", s)
	}
}

func TestDiff(t *testing.T) {
	c := &Collector{flows: map[rawKey]*seen{}}
	k := rawKey{Ifindex: 1}
	step := func(name string, cur map[rawKey]rawVal, complete bool, want uint64) {
		t.Helper()
		d, _ := c.diff(cur, complete)
		if d[k].Bytes != want {
			t.Errorf("%s: %d want %d", name, d[k].Bytes, want)
		}
	}
	step("初回", map[rawKey]rawVal{k: {Bytes: 100}}, true, 100)
	step("増分", map[rawKey]rawVal{k: {Bytes: 150}}, true, 50)
	step("変化なし", map[rawKey]rawVal{k: {Bytes: 150}}, true, 0)
	step("走査の中断", nil, false, 0)
	step("中断の後", map[rawKey]rawVal{k: {Bytes: 170}}, true, 20)
	step("作り直し", map[rawKey]rawVal{k: {Bytes: 30}}, true, 30)
	for i := 0; i < idleRounds-1; i++ {
		if _, idle := c.diff(map[rawKey]rawVal{k: {Bytes: 30}}, true); len(idle) != 0 {
			t.Fatal("早すぎる", i)
		}
	}
	if _, idle := c.diff(map[rawKey]rawVal{k: {Bytes: 30}}, true); len(idle) != 1 {
		t.Error("消されない")
	}
}

func TestFlow(t *testing.T) {
	k := rawKey{Family: 4, Dir: 1, Proto: 6, Sport: [2]byte{0x01, 0xbb}}
	copy(k.Src[:], []byte{10, 0, 0, 1})
	f := k.flow(nic.NIC{VMID: 101, Net: "net0"}, rawVal{})
	if f.Src != "10.0.0.1" || f.Sport != 443 || f.Dir != "in" {
		t.Errorf("%+v", f)
	}
}

func TestKeep(t *testing.T) {
	big, syn := schema.Flow{Bytes: 9000}, schema.Flow{Bytes: 74, Flags: schema.TCPFlags{SYN: 1}}
	out, cut := keep([]schema.Flow{big, big, big, big, big, syn, {Bytes: 70}, syn, syn}, 4)
	if len(out) != 6 || out[4].Flags.SYN != 1 || out[5].Flags.SYN != 1 || len(cut) != 3 {
		t.Errorf("out=%v cut=%v", out, cut)
	}
	if out, cut := keep([]schema.Flow{big, syn}, 2); len(out) != 2 || cut != nil {
		t.Errorf("out=%v cut=%v", out, cut)
	}
}

func TestAsk(t *testing.T) {
	if s := unsafe.Sizeof(askVal{}); s != 32 {
		t.Errorf("askVal %d", s)
	}
	const sec = uint64(time.Second)
	for name, c := range map[string]struct {
		v    askVal
		want bool
	}{
		"3 回聞いて、返事がない":   {askVal{First: 97 * sec, Last: 99 * sec, N: 3}, true},
		"まだ 2 回":         {askVal{First: 98 * sec, Last: 99 * sec, N: 2}, false},
		"いま聞いたところ":       {askVal{First: 97 * sec, Last: 100*sec - 1, N: 3}, false},
		"返事が来た":          {askVal{First: 97 * sec, Last: 99 * sec, Answered: 99 * sec, N: 3}, false},
		"前は返事があり、その後はない": {askVal{First: 97 * sec, Last: 99 * sec, Answered: 50 * sec, N: 3}, true},
		"もう聞いていない":       {askVal{First: 10 * sec, Last: 12 * sec, N: 3}, false},
	} {
		if c.v.silent(100*sec) != c.want {
			t.Error(name)
		}
	}
}
