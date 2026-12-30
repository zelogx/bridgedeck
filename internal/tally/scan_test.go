// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package tally

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

func one(t *testing.T, x *Tally, now time.Time, w string) schema.Scan {
	t.Helper()
	s := x.Snapshot(now).Windows[w]
	if s.ScanNets != 1 || len(s.Scans) != 1 {
		t.Fatalf("%s %+v", w, s.Scans)
	}
	return s.Scans[0]
}

func TestScans(t *testing.T) {
	try := func(x *Tally, ip string, port int, at time.Time) {
		x.Add([]schema.Flow{in(ip, num.U16(port), 1)}, false, at, where)
	}
	// 1 つの IP が続けて試す
	x := New(t0)
	for i := range 12 {
		try(x, "8.8.8.8", 100+i, t0.Add(time.Duration(i)*time.Second))
	}
	if s := one(t, x, t0, "all"); !s.Fast || s.Slow || s.Split || s.Kinds != 12 || s.Sources != 1 || s.Net != "8.8.8.0/24" || s.Ports[0] != 111 {
		t.Errorf("速い: %+v", s)
	}
	// 12 の IP が、10 分おきに 1 つずつ試す。IP ごとでは 1 種類しか見えない
	x = New(t0)
	for i := range 12 {
		try(x, fmt.Sprintf("1.2.3.%d", i), 100+i, t0.Add(time.Duration(i)*10*time.Minute))
	}
	now := t0.Add(2 * time.Hour)
	if s := one(t, x, now, "day"); s.Fast || !s.Slow || !s.Split || s.Sources != 12 {
		t.Errorf("分ける: %+v", s)
	}
	if r := recent(x, now)[0]; !r.Scan {
		t.Error("相手に目印がない")
	}
	// 期間を過ぎたポートは数えない
	if w := x.Snapshot(t0.Add(48 * time.Hour)).Windows; w["day"].ScanNets != 0 || w["week"].ScanNets != 1 {
		t.Error("期間")
	}
	// 同じポートを何度試しても、また 9 種類までなら、スキャンにしない
	x = New(t0)
	for i := range 90 {
		try(x, "8.8.8.8", 100+i%9, t0)
	}
	if n := x.Snapshot(t0).Windows["all"].ScanNets; n != 0 {
		t.Error("9 種類", n)
	}
}

func TestScanStateAndLimits(t *testing.T) {
	x, dir := New(t0), t.TempDir()
	for i := range 12 {
		x.Add([]schema.Flow{in("8.8.8.8", uint16(100+i), 1)}, false, t0.Add(time.Duration(i)*10*time.Minute), where)
	}
	now := t0.Add(2 * time.Hour)
	reload := func() *Tally {
		x.dirty = true
		b, _ := x.Encode()
		if err := Write(dir, b); err != nil {
			t.Fatal(err)
		}
		y, err := Load(dir, now)
		if err != nil {
			t.Fatal(err)
		}
		return y
	}
	if y := reload(); y.netPorts != 12 || one(t, y, now, "day").Kinds != 12 {
		t.Error("読み直し")
	}
	x.st.Nets = nil // まとまりの記録がない、前の版のファイル
	if y := reload(); one(t, y, now, "day").Fast || !one(t, y, now, "day").Slow {
		t.Error("前の版からの作り直し")
	}
	x = New(t0)
	for i := range 260 {
		for p := range 1000 {
			x.touch(in4(i), uint16(p), int64(i), "", "", 1)
		}
	}
	n := 0
	for _, w := range x.st.Nets {
		n += len(w.Ports)
	}
	if n != x.netPorts || n > maxNetPorts {
		t.Error("上限", n, x.netPorts)
	}
}
func in4(i int) netip.Addr {
	var b [4]byte
	binary.BigEndian.PutUint16(b[1:], num.U16(i))
	b[0], b[3] = 8, 1
	return netip.AddrFrom4(b)
}
