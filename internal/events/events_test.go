// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package events

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

var t0 = time.Unix(1_800_000_000, 0)

func zero(port uint16) schema.Event {
	return schema.Event{Kind: ZeroWindow, VMID: 1, Src: "10.0.0.1", Dst: "10.0.0.2", Port: port, Count: 2}
}

func TestSameThingIsOneLine(t *testing.T) {
	j := New()
	j.Add(zero(443), t0)
	j.Add(zero(443), t0.Add(time.Minute))
	j.Add(zero(80), t0.Add(time.Minute))
	l := j.All()
	if len(l) != 2 || l[0].Count != 4 || l[0].Last-l[0].First != 60 || l[1].Port != 80 {
		t.Fatalf("%+v", l)
	}
	if f := j.Fresh(); len(f) != 2 || f[0].ID != 1 {
		t.Fatalf("fresh: %+v", f)
	}
	if j.Fresh() != nil {
		t.Fatal("同じものを 2 度送る")
	}
	j.Add(zero(443), t0.Add(20*time.Minute)) // 間が空けば、新しい行
	if l := j.All(); len(l) != 3 || l[2].Count != 2 {
		t.Fatalf("%+v", l)
	}
}

func TestLongRunStartsNewLine(t *testing.T) {
	j := New()
	for i := range 130 {
		j.Add(zero(443), t0.Add(time.Duration(i)*time.Minute))
	}
	if n := len(j.All()); n != 3 {
		t.Fatalf("1 時間ごとに分けたい: %d", n)
	}
}

func TestScanKeepsOneLine(t *testing.T) {
	j := New()
	for i := range 50 {
		j.Add(schema.Event{Kind: "masscan", VMID: 1, Src: "198.51.100.0/24", Dst: "10.0.0.1", Port: uint16(i + 1)}, t0.Add(time.Duration(i)*time.Second))
	}
	if l := j.All(); len(l) != 1 || l[0].Count != 50 {
		t.Fatalf("%+v", l)
	}
}

func TestScansDoNotPushOutOthers(t *testing.T) {
	j := New()
	j.Add(zero(443), t0)
	for i := range 3000 {
		j.Add(schema.Event{Kind: "zmap", Src: fmt.Sprintf("198.%d.%d.0/24", i/256, i%256)}, t0.Add(time.Second))
	}
	l := j.All()
	if len(l) != perGroup+1 || l[0].Kind != ZeroWindow {
		t.Fatalf("%d %s", len(l), l[0].Kind)
	}
	if len(j.open) > 4*perGroup+1 {
		t.Fatalf("まとめる相手が増え続ける: %d", len(j.open))
	}
}

func TestSaveAndLoad(t *testing.T) {
	dir := t.TempDir()
	j := New()
	j.Add(zero(443), t0)
	b, err := j.Encode()
	if err != nil || Write(dir, b) != nil {
		t.Fatal(err)
	}
	if b, _ := j.Encode(); b != nil {
		t.Fatal("変わっていないのに書く")
	}
	k, err := Load(dir, t0.Add(time.Hour))
	if err != nil || len(k.All()) != 1 {
		t.Fatal(err, k.All())
	}
	k.Add(zero(80), t0.Add(time.Hour))
	if l := k.All(); l[1].ID != 2 {
		t.Fatal("番号は続きから")
	}
	if k, _ := Load(dir, t0.Add(keep+time.Hour)); len(k.All()) != 0 {
		t.Fatal("古いものは捨てる")
	}
	if err := os.WriteFile(filepath.Join(dir, fileName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if k, err := Load(dir, t0); err == nil || len(k.All()) != 0 {
		t.Fatal("壊れたファイル")
	}
}
