// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package geo

import (
	"os"
	"strings"
	"testing"
)

func TestClean(t *testing.T) {
	if s := clean(" A\x1b[31mB\nC\u202e "); s != "A[31mBC" {
		t.Errorf("%q", s)
	}
	if n := len([]rune(clean(strings.Repeat("あ", 200)))); n != 80 {
		t.Error(n)
	}
	for in, want := range map[string]string{"JP": "JP", "ZZ": "", "": "", "jp": "", "JPN": "", "<a": ""} {
		if country(in) != want {
			t.Errorf("%q", in)
		}
	}
}

func TestMissing(t *testing.T) {
	if _, err := Open(t.TempDir()); err == nil {
		t.Error("データがないのに開けた")
	}
}

// 実データでの確認: BRIDGEDECK_GEO にデータの場所を入れて動かす
func TestReal(t *testing.T) {
	dir := os.Getenv("BRIDGEDECK_GEO")
	if dir == "" {
		t.Skip("BRIDGEDECK_GEO がない")
	}
	d, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Log("データ", d.Built())
	for _, ip := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "2606:4700:4700::1111"} {
		g, ok := d.Lookup(ip)
		t.Log(ok, g)
	}
	for _, ip := range []string{"192.168.0.1", "10.0.0.1", "fe80::1", "224.0.0.1", "x"} {
		if _, ok := d.Lookup(ip); ok {
			t.Error(ip)
		}
	}
}

func BenchmarkLookup(b *testing.B) {
	d, err := Open(os.Getenv("BRIDGEDECK_GEO"))
	if err != nil {
		b.Skip(err)
	}
	for b.Loop() {
		d.Lookup("8.8.8.8")
	}
}
