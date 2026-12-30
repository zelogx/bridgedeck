// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package guests

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestCPU(t *testing.T) {
	root := t.TempDir()
	put := func(dir string, usec int) {
		t.Helper()
		p := filepath.Join(root, dir)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "cpu.stat"), fmt.Appendf(nil, "usage_usec %d\nuser_usec 1\n", usec), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	c, at := NewCPU(root), time.Unix(1000, 0)
	put("lxc/100", 1_000_000)
	put("qemu.slice/9001.scope", 5_000_000)
	put("lxc/lxc.monitor", 9) // 番号でないものは無視する
	put("qemu.slice/9002", 9) // scope でないものも
	put("qemu.slice/x.scope", 9)
	if l := c.Read(at); len(l) != 0 {
		t.Fatalf("1 回目は差が分からない: %v", l)
	}
	put("lxc/100", 2_000_000)
	put("qemu.slice/9001.scope", 8_000_000)
	put("lxc/101", 7)
	for f, v := range map[string]string{"cpu": "51.73", "io": "0.08", "memory": "0.00"} {
		if err := os.WriteFile(filepath.Join(root, "qemu.slice/9001.scope", f+".pressure"), []byte("some avg10="+v+" avg60=11.47 avg300=2.48 total=8055969\nfull avg10=9.00 avg60=0.00 avg300=0.00 total=0\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []schema.GuestCPU{{VMID: 100, Used: 0.5}, {VMID: 9001, Used: 1.5, WaitCPU: 51.73, WaitIO: 0.08}}
	if l := c.Read(at.Add(2 * time.Second)); !slices.Equal(l, want) {
		t.Fatalf("got %v, want %v", l, want)
	}
	if err := os.Remove(filepath.Join(root, "qemu.slice/9001.scope/cpu.pressure")); err != nil {
		t.Fatal(err)
	}
	put("lxc/100", 10) // 再起動
	if l := c.Read(at.Add(4 * time.Second)); !slices.Equal(l, []schema.GuestCPU{{VMID: 101}, {VMID: 9001}}) {
		t.Fatalf("再起動した CT は、次まで出さない: %v", l)
	}
	c.Reset()
	if l := c.Read(at.Add(6 * time.Second)); len(l) != 0 {
		t.Fatalf("捨てた後は、1 回目と同じ: %v", l)
	}
}
