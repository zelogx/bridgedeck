// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package guests

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestHost(t *testing.T) {
	root := t.TempDir()
	put := func(name, s string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h := NewHost(root)
	if _, ok := h.Read(); ok {
		t.Fatal("読めないのに値を返した")
	}
	put("stat", "cpu  100 0 100 700 100 0 0 0 50 0\ncpu0 1 1 1 1 1 1 1 1 1 1\ncpu1 1 1 1 1 1 1 1 1 1 1\nintr 5 5 5 5 5 5 5 5 5\n")
	put("meminfo", "MemTotal:  1000 kB\nMemFree: 1 kB\nMemAvailable:   400 kB\n")
	put("pressure/cpu", "some avg10=52.51 avg60=1.00 avg300=0.00 total=1\n")
	if _, ok := h.Read(); ok {
		t.Fatal("1 回目は差が分からない")
	}
	put("stat", "cpu  150 0 150 750 150 0 0 0 99 0\ncpu0 1 1 1 1 1 1 1 1 1 1\ncpu1 1 1 1 1 1 1 1 1 1 1\n")
	want := schema.HostLoad{CPUs: 2, Used: 1, MemTotal: 1000 << 10, MemUsed: 600 << 10, WaitCPU: 52.51}
	if g, ok := h.Read(); !ok || g != want {
		t.Fatalf("got %+v %v, want %+v", g, ok, want)
	}
}
