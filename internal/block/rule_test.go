// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package block

import (
	"testing"
	"time"
	"unsafe"
)

func TestCheck(t *testing.T) {
	now := time.Unix(1e9, 0)
	for in, want := range map[string]string{"8.8.8.8/32": "8.8.8.8/32", "8.8.8.8/24": "8.8.8.0/24", "8.8.8.8/16": "8.8.0.0/16"} {
		r := Rule{Net: in, Until: 1e9 + 60}
		if err := r.Check(now); err != nil || r.Net != want {
			t.Errorf("%s: %s %v", in, r.Net, err)
		}
	}
	for _, in := range []string{"", "8.8.8.8", "8.0.0.0/15", "0.0.0.0/0", "10.0.0.1/32", "192.168.1.0/24", "172.16.1.0/24", "100.64.0.0/16", "127.0.0.1/32", "169.254.1.1/32", "224.0.0.1/32", "255.255.255.255/32", "0.1.2.3/32", "2001:db8::/64", "::ffff:8.8.8.8/120"} {
		if r := (Rule{Net: in}); r.Check(now) == nil {
			t.Errorf("%q が通った", in)
		}
	}
	for _, r := range []Rule{{Net: "8.8.8.8/32", Until: 1e9}, {Net: "8.8.8.8/32", Until: 1e9 + MaxSeconds + 1}, {Net: "8.8.8.8/32", VMID: -1}} {
		if r.Check(now) == nil {
			t.Errorf("%+v が通った", r)
		}
	}
	if unsafe.Sizeof(rawKey{}) != 12 || unsafe.Sizeof(rawRule{}) != 24 {
		t.Error("構造体の大きさ")
	}
}

func TestAgain(t *testing.T) {
	a, now := &attached{}, time.Unix(1e9, 0)
	for i, x := range []struct {
		found bool
		want  time.Duration
	}{{false, 10 * time.Second}, {true, 10 * time.Second}, {false, 20 * time.Second}, {false, 40 * time.Second}, {false, time.Minute}, {false, time.Minute}, {true, 10 * time.Second}} {
		if a.again(x.found, now); a.wait != x.want || !a.next.Equal(now.Add(x.want)) {
			t.Errorf("%d: %v", i, a.wait)
		}
	}
}
