// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package nic

import "testing"

func TestParse(t *testing.T) {
	for name, want := range map[string]*NIC{
		"tap101i0":     {Index: 7, Name: "tap101i0", Kind: "tap", VMID: 101, Net: "net0"},
		"veth102i12":   {Index: 7, Name: "veth102i12", Kind: "veth", VMID: 102, Net: "net12"},
		"fwbr101i0":    nil,
		"fwpr101p0":    nil,
		"vmbr0":        nil,
		"tap0":         nil,
		"tap101i0x":    nil,
		"vethabc123i0": nil,
	} {
		got, ok := Parse(7, name)
		if ok != (want != nil) || (ok && got != *want) {
			t.Errorf("%s: %+v %v", name, got, ok)
		}
	}
}

func TestBridge(t *testing.T) {
	links := map[string]string{
		"tap101i0": "vmbr0", "tap101i1": "fwbr101i1", "fwpr101p1": "vnet5",
	}
	master := func(n string) string { return links[n] }
	for name, want := range map[string]struct {
		br string
		fw bool
	}{"tap101i0": {"vmbr0", false}, "tap101i1": {"vnet5", true}, "tap101i2": {"", false}} {
		n, _ := Parse(1, name)
		if br, fw := bridge(n, master); br != want.br || fw != want.fw {
			t.Errorf("%s: %q %v", name, br, fw)
		}
	}
}

func TestParseGuests(t *testing.T) {
	if m, err := ParseGuests("all"); m != nil || err != nil {
		t.Error(m, err)
	}
	if m, err := ParseGuests("101, 102"); err != nil || len(m) != 2 || !m[102] {
		t.Error(m, err)
	}
	for _, s := range []string{"", "0", "101,", "all,1", "-3"} { // 書き間違いで、全部が対象にならないこと
		if m, err := ParseGuests(s); err == nil {
			t.Error(s, m)
		}
	}
}
