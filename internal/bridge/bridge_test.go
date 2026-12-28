// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package bridge

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/zelogx/bridgedeck/internal/schema"
)

func TestRead(t *testing.T) {
	sys := t.TempDir()
	put := func(f, s string) {
		p := filepath.Join(sys, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(s+"\n"), 0o644)
	}
	put("vmbr0/mtu", "1500")
	put("vmbr0/bridge/vlan_filtering", "1")
	put("vmbr0/brif/eno1/x", "")
	put("vmbr0/brif/tap1i0/x", "")
	put("eno1/device/x", "")
	put("tap1i0/uevent", "INTERFACE=tap1i0")
	put("vnet1/mtu", "1450")
	put("vnet1/bridge/vlan_filtering", "0")
	put("vnet1/brif/vxlan_vnet1/x", "")
	put("vxlan_vnet1/uevent", "DEVTYPE=vxlan\nINTERFACE=vxlan_vnet1")
	put("vmbr2/mtu", "9000")
	for _, c := range []struct {
		name string
		ovs  bool
		want schema.Bridge
	}{
		{"vmbr0", false, schema.Bridge{Name: "vmbr0", Type: "linux-bridge", MTU: 1500, VLANAware: true, Uplinks: []string{"eno1"}}},
		{"vnet1", false, schema.Bridge{Name: "vnet1", Type: "linux-bridge", MTU: 1450, VXLAN: true, Uplinks: []string{}}},
		{"vmbr2", true, schema.Bridge{Name: "vmbr2", Type: "open-vswitch", MTU: 9000, Uplinks: []string{}}},
		{"../vmbr0", false, schema.Bridge{Name: "../vmbr0", Type: "unknown", Uplinks: []string{}}},
		{"", false, schema.Bridge{Type: "unknown", Uplinks: []string{}}},
	} {
		if b := Read(sys, c.name, c.ovs); !reflect.DeepEqual(b, c.want) {
			t.Errorf("%s: %+v", c.name, b)
		}
	}
	for want, b := range map[string]schema.Bridge{"1450 for 1500": {VXLAN: true}, "route between VNets": {ZoneType: "evpn"}, "ovs-vsctl": {Type: "open-vswitch"}, "internal": {Type: "linux-bridge"}, "tags match": {VLANAware: true}, "1496": {ZoneType: "qinq"}, "SNAT": {ZoneType: "simple"}} {
		if s := strings.Join(Notes(b), "\n"); !strings.Contains(s, want) {
			t.Errorf("%q がない: %s", want, s)
		}
	}
}
