// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package bridge は、ゲストのつなぎ先の種類と MTU を、だれでも読めるファイル（sysfs）から調べる。
package bridge

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/schema"
)

const Sys = "/sys/class/net"

// Read は、name のブリッジを調べる。ovs は、Open vSwitch と分かっているか（カーネルからは、つなぎ先の本当の名前が見えない）。
func Read(sys, name string, ovs bool) schema.Bridge {
	b := schema.Bridge{Name: name, Type: "unknown", Uplinks: []string{}}
	if name == "" || strings.ContainsAny(name, "/") || name[0] == '.' {
		return b
	}
	dir := filepath.Join(sys, name)
	b.MTU, _ = strconv.Atoi(read(dir, "mtu"))
	if ovs {
		b.Type = "open-vswitch"
		return b
	}
	if _, err := os.Stat(filepath.Join(dir, "bridge")); err != nil {
		return b
	}
	b.Type = "linux-bridge"
	b.VLANAware = read(dir, "bridge/vlan_filtering") == "1"
	ports, _ := os.ReadDir(filepath.Join(dir, "brif"))
	for _, p := range ports {
		port := filepath.Join(sys, p.Name())
		switch kind := devtype(port); {
		case kind == "vxlan":
			b.VXLAN = true
		case kind == "vlan" || kind == "bond" || physical(port):
			b.Uplinks = append(b.Uplinks, p.Name())
		}
	}
	slices.Sort(b.Uplinks)
	return b
}

func read(dir, f string) string {
	b, _ := files.Read(dir, f)
	return strings.TrimSpace(string(b))
}

func devtype(port string) string {
	for l := range strings.Lines(read(port, "uevent")) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "DEVTYPE="); ok {
			return v
		}
	}
	return ""
}

func physical(port string) bool {
	_, err := os.Stat(filepath.Join(port, "device"))
	return err == nil
}

var tenant = regexp.MustCompile(`^vnetpj[0-9]{2}$`)

// Tenant は、MSL Setup がテナントごとに作る VNet の名前か（vnetpj01 など）。
func Tenant(vnet string) bool { return tenant.MatchString(vnet) }

// Notes は、この種類のつなぎ先を調べるときに、知らないと間違えること（英語）。
func Notes(b schema.Bridge) []string {
	out := []string{}
	add := func(s string) { out = append(out, s) }
	if Tenant(b.Name) {
		add("MSL Setup: the name says that this VNet is one tenant of MSL Setup, an isolated environment by design. Its firewall rules block traffic from a tenant to the other tenants and to other private networks. That is not a fault. Do not suggest a way around it unless the user says that the two are meant to connect.")
	}
	switch {
	case b.VXLAN || b.ZoneType == "vxlan" || b.ZoneType == "evpn":
		add("VXLAN: 50 bytes are added to each packet on the way to other nodes, so guests need an MTU 50 below the network underneath (1450 for 1500). A guest left at 1500 opens connections, but some transfers hang while others work, depending on size and offload (TSO/GSO).")
		add("Bridgedeck counts at the guest NIC, before VXLAN is added. What happens between nodes is not visible here. If a guest on another node does not answer, also check UDP 4789 between the nodes.")
	case b.ZoneType == "qinq":
		add("QinQ: a second VLAN tag adds 4 bytes, so guests may need an MTU of 1496.")
	}
	switch b.ZoneType {
	case "evpn":
		add("EVPN: the Proxmox VE hosts route between VNets. Traffic between two VNets does not pass a router guest, so a path without one is normal.")
	case "simple":
		add("Simple zone: this network exists only on this node. The host itself is usually the gateway, and it may use SNAT.")
	}
	if b.Type == "open-vswitch" {
		add("Open vSwitch: \"bridge\" and brctl show nothing useful here; use ovs-vsctl and ovs-appctl. VLANs and bonds are configured in OVS. Bridgedeck's counts are not affected.")
	}
	if b.VLANAware {
		add("VLAN-aware bridge: two guests on this bridge reach each other only if their VLAN tags match.")
	}
	if b.Type == "linux-bridge" && len(b.Uplinks) == 0 && !b.VXLAN {
		add("No physical port: this bridge is internal. Guests leave it only through a router guest or the host.")
	}
	return out
}
