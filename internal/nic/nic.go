// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package nic は、取り付け先になるゲストの NIC を見つける。
// 取り付け先の種類が増えたら kinds に足す（ヘッダーの解析には影響しない）。
package nic

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type NIC struct {
	Index int
	Name  string // ホスト側の名前（tap101i0 など）
	Kind  string
	VMID  int
	Net   string // PVE での名前（net0 など）

	Bridge   string // つながっている先のブリッジや VNet。分からなければ空
	Firewall bool   // PVE の FW 用のブリッジ（fwbr）を通る
	Named    bool   // Bridge は、ホストで調べたものではなく、教わったもの
}

// どちらも、ホスト側の ingress がゲストの送信、egress がゲストの受信。
var kinds = []struct {
	name string
	re   *regexp.Regexp
}{
	{"tap", regexp.MustCompile(`^tap([1-9][0-9]*)i([0-9]+)$`)},
	{"veth", regexp.MustCompile(`^veth([1-9][0-9]*)i([0-9]+)$`)},
}

func Parse(index int, name string) (NIC, bool) {
	for _, k := range kinds {
		m := k.re.FindStringSubmatch(name)
		if m == nil {
			continue
		}
		id, err := strconv.Atoi(m[1])
		if err != nil {
			return NIC{}, false
		}
		return NIC{Index: index, Name: name, Kind: k.name, VMID: id, Net: "net" + m[2]}, true
	}
	return NIC{}, false
}

// ParseGuests は、対象のゲストの指定（"101,102" か "all"）を読む。all なら nil を返す。
func ParseGuests(s string) (map[int]bool, error) {
	if s == "all" {
		return nil, nil
	}
	m := map[int]bool{}
	for _, x := range strings.Split(s, ",") {
		id, err := strconv.Atoi(strings.TrimSpace(x))
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("-guests needs VMIDs (comma-separated) or \"all\"")
		}
		m[id] = true
	}
	return m, nil
}

// Find は、対象のゲストの NIC を返す。guests が nil なら、すべてのゲスト。
func Find(guests map[int]bool) ([]NIC, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []NIC
	for _, i := range ifs {
		if n, ok := Parse(i.Index, i.Name); ok && (guests == nil || guests[n.VMID]) {
			n.Bridge, n.Firewall = bridge(n, master)
			out = append(out, n)
		}
	}
	return out, nil
}

func master(name string) string {
	to, err := os.Readlink("/sys/class/net/" + name + "/master")
	if err != nil {
		return ""
	}
	if b := filepath.Base(to); b != ovs {
		return b
	}
	return ""
}

// Open vSwitch では、どのブリッジにつないでも、カーネルからはこの名前に見える。
// 本当の名前はホストの特権なしでは分からないので、空にして、Name で当てる。
const ovs = "ovs-system"

var bridgeName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}$`)

// Name は、つなぎ先が分からない NIC に、外から教わった名前を当てる。形のおかしい名前は使わない。
func Name(l []NIC, names map[string]string) {
	for i, n := range l {
		if b := names[n.Name]; n.Bridge == "" && bridgeName.MatchString(b) {
			l[i].Bridge, l[i].Named = b, true
		}
	}
}

// bridge は、つながっている先を返す。FW が有効な NIC は、
// tap → fwbr<vmid>i<n> → fwpr<vmid>p<n> → 本来のブリッジ、とつながるので、先までたどる。
// Open vSwitch では fwpr がないので、空になる。
func bridge(n NIC, master func(string) string) (string, bool) {
	br := master(n.Name)
	id := strings.TrimPrefix(n.Net, "net")
	if br != fmt.Sprintf("fwbr%di%s", n.VMID, id) {
		return br, false
	}
	return master(fmt.Sprintf("fwpr%dp%s", n.VMID, id)), true
}

// Watch は、NIC の増減や変更のたびに ch へ知らせる。中身は見ない（受け手が Find し直す）。
func Watch(ch chan<- struct{}) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("netlink: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: unix.RTMGRP_LINK}); err != nil {
		_ = unix.Close(fd)
		return fmt.Errorf("netlink bind: %w", err)
	}
	go func() {
		defer unix.Close(fd)
		buf := make([]byte, 65536)
		for {
			// ENOBUFS（取りこぼし）でも、見直せば追いつける
			if _, _, err := unix.Recvfrom(fd, buf, 0); err != nil && err != unix.EINTR && err != unix.ENOBUFS {
				return
			}
			select {
			case ch <- struct{}{}:
			default:
			}
		}
	}()
	return nil
}
