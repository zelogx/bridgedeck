// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package nic

import (
	"encoding/binary"
	"errors"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/num"
)

// LearnedMACs は、ブリッジが NIC（ifindex）の先に見つけた MAC を返す。
// ホスト側の NIC 自身の MAC（permanent）は含めない。
func LearnedMACs(index int) ([][6]byte, error) {
	msgs, err := dumpFDB(index)
	if err != nil {
		return nil, err
	}
	var out [][6]byte
	for _, m := range msgs {
		if m.Header.Type != unix.RTM_NEWNEIGH || len(m.Data) < unix.SizeofNdMsg {
			continue
		}
		if int(binary.NativeEndian.Uint32(m.Data[4:])) != index || binary.NativeEndian.Uint16(m.Data[8:])&unix.NUD_PERMANENT != 0 {
			continue
		}
		if mac, ok := lladdr(m.Data[unix.SizeofNdMsg:]); ok {
			out = append(out, mac)
		}
	}
	return out, nil
}

// 1 つの NIC の分だけを、カーネルに選んで返させる。全体は、VLAN aware のブリッジでは NIC 1 枚あたり
// 約 4,000 行（許可した VLAN の数だけ）に増えるため。厳しい検査（STRICT_CHK）を頼まないと、ifindex は無視される。
// syscall.NetlinkRIB は要求の本体が短く、FDB では空の結果になるので使えない。
func dumpFDB(index int) ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 2}); err != nil {
		return nil, err
	}
	if err := unix.SetsockoptInt(fd, unix.SOL_NETLINK, unix.NETLINK_GET_STRICT_CHK, 1); err != nil {
		return nil, err
	}
	req := make([]byte, unix.SizeofNlMsghdr+unix.SizeofNdMsg)
	binary.NativeEndian.PutUint32(req, num.U32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], unix.RTM_GETNEIGH)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], 1) // seq
	nd := req[unix.SizeofNlMsghdr:]           // struct ndmsg: family、ifindex（4）、state（8）
	nd[0] = unix.AF_BRIDGE
	binary.NativeEndian.PutUint32(nd[4:], num.U32(index))
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}
	var out []syscall.NetlinkMessage
	for {
		buf := make([]byte, 65536)
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			switch m.Header.Type {
			case unix.NLMSG_DONE:
				return out, nil
			case unix.NLMSG_ERROR:
				return nil, errors.New("the kernel refused to list the FDB")
			}
			out = append(out, m)
		}
	}
}

func lladdr(attrs []byte) (mac [6]byte, ok bool) {
	for len(attrs) >= unix.SizeofRtAttr {
		n, typ := int(binary.NativeEndian.Uint16(attrs)), binary.NativeEndian.Uint16(attrs[2:])
		if n < unix.SizeofRtAttr || n > len(attrs) {
			return mac, false
		}
		if typ == unix.NDA_LLADDR && n == unix.SizeofRtAttr+6 {
			copy(mac[:], attrs[unix.SizeofRtAttr:n])
			return mac, true
		}
		attrs = attrs[min((n+3)&^3, len(attrs)):]
	}
	return mac, false
}
