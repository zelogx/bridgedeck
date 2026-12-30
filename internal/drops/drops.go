// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

// Package drops は、ゲストに渡す手前で捨てられたパケットの数を読む。
// eBPF（TCX の egress）が数えるのは、ここで捨てられる前の数なので、
// これを見ないと「ゲストの中で落ちた」と間違える。どちらも特権なしで読める。
package drops

import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/files"
	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

type count struct {
	index int
	queue uint64 // tap・veth の tx_dropped。ゲストの受け取りが追いつかない分
	qdisc uint32 // その手前の qdisc の dropped。カーネルの中でも 32 ビット
}

type Reader struct {
	sys   string
	qdisc func() (map[int]uint32, error)
	last  map[string]count
}

func New() *Reader {
	return &Reader{sys: "/sys/class/net", qdisc: qdiscDrops, last: map[string]count{}}
}

// Read は、前に読んだときから増えた NIC だけを返す。初めて見た NIC は、覚えるだけにする。
// qdisc が読めなくても、tx_dropped の分は返す。
func (r *Reader) Read(nics []schema.NIC) ([]schema.NICDrop, error) {
	q, err := r.qdisc()
	var out []schema.NICDrop
	now := map[string]count{}
	for _, n := range nics {
		idx, ok1 := r.number(n.Name, "ifindex")
		tx, ok2 := r.number(n.Name, "statistics/tx_dropped")
		if !ok1 || !ok2 {
			continue
		}
		p, seen := r.last[n.Name]
		c := count{num.Int(idx), tx, p.qdisc}
		if err == nil {
			c.qdisc = q[c.index]
		}
		now[n.Name] = c
		if !seen || p.index != c.index || c.queue < p.queue { // 作り直された NIC
			continue
		}
		d := schema.NICDrop{VMID: n.VMID, NIC: n.NIC, Queue: c.queue - p.queue}
		if c.qdisc >= p.qdisc { // 減るのは qdisc が付け替わったとき
			d.Qdisc = uint64(c.qdisc - p.qdisc)
		}
		if d.Queue+d.Qdisc > 0 {
			out = append(out, d)
		}
	}
	r.last = now
	return out, err
}

func (r *Reader) number(nic, file string) (uint64, bool) {
	b, err := files.Read(filepath.Join(r.sys, nic), file)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return n, err == nil
}

const (
	tcmsgLen      = 20
	tcaStats2     = 7
	tcaStatsQueue = 3
	parentRoot    = 0xffffffff
)

// qdiscDrops は、NIC の番号ごとに、根元の qdisc の dropped を返す。
// マルチキューでは、根元（mq）が子の合計を持つ。
func qdiscDrops() (map[int]uint32, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("netlink: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 1}); err != nil {
		return nil, err
	}
	req := make([]byte, unix.NLMSG_HDRLEN+tcmsgLen)
	binary.NativeEndian.PutUint32(req, num.U32(len(req)))
	binary.NativeEndian.PutUint16(req[4:], unix.RTM_GETQDISC)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, fmt.Errorf("asking for qdiscs: %w", err)
	}
	out := map[int]uint32{}
	buf := make([]byte, 64<<10)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("reading qdiscs: %w", err)
		}
		done, err := parse(buf[:n], out)
		if done || err != nil {
			return out, err
		}
	}
}

func parse(b []byte, out map[int]uint32) (done bool, err error) {
	for len(b) >= unix.NLMSG_HDRLEN {
		l := int(binary.NativeEndian.Uint32(b))
		if l < unix.NLMSG_HDRLEN || l > len(b) {
			return true, fmt.Errorf("reading qdiscs: bad message")
		}
		m := b[unix.NLMSG_HDRLEN:l]
		switch binary.NativeEndian.Uint16(b[4:]) {
		case unix.NLMSG_DONE:
			return true, nil
		case unix.NLMSG_ERROR:
			if len(m) >= 4 {
				return true, fmt.Errorf("reading qdiscs: %w", unix.Errno(-binary.NativeEndian.Uint32(m)))
			}
			return true, fmt.Errorf("reading qdiscs: bad message")
		case unix.RTM_NEWQDISC:
			if len(m) >= tcmsgLen && binary.NativeEndian.Uint32(m[12:]) == parentRoot {
				if q := attr(attr(m[tcmsgLen:], tcaStats2), tcaStatsQueue); len(q) >= 12 { // qlen, backlog, drops
					out[int(binary.NativeEndian.Uint32(m[4:]))] = binary.NativeEndian.Uint32(q[8:])
				}
			}
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return false, nil
}

func attr(b []byte, typ uint16) []byte {
	for len(b) >= 4 {
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			return nil
		}
		if binary.NativeEndian.Uint16(b[2:])&0x3fff == typ {
			return b[4:l]
		}
		b = b[min((l+3)&^3, len(b)):]
	}
	return nil
}
