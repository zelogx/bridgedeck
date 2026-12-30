// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package flow

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"golang.org/x/sys/unix"

	"github.com/zelogx/bridgedeck/internal/num"
	"github.com/zelogx/bridgedeck/internal/schema"
)

type askKey struct {
	Ifindex uint32
	IP      [4]byte
}
type askVal struct {
	First, Last, Answered uint64
	N, Pad                uint32
}

const (
	askTimes = 3                      // Linux は、1 秒おきに 3 回聞いてあきらめる
	askGrace = 500 * time.Millisecond // 最後に聞いてから、返事を待つ
	askKeep  = 75 * time.Second       // 1 分おきに試すゲストでも、途切れないように
)

// silent は、返事がないと言ってよいか。
func (v askVal) silent(now uint64) bool {
	if now < v.Last {
		return false
	}
	age := now - v.Last
	return v.Answered < v.First && v.N >= askTimes && age >= uint64(askGrace) && age <= uint64(askKeep)
}

// Unanswered は、ゲストが ARP で聞いているのに、返事がない相手。
func (c *Collector) Unanswered() ([]schema.Unanswered, error) {
	var t unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &t); err != nil { // bpf_ktime_get_ns と同じ時計
		return nil, err
	}
	now := num.U64(t.Nano())
	out := []schema.Unanswered{}
	var k askKey
	var v askVal
	it := c.coll.Maps["bd_asks"].Iterate()
	for it.Next(&k, &v) {
		if a := c.attached[int(k.Ifindex)]; a != nil && v.silent(now) {
			out = append(out, schema.Unanswered{VMID: a.nic.VMID, NIC: a.nic.Net, IP: netip.AddrFrom4(k.IP).String()})
		}
	}
	if err := it.Err(); err != nil && !errors.Is(err, ebpf.ErrIterationAborted) {
		return nil, err
	}
	slices.SortFunc(out, func(a, b schema.Unanswered) int {
		if a.VMID != b.VMID {
			return a.VMID - b.VMID
		}
		if a.NIC != b.NIC {
			return strings.Compare(a.NIC, b.NIC)
		}
		return strings.Compare(a.IP, b.IP)
	})
	return out[:min(len(out), maxUnanswered)], nil
}

const maxUnanswered = 256
