// SPDX-License-Identifier: AGPL-3.0-only
// © 2026 Zelogx

package flow

import (
	"encoding/binary"
	"errors"

	"github.com/cilium/ebpf"

	"github.com/zelogx/bridgedeck/internal/schema"
)

type icmpKey struct {
	From, Dst                           [16]byte
	Ifindex                             uint32
	Dport                               [2]byte
	Proto, Type, Code, Dir, Family, Pad uint8
}

// ICMPErrors は、前回から届いた・送った ICMP のエラーを返し、表を空にする。
func (c *Collector) ICMPErrors() ([]schema.ICMPError, error) {
	m := c.coll.Maps["bd_icmps"]
	var keys []icmpKey
	var out []schema.ICMPError
	var k icmpKey
	var n uint32
	it := m.Iterate()
	for it.Next(&k, &n) {
		keys = append(keys, k)
		if a := c.attached[int(k.Ifindex)]; a != nil {
			dir := "out"
			if k.Dir == 1 {
				dir = "in"
			}
			out = append(out, schema.ICMPError{
				VMID: a.nic.VMID, NIC: a.nic.Net, Dir: dir, From: address(k.From, k.Family), Type: k.Type, Code: k.Code, V6: k.Family == 6,
				Dst: address(k.Dst, k.Family), Proto: k.Proto, Dport: binary.BigEndian.Uint16(k.Dport[:]), N: n,
			})
		}
	}
	err := it.Err()
	for _, k := range keys {
		_ = m.Delete(k)
	}
	if errors.Is(err, ebpf.ErrIterationAborted) { // 残りは次回
		err = nil
	}
	return out, err
}
